// 任务创建时的授权范围（RoE）best-effort 预检。
//
// 设计边界（T4.5 + 方案 B）：
//   - 只检查请求里「显式列出的目标」（POST /api/tasks 的 targets 字段），
//     不扫描 description/goal 等自由文本——猜域名会误伤正常描述；
//   - mode=off 或策略未加载（Runtime 是 off 兜底）时整段跳过，不改变现有行为；
//   - 判定复用 POST /api/scope/check 的同一条内部链（scopeCheckTargetOf →
//     resolveScopeCheckTarget → Runtime.Evaluate），不复制判定逻辑；
//   - DNS 解析失败只回 warning，不拒绝任务：预检是提示性的，任务真正执行时
//     工具层/代理层仍会强制拦截越界请求（fail-closed）；
//   - 明确越界（有解析结果且判定 deny）返回 400，并写一条 layer=preflight 的
//     deny 审计：创建失败后要能在审计页复盘"为什么没建成"；allow/跳过/格式
//     不支持不写（避免每次建任务都增加噪声）。
package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/scope"
)

const (
	// scopePreflightMaxTargets 限制单次创建的预检目标数：预检是同步的，
	// 每个域名最多 2s 解析预算，目标太多会把建任务拖到超时。
	scopePreflightMaxTargets = 20
	// scopePreflightTimeout 是整批预检的总预算，超出后未检查的目标只提示不阻塞。
	scopePreflightTimeout = 6 * time.Second
)

// preflightCreateTaskTargets 逐个判定任务创建请求里显式列出的目标。
//
// 返回值：
//   - rejectMsg 非空 → 有明确越界目标，调用方应返回 400（中文，含 host 与 code）；
//   - warnings 是提示性信息（格式不支持、DNS 失败、网段近似、预检超时），不阻止创建。
func (s *Server) preflightCreateTaskTargets(ctx context.Context, rawTargets []string) (warnings []string, rejectMsg string) {
	rt := s.m.Scope()
	// off 或策略未加载（Runtime 的 off 兜底）时直接放行：这是需求 3 的"不改变现有行为"。
	if rt == nil || rt.Policy().Mode == scope.ModeOff {
		return nil, ""
	}

	targets := normalizePreflightTargets(rawTargets)
	if len(targets) == 0 {
		return nil, ""
	}
	if len(targets) > scopePreflightMaxTargets {
		warnings = append(warnings, fmt.Sprintf("授权范围预检最多检查 %d 个目标，其余 %d 个已跳过", scopePreflightMaxTargets, len(targets)-scopePreflightMaxTargets))
		targets = targets[:scopePreflightMaxTargets]
	}

	ctx, cancel := context.WithTimeout(ctx, scopePreflightTimeout)
	defer cancel()

	rejected := make([]string, 0, 2)
	for i, raw := range targets {
		if ctx.Err() != nil {
			warnings = append(warnings, fmt.Sprintf("授权范围预检超时，剩余 %d 个目标未检查", len(targets)-i))
			break
		}
		target, note, parseMsg := preflightTargetOf(raw)
		if parseMsg != "" {
			warnings = append(warnings, fmt.Sprintf("目标 %q 无法预检：%s", raw, parseMsg))
			continue
		}
		if note != "" {
			warnings = append(warnings, note)
		}
		resolved := resolveScopeCheckTarget(ctx, target)
		if len(resolved.IPs) == 0 {
			// 字面量 IP 一定有 IPs；没有 IPs 只可能是域名解析失败。
			if _, err := netip.ParseAddr(target.Host); err != nil {
				warnings = append(warnings, fmt.Sprintf("目标 %q 解析失败，已跳过预检（不阻止创建）", raw))
				continue
			}
		}
		decision, digest := rt.Evaluate(resolved, time.Now())
		if decision.Allow {
			continue
		}
		appendPreflightDenyAudit(rt, resolved, decision, digest)
		rejected = append(rejected, fmt.Sprintf("%s（%s）", resolved.Host, decision.Code))
	}
	if len(rejected) > 0 {
		return warnings, "目标不在授权范围内，已拒绝创建：" + strings.Join(rejected, "、") +
			"。请先在「授权范围」页调整策略；本功能仅用于本地授权靶场。"
	}
	return warnings, ""
}

// appendPreflightDenyAudit 记录一次"创建任务时被授权范围拒绝"的判定。
//
// 预检是创建流程里唯一会阻塞的动作：不写审计的话，400 之后只剩一段错误文案，
// "为什么没创建成功"无法在审计页复盘。allow / 跳过 / warning 不写，避免每次
// 建任务都刷一条噪声（与 proxy/http 的 deny-only 口径一致）。TaskID 此时还
// 不存在（任务没创建），留空。
func appendPreflightDenyAudit(rt *scope.Runtime, target scope.Target, decision scope.Decision, digest string) {
	if rt == nil {
		return
	}
	rec := rt.Recorder()
	if rec == nil {
		return
	}
	targetText := target.URL
	if targetText == "" {
		targetText = net.JoinHostPort(target.Host, strconv.Itoa(target.Port))
	}
	rec.Append(scope.Entry{
		Layer:        scope.LayerPreflight,
		Tool:         "create_task",
		Method:       http.MethodPost,
		Target:       targetText,
		Decision:     scope.DecisionDeny,
		Code:         decision.Code,
		Reason:       decision.Reason,
		PolicyDigest: digest,
	})
}

// normalizePreflightTargets 去空、去重（host 不区分大小写），保持用户输入顺序。
func normalizePreflightTargets(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		key := strings.ToLower(item)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, item)
	}
	return out
}

// preflightTargetOf 把一个显式目标字符串解析成判定用的 Target。
// warning 非空表示"只能近似判定"（如网段只取起始地址）；errMsg 非空表示格式不支持。
func preflightTargetOf(raw string) (target scope.Target, warning, errMsg string) {
	// 网段：scope 判定粒度是 host/IP，没有"整个网段"语义；best-effort 取掩码后的
	// 起始地址代表，并明确告诉调用方口径（末尾地址可能落在范围外）。
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		addr := pfx.Masked().Addr()
		target, err = scope.TargetFromHostPort(addr.String(), 80)
		if err != nil {
			return scope.Target{}, "", err.Error()
		}
		return target, fmt.Sprintf("目标 %q 是网段，仅按起始地址 %s（端口 80）做近似预检", raw, addr), ""
	}
	// 显式 URL：与 /api/scope/check 相同的解析函数。
	if strings.Contains(raw, "://") {
		target, msg := scopeCheckTargetOf(raw, "", 0)
		if msg != "" {
			return scope.Target{}, "", msg
		}
		return target, "", ""
	}
	// 裸 IPv6 字面量（带方括号写法在 URL 分支/下面解析；这里先剥方括号）。
	if addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(raw), "["), "]")); err == nil {
		target, err = scope.TargetFromHostPort(addr.String(), 80)
		if err != nil {
			return scope.Target{}, "", err.Error()
		}
		return target, "", ""
	}
	// host / host:port / 域名：走与 check 相同的 URL 解析（缺省 scheme=http → 80）。
	target, err := scope.TargetFromURL(raw)
	if err != nil {
		return scope.Target{}, "", "格式不支持（应为 URL、IP、域名或 host:port）"
	}
	return target, "", ""
}
