package scope

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Decision 是一次判定的结果。它必须能自解释：调用方即使不读策略，
// 也能回答"为什么放行/拒绝"（Reason）和"依据哪条规则"（Rule）。
type Decision struct {
	// Allow 是真表示放行；调用方不必解析 Code 才能判断结果。
	Allow bool `json:"allow"`
	// Code 是 §6 错误码之一，机器可读，指标与告警按它聚合。
	Code string `json:"code"`
	// Reason 是中文理由，含模式、命中的分支与解析到的 IP，供审计与排障复述。
	Reason string `json:"reason"`
	// Rule 是命中的规则；nil 表示走了模式默认分支（或命中的是内置分支）。
	Rule *Rule `json:"rule"`
}

// 判定错误码。取值同时是审计与 HTTP API 的稳定契约：调用方按 Code 聚合指标，
// 因此新增或改名都是兼容性变更，必须同步 docs/scope-design.md §6 与测试。
const (
	// CodeAllowRule 表示命中 allow 规则，或 off 模式放行。
	CodeAllowRule = "allow_rule"
	// CodeAllowLabDefault 表示 lab 模式下目标全部落在私网/回环/链路本地。
	CodeAllowLabDefault = "allow_lab_default"
	// CodeDenyRule 表示命中 deny 规则。
	CodeDenyRule = "deny_rule"
	// CodeDenyMetadata 表示目标是云元数据地址；任何模式都默认拒绝，
	// 只有显式 allow 规则能放行。
	CodeDenyMetadata = "deny_metadata"
	// CodeDenyTimeWindow 表示当前不处于策略的生效窗口内。
	CodeDenyTimeWindow = "deny_time_window"
	// CodeDenyInvalidTarget 表示目标字段非法（Host 空、Port 越界、scheme 不支持）。
	CodeDenyInvalidTarget = "deny_invalid_target"
	// CodeDenyPublicEgress 表示 lab 模式下目标含公网地址。
	CodeDenyPublicEgress = "deny_public_egress"
	// CodeDenyIPMismatch 表示无法确认落点（IPs 为空且 Host 不是私网字面量）。
	CodeDenyIPMismatch = "deny_ip_mismatch"
	// CodeDenyNotInAllowlist 表示 authorized 模式下没有任何规则命中；
	// 也用于策略非法（未知 mode、规则编译失败）时的 fail-closed 兜底，
	// 任何模式（含 off）都可能返回它。
	CodeDenyNotInAllowlist = "deny_not_in_allowlist"
	// CodeDenyPort 保留给执行层的端口维度拒绝；本包不产生。
	CodeDenyPort = "deny_port"
	// CodeDenyBudget 保留给执行层的预算耗尽；本包不计数、不产生。
	CodeDenyBudget = "deny_budget"
)

// metadataAddrSet 是默认拒绝的云元数据地址表。写死而不是可配置：
// 漏配等于把 SSRF 的经典终点暴露给任何模式（包括 off），
// 而误配概率极低——这些地址只出现在云主机内部。
// 新增或删除地址属于语义变更，必须同步 docs/scope-design.md §4 与测试。
var metadataAddrSet = func() map[netip.Addr]struct{} {
	raw := []string{
		"169.254.169.254", // AWS EC2 / GCP / Azure / OpenStack 通用
		"169.254.170.2",   // AWS ECS 任务元数据
		"100.100.100.200", // 阿里云元数据
		"fd00:ec2::254",   // AWS IPv6 IMDS
	}
	set := make(map[netip.Addr]struct{}, len(raw))
	for _, s := range raw {
		set[netip.MustParseAddr(s)] = struct{}{}
	}
	return set
}()

// Evaluate 用当前时间判定目标，等价于 EvaluateAt(t, time.Now())。
// 单测请用 EvaluateAt 注入时间，避免依赖系统时钟。
func (p *Policy) Evaluate(t Target) Decision { return p.EvaluateAt(t, time.Now()) }

// EvaluateAt 按 docs/scope-design.md §4 的顺序判定：
//
//	策略非法（未知 mode、规则编译失败）→ 目标非法 → 时间窗口 →
//	deny 规则 → allow 规则 → 元数据 → 模式默认
//
// 策略有效性排在最前：坏策略 + 非法目标时必须先报"策略非法"，否则策略故障
// 会被误报成调用方传错目标。规则编译失败在任何模式（含 off）都 fail-closed
// 到 deny_not_in_allowlist——"策略坏了"不等于"没有策略"，off 不能把坏规则
// 当成"没规则"而悄悄放行。
//
// off 模式只跳过时间窗口与 deny 规则（它的承诺是"不拦"），但仍评估 allow 规则：
// 这只用于"显式 allow 可放行元数据"这一例外，不会新增任何拒绝。
// Budget 不在这里消费——它由执行层限流器读取，本包只承载字段，不做计数。
//
// 每一步都返回可解释的 Decision：mode、命中分支、解析到的 IP 都写进 Reason。
// EvaluateAt 对 nil Policy、非法规则、非法窗口都走明确的 fail-closed 或
// 降级路径，不会 panic。
func (p *Policy) EvaluateAt(t Target, now time.Time) Decision {
	if p == nil {
		// 未加载/未配置策略等价 off（语义见 docs/scope-design.md §2/§9）；
		// 接入层不得把读取/解析失败降级为 nil；热更新指针不得为 nil。
		p = &Policy{Mode: ModeOff}
	}

	// 策略有效性校验（1/2）：未知 mode。它先于目标校验：mode 决定后续所有分支，
	// 写错的 mode 不是调用方传错目标，必须先暴露。
	mode, validMode := normalizeMode(p.Mode)
	if !validMode {
		return Decision{
			Code:   CodeDenyNotInAllowlist,
			Reason: fmt.Sprintf("mode=%q 不是 off/lab/authorized，策略非法，按默认拒绝（fail-closed）；%s", string(p.Mode), targetSummary(t)),
		}
	}

	// 策略有效性校验（2/2）：规则编译，同样放在目标校验之前——否则"坏规则 + 非法
	// 目标"会先报 deny_invalid_target，把策略故障掩盖成调用方 bug。
	// 任何模式（含 off）都必须 fail-closed：off 只跳过窗口与 deny 求值，
	// 不跳过策略有效性校验；把坏规则当"没规则"等于悄悄放宽策略。
	denyMatcher, denyErr := newMatcher(p.Deny)
	allowMatcher, allowErr := newMatcher(p.Allow)
	if denyErr != nil {
		return failClosedDecision(mode, "deny", denyErr, t)
	}
	if allowErr != nil {
		return failClosedDecision(mode, "allow", allowErr, t)
	}

	// 1) 目标字段非法：策略已确认有效，此时谈授权没有意义，先暴露调用方 bug。
	//    （文档 §4 第 1 步；任何模式都适用）
	if reason := invalidTargetReason(t); reason != "" {
		return Decision{
			Code:   CodeDenyInvalidTarget,
			Reason: fmt.Sprintf("mode=%s：目标非法，%s；%s", mode, reason, targetSummary(t)),
		}
	}

	// 2) 时间窗口：策略"此刻是否生效"的总开关，必须排在规则之前，
	//    否则 allow 规则会把暂停期绕过去。off 模式不评估窗口。
	if mode != ModeOff && p.Window != nil {
		if d, pass := evaluateWindow(p.Window, now, mode, t); !pass {
			return d
		}
	}

	// 3) deny 规则优先于 allow："明确禁止"比"明确允许"更具体。
	if mode != ModeOff {
		if rule, hit := denyMatcher.match(t); hit {
			return Decision{
				Code:   CodeDenyRule,
				Reason: fmt.Sprintf("mode=%s：命中 deny 规则 %s %q；%s", mode, rule.Type, rule.Value, targetSummary(t)),
				Rule:   &rule,
			}
		}
	}

	// 4) allow 规则。off 下也评估：它只会放行、不会新增拒绝，
	//    是第 5 步"显式 allow 可放行元数据"的依据。
	if rule, hit := allowMatcher.match(t); hit {
		reason := fmt.Sprintf("mode=%s：命中 allow 规则 %s %q；%s", mode, rule.Type, rule.Value, targetSummary(t))
		if mode == ModeOff {
			reason = fmt.Sprintf("mode=off（scope 已关闭）：显式 allow 规则 %s %q 命中；%s", rule.Type, rule.Value, targetSummary(t))
		}
		return Decision{Allow: true, Code: CodeAllowRule, Reason: reason, Rule: &rule}
	}

	// 5) 云元数据地址：任何模式都默认拒绝，但排在 allow 之后，
	//    以保留"显式 allow 规则可放行"的操作性（文档 §4 第 5 步）。
	if addr, hit := metadataHit(t); hit {
		return Decision{
			Code:   CodeDenyMetadata,
			Reason: fmt.Sprintf("mode=%s：目标 %s 是云元数据地址，任何模式默认拒绝（显式 allow 可覆盖）；%s", mode, addr, targetSummary(t)),
		}
	}

	// 6) 模式默认分支。
	switch mode {
	case ModeOff:
		return Decision{
			Allow:  true,
			Code:   CodeAllowRule,
			Reason: fmt.Sprintf("mode=off：scope 已关闭，放行；%s", targetSummary(t)),
		}
	case ModeLab:
		return labDefaultDecision(t)
	default: // ModeAuthorized
		return Decision{
			Code:   CodeDenyNotInAllowlist,
			Reason: fmt.Sprintf("mode=authorized：没有 allow 规则命中，默认拒绝；%s", targetSummary(t)),
		}
	}
}

// Digest 返回策略规范化 JSON 的 sha256 前 16 位十六进制串，
// 用于审计（"当时按哪一版策略判的"）与热更新判重。
//
// 规范化只做一件事：把 nil 的 Allow/Deny 视作空列表——否则同一份策略
// 经 JSON 往返后（null ↔ []）会算出两个 digest，热更新会被误触发。
// 规则顺序不规范化：顺序就是匹配与解释顺序，改顺序理应换 digest。
func (p *Policy) Digest() string {
	if p == nil {
		return ""
	}
	normalized := *p
	if normalized.Allow == nil {
		normalized.Allow = []Rule{}
	}
	if normalized.Deny == nil {
		normalized.Deny = []Rule{}
	}
	data, err := json.Marshal(normalized)
	if err != nil {
		// Policy 只含 JSON 可序列化字段，正常不可达；返回空串让调用方
		// 能把"算不出 digest"当成异常处理，而不是拿一个假 digest 去比对。
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:16]
}

// normalizeMode 把 mode 归一成三种合法值；空串按文档缺省视为 off。
// 返回 false 表示策略写了未知模式（Validate 本应拦住，这里再兜一层）。
func normalizeMode(m Mode) (Mode, bool) {
	switch strings.ToLower(strings.TrimSpace(string(m))) {
	case "":
		return ModeOff, true
	case string(ModeOff):
		return ModeOff, true
	case string(ModeLab):
		return ModeLab, true
	case string(ModeAuthorized):
		return ModeAuthorized, true
	default:
		return m, false
	}
}

// invalidTargetReason 返回目标非法的原因；空串表示合法。
// 判定口径与文档 §4 第 1 步一致：Host 空、Port 不在 1–65535、
// scheme 既非空也非 http/https。
func invalidTargetReason(t Target) string {
	if strings.TrimSpace(t.Host) == "" {
		return "Host 为空"
	}
	if t.Port < 1 || t.Port > 65535 {
		return fmt.Sprintf("Port %d 不在 1–65535", t.Port)
	}
	switch strings.ToLower(strings.TrimSpace(t.Scheme)) {
	case "", "http", "https":
		return ""
	default:
		return fmt.Sprintf("scheme %q 不是 http/https", t.Scheme)
	}
}

// evaluateWindow 判定当前时间是否在授权窗口内。窗口是闭区间 [start, end]：
// now == start、now == end 都算窗口内（文档 §4 时间窗口一段）。
// 返回 pass=false 时 d 即拒绝原因。
func evaluateWindow(w *Window, now time.Time, mode Mode, t Target) (Decision, bool) {
	start, errStart := time.Parse(time.RFC3339, strings.TrimSpace(w.Start))
	end, errEnd := time.Parse(time.RFC3339, strings.TrimSpace(w.End))
	if errStart != nil || errEnd != nil {
		// 窗口写坏时 fail-closed：坏窗口按"窗口外"处理，绝不按"窗口内"放行。
		return Decision{
			Code:   CodeDenyTimeWindow,
			Reason: fmt.Sprintf("mode=%s：授权窗口时间格式非法（start=%q end=%q），按窗口外处理（fail-closed）；%s", mode, w.Start, w.End, targetSummary(t)),
		}, false
	}
	if now.Before(start) || now.After(end) {
		return Decision{
			Code:   CodeDenyTimeWindow,
			Reason: fmt.Sprintf("mode=%s：当前时间 %s 不在授权窗口 [%s, %s] 内；%s", mode, now.UTC().Format(time.RFC3339), start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339), targetSummary(t)),
		}, false
	}
	return Decision{}, true
}

// labDefaultDecision 实现 lab 模式的默认分支（文档 §5）：
//
//   - 所有解析 IP 都是回环/私网/链路本地 → allow_lab_default；
//   - 解析出任一公网 IP（含私+公混合） → deny_public_egress（fail-closed）；
//   - 没有可用 IP：Host 是私网字面量 → allow_lab_default，否则 deny_ip_mismatch；
//   - Host 本身是公网字面量 → deny_public_egress（即使调用方塞了私网 IPs，
//     也不信任这种互相矛盾的输入）。
func labDefaultDecision(t Target) Decision {
	hostAddr, hostIsIP := parseHostAddr(t.Host)

	if hostIsIP && !isLocalAddr(hostAddr) {
		return Decision{
			Code:   CodeDenyPublicEgress,
			Reason: fmt.Sprintf("mode=lab：Host 字面量 %s 是公网地址；%s", hostAddr, targetSummary(t)),
		}
	}

	ips := validIPs(t.IPs)
	if len(ips) == 0 {
		if hostIsIP && isLocalAddr(hostAddr) {
			return Decision{
				Allow:  true,
				Code:   CodeAllowLabDefault,
				Reason: fmt.Sprintf("mode=lab：Host 是私网字面量 %s，未解析也视为可信落点；%s", hostAddr, targetSummary(t)),
			}
		}
		return Decision{
			Code:   CodeDenyIPMismatch,
			Reason: fmt.Sprintf("mode=lab：Host 未解析出 IP，无法确认落点；%s", targetSummary(t)),
		}
	}

	for _, ip := range ips {
		if !isLocalAddr(ip) {
			return Decision{
				Code:   CodeDenyPublicEgress,
				Reason: fmt.Sprintf("mode=lab：解析到公网地址 %s，不在允许范围；%s", ip, targetSummary(t)),
			}
		}
	}
	return Decision{
		Allow:  true,
		Code:   CodeAllowLabDefault,
		Reason: fmt.Sprintf("mode=lab：解析到的 IP 全部为私网/回环/链路本地；%s", targetSummary(t)),
	}
}

// isLocalAddr 判定地址是否属于 lab 可信落点：回环、私网、链路本地。
// 先 Unmap：::ffff:172.18.0.10 必须和 172.18.0.10 得到同一结论。
func isLocalAddr(addr netip.Addr) bool {
	a := addr.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast()
}

// parseHostAddr 尝试把 Host 当 IP 字面量解析；解析失败说明它是普通域名。
// 注意不做 DNS：函数的语义是"判断 Host 是不是字面量"，不是"解析域名"。
func parseHostAddr(host string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(normalizeHost(host))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// validIPs 过滤掉零值/非法地址；调用方可能传未填充的切片。
func validIPs(ips []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if ip.IsValid() {
			out = append(out, ip)
		}
	}
	return out
}

// metadataHit 判定目标是否落在云元数据地址表：看任一解析 IP，或 IP 字面量 Host。
// 先 Unmap，避免用 IPv4-mapped IPv6 写法绕过表匹配。
func metadataHit(t Target) (netip.Addr, bool) {
	if hostAddr, ok := parseHostAddr(t.Host); ok {
		if _, hit := metadataAddrSet[hostAddr]; hit {
			return hostAddr, true
		}
	}
	for _, ip := range validIPs(t.IPs) {
		addr := ip.Unmap()
		if _, hit := metadataAddrSet[addr]; hit {
			return addr, true
		}
	}
	return netip.Addr{}, false
}

// failClosedDecision 用于"策略本身坏了"（规则编译失败）的兜底：
// 宁可拒绝并说明原因，也不要跳过坏规则继续判定。任何模式（含 off）都适用：
// off 只是"不拦"，不是"策略损坏时也放行"，后者会把配置错误变成静默放行。
func failClosedDecision(mode Mode, list string, err error, t Target) Decision {
	return Decision{
		Code:   CodeDenyNotInAllowlist,
		Reason: fmt.Sprintf("mode=%s：策略 %s 规则非法，按默认拒绝（fail-closed）：%v；%s", mode, list, err, targetSummary(t)),
	}
}

// targetSummary 把目标压成一行供 Reason 使用：审计与排障要能直接看到
// "对什么目标、解析到了什么"，不用再去别处找上下文。
func targetSummary(t Target) string {
	ips := "未解析"
	if len(t.IPs) > 0 {
		parts := make([]string, 0, len(t.IPs))
		for _, ip := range t.IPs {
			parts = append(parts, ip.String())
		}
		ips = strings.Join(parts, ",")
	}
	return fmt.Sprintf("host=%s port=%d ips=[%s]", t.Host, t.Port, ips)
}
