// 授权范围（RoE）HTTP API。与资产侧的「资产范围/覆盖度」接口
// （GET /api/tasks/{id}/scope、POST /api/companies/{id}/scope）不是同一个概念：
// 这里管理的是「本次参与测试/允许出网的授权目标集合」，由 scope.Policy 描述，
// 决定 guard / 代理 / HTTP 层是否放行一次目标访问。
//
// 设计约束（docs/scope-design.md §9）：
//   - 策略只存文件、不写数据库；PUT 走 ParsePolicy（Normalize + Validate）后
//     原子写文件，再热替换 Runtime 的 atomic.Pointer；不遍历任务、不推送。
//   - 请求路径不加锁：GET/check 只读 Runtime 快照，Recorder 自身并发安全。
//   - 策略正文可能包含客户域名，**永不进日志**；这里只记 digest/模式。
//   - check 只判定，不发目标请求、不写审计、不计数。
//   - 显式 -scope-mode off 启动的进程是只读的：PUT 返回 409（ErrScopeDisabled），
//     GET 带 disabled=true，供页面把保存入口置灰——应急停止不能从 UI 撤销。
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/scope"
)

const (
	scopeAPIMaxBodyBytes = 1 << 20 // 1 MiB：策略 JSON 不可能这么大
	// 审计页单次拉取的条数：默认 200 够首屏，上限 1000 给"手动放大"留空间，
	// 但不会一次把 Recorder 的 2000 条环形缓冲全渲染出来。
	scopeAPIAuditDefault = 200
	scopeAPIAuditMax     = 1000
	scopeAPICheckTimeout = 2 * time.Second
)

type scopeAPIStats struct {
	Allow int `json:"allow"`
	Deny  int `json:"deny"`
}

// scopeGet returns the current policy + audit stats. Read-only.
func (s *Server) scopeGet(w http.ResponseWriter, r *http.Request) {
	rt := s.m.Scope()
	if rt == nil {
		writeErr(w, http.StatusInternalServerError, "scope 运行时未初始化")
		return
	}
	p := rt.Policy()
	allow, deny := 0, 0
	if rec := rt.Recorder(); rec != nil {
		allow, deny = rec.Stats()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":     string(p.Mode),
		"digest":   rt.Digest(),
		"policy":   p,
		"stats":    scopeAPIStats{Allow: allow, Deny: deny},
		"path":     s.m.ScopePath(),
		"disabled": s.m.ScopeDisabled(),
	})
}

// scopePut replaces the policy: parse+validate, atomically persist, then hot-swap
// the shared Runtime pointer. The old policy stays in effect if anything fails.
func (s *Server) scopePut(w http.ResponseWriter, r *http.Request) {
	rt := s.m.Scope()
	if rt == nil {
		writeErr(w, http.StatusInternalServerError, "scope 运行时未初始化")
		return
	}
	// 显式 -scope-mode off 是应急停止：运行期必须保持关闭，否则一次保存就能把
	// 拦截重新打开。409 而不是 400：请求无条件合法，是进程状态拒绝了它。
	if s.m.ScopeDisabled() {
		writeErr(w, http.StatusConflict, ErrScopeDisabled.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, scopeAPIMaxBodyBytes)
	var req struct {
		Policy json.RawMessage `json:"policy"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法 JSON："+err.Error())
		return
	}
	if len(strings.TrimSpace(string(req.Policy))) == 0 {
		writeErr(w, http.StatusBadRequest, "缺少 policy 字段")
		return
	}
	policy, err := scope.ParsePolicy(req.Policy)
	if err != nil {
		// 校验错误会带字段位置（allow[0].type 等），对操作者排障必要；
		// 这里不回显策略正文、也不写任何日志。
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Digest 不变就不写盘：语义相同的 PUT 不应制造磁盘写入与 mtime 变化。
	if policy.Digest() == rt.Digest() {
		writeJSON(w, http.StatusOK, map[string]any{
			"digest":  rt.Digest(),
			"mode":    string(rt.Policy().Mode),
			"changed": false,
		})
		return
	}
	if err := s.m.SetScopePolicy(policy); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rt = s.m.Scope()
	writeJSON(w, http.StatusOK, map[string]any{
		"digest":  rt.Digest(),
		"mode":    string(rt.Policy().Mode),
		"changed": true,
	})
}

// scopeAudit 返回最近的审计条目（新→旧），支持 decision / layer 过滤。
//
// 响应形状 `{entries, total, allow, deny}`：
//   - entries 最多 limit 条（limit 默认 200、上限 1000）；
//   - total 是"扫描窗口内命中过滤条件的条数"（可能大于 entries 长度——本周不做
//     游标分页，页面据 total 提示"共 N 条，显示前 M 条"）；
//   - allow / deny 是命中条目的判定计数（不是进程累计值；累计值在 GET /api/scope
//     的 stats 里）。
//
// 过滤在 Handler 层对 Recorder.Recent(limit*2) 做：环形缓冲总共 2000 条，多取
// 一倍足以覆盖普通筛选，也避免为了加过滤去改 Recorder 的读取 API。
func (s *Server) scopeAudit(w http.ResponseWriter, r *http.Request) {
	rt := s.m.Scope()
	if rt == nil {
		writeErr(w, http.StatusInternalServerError, "scope 运行时未初始化")
		return
	}
	query := r.URL.Query()

	limit := scopeAPIAuditDefault
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > scopeAPIAuditMax {
			writeErr(w, http.StatusBadRequest, "limit 必须是 1..1000 的整数")
			return
		}
		limit = n
	}
	decision := strings.ToLower(strings.TrimSpace(query.Get("decision")))
	switch decision {
	case "", scope.DecisionAllow, scope.DecisionDeny:
	default:
		writeErr(w, http.StatusBadRequest, "decision 只支持 allow 或 deny")
		return
	}
	layer := strings.ToLower(strings.TrimSpace(query.Get("layer")))
	switch layer {
	case "", scope.LayerGuard, scope.LayerProxy, scope.LayerHTTP, scope.LayerPreflight:
	default:
		writeErr(w, http.StatusBadRequest, "layer 只支持 guard/proxy/http/preflight")
		return
	}

	entries := []scope.Entry{}
	total, allow, deny := 0, 0, 0
	if rec := rt.Recorder(); rec != nil {
		window := rec.Recent(limit * 2)
		matched := make([]scope.Entry, 0, len(window))
		for _, e := range window {
			if decision != "" && e.Decision != decision {
				continue
			}
			if layer != "" && e.Layer != layer {
				continue
			}
			matched = append(matched, e)
			switch e.Decision {
			case scope.DecisionAllow:
				allow++
			case scope.DecisionDeny:
				deny++
			}
		}
		total = len(matched)
		if len(matched) > limit {
			matched = matched[:limit]
		}
		entries = matched
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": entries,
		"total":   total,
		"allow":   allow,
		"deny":    deny,
	})
}

// scopeValidate 只做 ParsePolicy（Normalize+Validate），不写文件、不换策略指针、
// 不写审计：页面"校验"按钮在保存前预检用。
//
// body 就是策略 JSON 本身（textarea 里是什么就发什么），而不是 PUT 的
// {"policy":{...}} 包装——两者的错误语义不同，包装会让按钮多一层拆包。
// 与当前运行时策略不同时返回可选的 diff 摘要，让页面提示"将要改什么"。
func (s *Server) scopeValidate(w http.ResponseWriter, r *http.Request) {
	rt := s.m.Scope()
	if rt == nil {
		writeErr(w, http.StatusInternalServerError, "scope 运行时未初始化")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, scopeAPIMaxBodyBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读取请求体失败："+err.Error())
		return
	}
	if len(bytes.TrimSpace(data)) == 0 {
		writeErr(w, http.StatusBadRequest, "请求体为空：需要一份策略 JSON")
		return
	}
	policy, err := scope.ParsePolicy(data)
	if err != nil {
		// 校验错误带字段定位（allow[0].type 等），对页面展示排障信息必要；
		// 不回显正文、不写日志。
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	resp := map[string]any{"ok": true, "digest": policy.Digest()}
	if policy.Digest() != rt.Digest() {
		resp["diff"] = scopePolicyDiff(rt.Policy(), policy)
	}
	writeJSON(w, http.StatusOK, resp)
}

// scopePolicyDiff 给出"新策略与当前策略"的摘要差异。只做提示，不做合并/回滚：
// 页面只需要告诉操作者模式、规则条数、预算/窗口是否变化。
func scopePolicyDiff(cur, next *scope.Policy) map[string]any {
	return map[string]any{
		"changed":        true,
		"mode_from":      string(cur.Mode),
		"mode_to":        string(next.Mode),
		"allow_from":     len(cur.Allow),
		"allow_to":       len(next.Allow),
		"deny_from":      len(cur.Deny),
		"deny_to":        len(next.Deny),
		"budget_changed": cur.Budget != next.Budget,
		"window_changed": !scopeWindowEqual(cur.Window, next.Window),
	}
}

func scopeWindowEqual(a, b *scope.Window) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// scopePresetLab 返回默认 lab 策略，供页面"恢复默认 lab 策略"按钮填入编辑器
// （只填不保存）；只读、无副作用。返回 Policy 对象本身，页面可自行格式化。
func (s *Server) scopePresetLab(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, scope.DefaultLabPolicy())
}

type scopeCheckTarget struct {
	Host string   `json:"host"`
	Port int      `json:"port"`
	IPs  []string `json:"ips"`
}

// scopeCheck judges one target without side effects: no target request, no audit
// entry, no Recorder counters. It does resolve a hostname (2s budget) because the
// decision layer deliberately does no DNS itself (§1); IP literals skip DNS.
func (s *Server) scopeCheck(w http.ResponseWriter, r *http.Request) {
	rt := s.m.Scope()
	if rt == nil {
		writeErr(w, http.StatusInternalServerError, "scope 运行时未初始化")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, scopeAPIMaxBodyBytes)
	var req struct {
		URL  string `json:"url"`
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法 JSON："+err.Error())
		return
	}
	target, errMsg := scopeCheckTargetOf(req.URL, req.Host, req.Port)
	if errMsg != "" {
		writeErr(w, http.StatusBadRequest, errMsg)
		return
	}
	resolved := resolveScopeCheckTarget(r.Context(), target)
	decision, digest := rt.Evaluate(resolved, time.Now())
	ips := make([]string, 0, len(resolved.IPs))
	for _, ip := range resolved.IPs {
		ips = append(ips, ip.String())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"allow":  decision.Allow,
		"code":   decision.Code,
		"reason": decision.Reason,
		"digest": digest,
		"target": scopeCheckTarget{Host: resolved.Host, Port: resolved.Port, IPs: ips},
	})
}

// scopeCheckTargetOf builds the Target from either {"url"} or {"host","port"}.
// Returns a user-facing 400 message on invalid input.
func scopeCheckTargetOf(rawURL, host string, port int) (scope.Target, string) {
	rawURL = strings.TrimSpace(rawURL)
	host = strings.TrimSpace(host)
	switch {
	case rawURL != "" && (host != "" || port != 0):
		return scope.Target{}, "url 与 host/port 只能二选一"
	case rawURL != "":
		target, err := scope.TargetFromURL(rawURL)
		if err != nil {
			return scope.Target{}, "url 非法：" + err.Error()
		}
		return target, ""
	case host != "":
		if port < 1 || port > 65535 {
			return scope.Target{}, "port 必须是 1..65535 的整数"
		}
		target, err := scope.TargetFromHostPort(host, port)
		if err != nil {
			return scope.Target{}, "host 非法：" + err.Error()
		}
		return target, ""
	default:
		return scope.Target{}, "必须提供 url，或 host + port"
	}
}

// resolveScopeCheckTarget fills IPs for hostname targets so lab/authorized checks
// reflect what the access layers would do. Resolution failure leaves IPs empty and
// the decision layer fails closed for lab/authorized. Literal IPs skip DNS.
func resolveScopeCheckTarget(ctx context.Context, target scope.Target) scope.Target {
	if len(target.IPs) > 0 || target.Host == "" {
		return target
	}
	if addr, err := netip.ParseAddr(target.Host); err == nil {
		target.IPs = []netip.Addr{addr.Unmap()}
		return target
	}
	resolveCtx, cancel := context.WithTimeout(ctx, scopeAPICheckTimeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", target.Host)
	if err != nil {
		return target
	}
	target.IPs = addrs
	return target
}
