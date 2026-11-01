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
package server

import (
	"context"
	"encoding/json"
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
	scopeAPIAuditDefault = 50
	scopeAPIAuditMax     = 2000 // Recorder 环形缓冲容量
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
		"mode":   string(p.Mode),
		"digest": rt.Digest(),
		"policy": p,
		"stats":  scopeAPIStats{Allow: allow, Deny: deny},
		"path":   s.m.ScopePath(),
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

// scopeAudit returns the most recent audit entries (newest first).
func (s *Server) scopeAudit(w http.ResponseWriter, r *http.Request) {
	rt := s.m.Scope()
	if rt == nil {
		writeErr(w, http.StatusInternalServerError, "scope 运行时未初始化")
		return
	}
	limit := scopeAPIAuditDefault
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > scopeAPIAuditMax {
			writeErr(w, http.StatusBadRequest, "limit 必须是 1..2000 的整数")
			return
		}
		limit = n
	}
	rec := rt.Recorder()
	entries := []scope.Entry{}
	if rec != nil {
		entries = rec.Recent(limit)
	}
	writeJSON(w, http.StatusOK, entries)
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
