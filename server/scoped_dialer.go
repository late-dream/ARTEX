package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/scope"
)

// 直连 HTTP 工具的 scope 强制（docs/scope-design.md §9）：
//  1. 预检（scopeTargetForURL）在 client.Do 之前判定，错误可读、快速失败；
//  2. 直连拨号层（scopeDialContext）只连**预检判定过的 IP**：预检把解析结果
//     pin 进请求 ctx，拨号层不再二次解析，因此不存在「判定后 DNS 答案又变化」
//     导致判定地址 ≠ 连接地址的 TOCTOU，也不会因多 A/轮询 DNS 在缓存窗口内
//     变化而误拒（off 模式同样不误拒）。
//  3. 进程环境里的 HTTP(S)_PROXY 会让 Transport 把**代理地址**传给 DialContext；
//     拨号地址与 pin 的 host 不一致时判定为代理路径：预检仍执行，但拨号层不再
//     用目标 pin 去判代理 IP（与 spec.proxy 路径同语义：该路径只有预检，记录
//     代理在链路上时由代理层二次强制）。详见 docs/safety.md §2.2/§3.1。
//  4. HTTP 层的拒绝写 scope 审计（layer="http"，与 proxy 一致只记 deny），
//     task_id/agent/method/tool/digest 与判定同源。

const (
	// scopeResolveBudget bounds the preflight DNS lookup. The HTTP tool itself has
	// its own timeout; 2s keeps a dead resolver from eating the whole tool budget.
	scopeResolveBudget = 2 * time.Second
	// scopeDNSCacheTTL caches successful preflight lookups (same host keep-alive /
	// repeated tool calls). The dialer dials the pinned IPs, so this cache never
	// weakens the authoritative boundary.
	scopeDNSCacheTTL = 30 * time.Second
	// scopeDNSNegativeTTL briefly caches failures so a dead host does not pay the
	// 2s budget on every tool call.
	scopeDNSNegativeTTL = 5 * time.Second

	// scopeBlockPrefix frames denials as platform governance (same wording family
	// as guard.systemBlockMessage) so the model does not read them as a target-side
	// 403/WAF and try to bypass.
	scopeBlockPrefix = "【ARTEX 平台管控·非目标防御】"
)

// errScopeDenied marks policy denials so runHTTPTool can frame a dial-time refusal
// as platform governance instead of "请求失败" (a target/transport error).
var errScopeDenied = errors.New("scope denied")

// scopeDenialError is a denial with a clean, user-facing message while still
// matching errors.Is(err, errScopeDenied) through the dial/TLS error chain.
type scopeDenialError struct {
	message string
	cause   error // original parse error, when the target was malformed
}

func (e *scopeDenialError) Error() string { return e.message }
func (e *scopeDenialError) Unwrap() error { return e.cause }
func (e *scopeDenialError) Is(target error) bool {
	return target == errScopeDenied
}

// scopeResolverFunc resolves a hostname for the HTTP-tool preflight.
type scopeResolverFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// defaultScopeResolver is the production resolver; tests inject a fake through
// Server.scopeResolver and never touch real DNS.
var defaultScopeResolver scopeResolverFunc = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// scopeDirectDialer is the real connector used after the scope check accepts the
// resolved IP; timeouts mirror http.DefaultTransport's dialer.
var scopeDirectDialer = &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}

// ---- HTTP-layer audit metadata (layer="http") ----
//
// The HTTP tool's name is known in buildCustomTool's closure and its method in
// runHTTPTool; both are carried in ctx so a dial-time denial (which happens deep in
// net/http's transport) can write the same audit identity as the preflight one.

type scopeHTTPMeta struct {
	tool   string
	method string
}

type scopeHTTPMetaKey struct{}

// withScopeHTTPTool records the custom tool's name in ctx (called by the tool
// builder before runHTTPTool). Unknown callers default to tool "http".
func withScopeHTTPTool(ctx context.Context, tool string) context.Context {
	meta, _ := ctx.Value(scopeHTTPMetaKey{}).(scopeHTTPMeta)
	meta.tool = tool
	return context.WithValue(ctx, scopeHTTPMetaKey{}, meta)
}

// withScopeHTTPMeta records tool+method for this HTTP tool invocation.
func withScopeHTTPMeta(ctx context.Context, tool, method string) context.Context {
	return context.WithValue(ctx, scopeHTTPMetaKey{}, scopeHTTPMeta{tool: tool, method: method})
}

func scopeHTTPMetaFrom(ctx context.Context) (tool, method string) {
	meta, _ := ctx.Value(scopeHTTPMetaKey{}).(scopeHTTPMeta)
	tool, method = meta.tool, meta.method
	if tool == "" {
		tool = "http"
	}
	return tool, method
}

// appendScopeHTTPEntry records one HTTP-layer denial in the shared scope audit.
// Targets are sanitized by the Recorder (userinfo/query stripped). Allows are not
// recorded here: the proxy layer also records denials only, and guard records the
// call-level allow/block pair.
func (s *Server) appendScopeHTTPEntry(ctx context.Context, decision scope.Decision, digest, target string) {
	rt := s.scopeRuntime()
	if rt == nil {
		return
	}
	rec := rt.Recorder()
	if rec == nil {
		return
	}
	tool, method := scopeHTTPMetaFrom(ctx)
	taskID, agent := intercept.TaskInfoFromContext(ctx)
	rec.Append(scope.Entry{
		TaskID:       taskID,
		Agent:        agent,
		Layer:        scope.LayerHTTP,
		Tool:         tool,
		Method:       method,
		Target:       target,
		Decision:     scope.DecisionDeny,
		Code:         decision.Code,
		Reason:       decision.Reason,
		PolicyDigest: digest,
	})
}

type scopeDNSCacheEntry struct {
	addrs   []netip.Addr
	err     error
	expires time.Time
}

// scopeRuntime returns the process-wide scope runtime, or nil when the server was
// built without a manager (existing unit tests) or scope was not initialized.
func (s *Server) scopeRuntime() *scope.Runtime {
	if s == nil || s.m == nil {
		return nil
	}
	return s.m.Scope()
}

// lookupScopeHost resolves host through the injectable resolver with a TTL cache.
// Caller cancellation is not cached; real failures (including deadline) are cached
// briefly so repeated tool calls to a broken host stay fast.
func (s *Server) lookupScopeHost(ctx context.Context, host string) ([]netip.Addr, error) {
	now := time.Now()
	s.scopeDNSCacheMu.Lock()
	if entry, ok := s.scopeDNSCache[host]; ok {
		if now.Before(entry.expires) {
			addrs := append([]netip.Addr(nil), entry.addrs...)
			s.scopeDNSCacheMu.Unlock()
			return addrs, entry.err
		}
		delete(s.scopeDNSCache, host)
	}
	s.scopeDNSCacheMu.Unlock()

	resolve := s.scopeResolver
	if resolve == nil {
		resolve = defaultScopeResolver
	}
	addrs, err := resolve(ctx, host)

	s.scopeDNSCacheMu.Lock()
	if s.scopeDNSCache == nil {
		s.scopeDNSCache = make(map[string]scopeDNSCacheEntry)
	}
	switch {
	case err == nil:
		s.scopeDNSCache[host] = scopeDNSCacheEntry{
			addrs:   append([]netip.Addr(nil), addrs...),
			expires: now.Add(scopeDNSCacheTTL),
		}
	case !errors.Is(err, context.Canceled):
		s.scopeDNSCache[host] = scopeDNSCacheEntry{err: err, expires: now.Add(scopeDNSNegativeTTL)}
	}
	s.scopeDNSCacheMu.Unlock()
	return addrs, err
}

// resolveScopeTarget fills Target.IPs: literal IPs are filled without DNS, hostnames
// go through the injectable resolver. A failure leaves IPs empty and the decision
// layer fails closed where the mode requires it (same rule as guard/proxy paths).
func (s *Server) resolveScopeTarget(ctx context.Context, target scope.Target) scope.Target {
	if len(target.IPs) > 0 || target.Host == "" {
		return target
	}
	if addr, err := netip.ParseAddr(target.Host); err == nil {
		target.IPs = []netip.Addr{unzonedAddr(addr)}
		return target
	}
	ips, err := s.lookupScopeHost(ctx, target.Host)
	if err != nil {
		return target
	}
	target.IPs = ips
	return target
}

// scopeCheckURL is the readable preflight used by tests: resolve the URL's host to
// IPs, then ask the scope runtime. A denial wraps errScopeDenied so callers can
// distinguish policy refusal from transport failure.
func (s *Server) scopeCheckURL(ctx context.Context, u *url.URL) error {
	_, err := s.scopeTargetForURL(ctx, u)
	return err
}

// scopeTargetForURL resolves+evaluates and returns the resolved target on allow.
// The resolved IPs are pinned into the request context so the direct dialer can
// require the actual connection to land on one of them (DNS-rebinding/TOCTOU
// closure) while still letting domain allow rules vouch for the host.
// A denial is written to the scope audit (layer="http") here, so preflight,
// redirect-hop and dial denials are all reconstructable from one place.
func (s *Server) scopeTargetForURL(ctx context.Context, u *url.URL) (scope.Target, error) {
	rt := s.scopeRuntime()
	if rt == nil || u == nil {
		return scope.Target{}, nil
	}
	rawURL := u.String()
	target, parseErr := scope.TargetFromURL(rawURL)
	if parseErr != nil {
		// Malformed absolute URL: still let the decision layer produce the code
		// (deny_invalid_target) instead of inventing one here.
		target = scope.Target{URL: rawURL}
	}
	resolveCtx, cancel := context.WithTimeout(ctx, scopeResolveBudget)
	resolved := s.resolveScopeTarget(resolveCtx, target)
	cancel()

	decision, digest := rt.Evaluate(resolved, time.Now())
	if decision.Allow {
		return resolved, nil
	}
	s.appendScopeHTTPEntry(ctx, decision, digest, rawURL)
	host := resolved.Host
	if host == "" {
		host = u.Hostname()
	}
	if host == "" {
		host = rawURL
	}
	return scope.Target{}, &scopeDenialError{
		message: fmt.Sprintf("目标不在授权范围内: %s（%s）", host, decision.Code),
		cause:   parseErr,
	}
}

// scopePin is the preflight's answer for one request/redirect hop: the host that
// was authorized and the exact IPs DNS returned for it at decision time. The
// dialer connects only to these IPs, so the address we judged is exactly the
// address we connect to (and no second lookup can rotate the answer).
type scopePin struct {
	host string
	ips  []netip.Addr
}

type scopePinKey struct{}

// withScopePin attaches the resolved IP set to ctx when there is something to pin.
// No IPs (e.g. off-mode DNS failure) clears any pin inherited from a previous
// redirect hop, so the dialer falls back to the IP-literal check.
func withScopePin(ctx context.Context, target scope.Target) context.Context {
	if target.Host == "" || len(target.IPs) == 0 {
		return context.WithValue(ctx, scopePinKey{}, (*scopePin)(nil))
	}
	ips := make([]netip.Addr, 0, len(target.IPs))
	for _, ip := range target.IPs {
		ips = append(ips, unzonedAddr(ip))
	}
	return context.WithValue(ctx, scopePinKey{}, &scopePin{host: target.Host, ips: ips})
}

func scopePinFrom(ctx context.Context) (*scopePin, bool) {
	pin, ok := ctx.Value(scopePinKey{}).(*scopePin)
	return pin, ok && pin != nil && len(pin.ips) > 0
}

func pinContains(pin *scopePin, ip netip.Addr) bool {
	for _, allowed := range pin.ips {
		if allowed == ip {
			return true
		}
	}
	return false
}

// sameScopeHost reports whether a DialContext host is the pinned target host (not
// an environment/third-party proxy address). Hostnames compare equal-fold and IP
// literals compare by value (IPv4-mapped / zone differences ignored).
func sameScopeHost(dialHost, pinHost string) bool {
	a := strings.TrimSuffix(strings.TrimSpace(dialHost), ".")
	b := strings.TrimSuffix(strings.TrimSpace(pinHost), ".")
	if a == "" || b == "" {
		return false
	}
	if strings.EqualFold(a, b) {
		return true
	}
	ia, errA := netip.ParseAddr(a)
	ib, errB := netip.ParseAddr(b)
	return errA == nil && errB == nil && unzonedAddr(ia) == unzonedAddr(ib)
}

// scopeDialCheck judges an already-resolved IP:port without connecting. It is the
// decision half used by tests; production dialing goes through scopeDialContext.
func (s *Server) scopeDialCheck(ctx context.Context, network, address string) error {
	if s.scopeRuntime() == nil {
		return nil
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil // the HTTP transport dials TCP; leave other networks alone
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil // malformed address: net.Dialer will report it with its own error
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil
	}
	return s.scopeDialIPCheck(ctx, unzonedAddr(ip), port, address)
}

// scopeDialIPCheck is the single-IP decision used before connecting. When the
// request carries a preflight pin, the dialed IP must be one of the pinned IPs and
// the policy is re-evaluated with the original Host so authorized domain allow
// rules still work; without a pin it falls back to the IP literal. A denial is
// written to the scope audit (layer="http").
func (s *Server) scopeDialIPCheck(ctx context.Context, addr netip.Addr, port int, display string) error {
	rt := s.scopeRuntime()
	if rt == nil {
		return nil
	}
	if pin, hasPin := scopePinFrom(ctx); hasPin {
		if !pinContains(pin, addr) {
			denial := scope.Decision{
				Allow:  false,
				Code:   "deny_ip_mismatch",
				Reason: fmt.Sprintf("拨号地址 %s 不在预检解析结果内", addr),
			}
			// No decision was made for this IP; use the current snapshot digest so
			// the audit row still says which policy the process was running.
			_, digest := rt.Evaluate(scope.Target{Host: pin.host, IPs: []netip.Addr{addr}, Port: port}, time.Now())
			s.appendScopeHTTPEntry(ctx, denial, digest, display)
			return &scopeDenialError{
				message: fmt.Sprintf("目标不在授权范围内: %s（deny_ip_mismatch）", display),
			}
		}
		decision, digest := rt.Evaluate(scope.Target{Host: pin.host, IPs: []netip.Addr{addr}, Port: port}, time.Now())
		if decision.Allow {
			return nil
		}
		s.appendScopeHTTPEntry(ctx, decision, digest, display)
		return &scopeDenialError{
			message: fmt.Sprintf("目标不在授权范围内: %s（%s）", display, decision.Code),
		}
	}

	// No pin (scope check not used, or DNS gave no IPs): judge the literal IP.
	// scope.Target requires a non-empty Host, so use the IP literal as Host.
	decision, digest := rt.Evaluate(scope.Target{Host: addr.String(), IPs: []netip.Addr{addr}, Port: port}, time.Now())
	if decision.Allow {
		return nil
	}
	s.appendScopeHTTPEntry(ctx, decision, digest, display)
	return &scopeDenialError{
		message: fmt.Sprintf("目标不在授权范围内: %s（%s）", display, decision.Code),
	}
}

// scopeDialContext is the direct path's transport DialContext.
//
// Pinned request hop: the transport passes the target hostname; we dial ONLY the
// IPs the preflight judged (no second DNS lookup), so a rotated/multi-A answer can
// neither confuse the verdict nor silently change the connected address.
//
// Proxy hop: when the process environment has HTTP(S)_PROXY, net/http passes the
// proxy address here instead of the target. The host is then not the pinned host;
// preflight already judged the target URL and this path is preflight-only (same as
// spec.proxy), so the dial layer must not judge the proxy IP as the target (doing
// so would deny every request with deny_ip_mismatch, including in off mode).
func (s *Server) scopeDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if s.scopeRuntime() == nil || (network != "tcp" && network != "tcp4" && network != "tcp6") {
		return scopeDirectDialer.DialContext(ctx, network, address)
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return scopeDirectDialer.DialContext(ctx, network, address)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return scopeDirectDialer.DialContext(ctx, network, address)
	}

	if pin, hasPin := scopePinFrom(ctx); hasPin {
		if sameScopeHost(host, pin.host) {
			return s.dialScopeIPs(ctx, network, portStr, port, pin.ips, address)
		}
		return scopeDirectDialer.DialContext(ctx, network, address)
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		addr := unzonedAddr(ip)
		if err := s.scopeDialIPCheck(ctx, addr, port, address); err != nil {
			return nil, err
		}
		return scopeDirectDialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), portStr))
	}

	// No pin: the preflight could not resolve this host (e.g. a transient DNS
	// failure in off mode). Resolve once here and judge each literal IP; this is the
	// documented fallback and does not affect the normal pinned path.
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err // DNS failure is a transport error, not a scope denial
	}
	return s.dialScopeIPs(ctx, network, portStr, port, ips, address)
}

// dialScopeIPs judges each candidate IP, then dials the first allowed one by IP
// literal (the address judged is exactly the address connected).
func (s *Server) dialScopeIPs(ctx context.Context, network, portStr string, port int, ips []netip.Addr, display string) (net.Conn, error) {
	var (
		denial      error
		attempted   bool
		lastDialErr error
	)
	for _, ip := range ips {
		addr := unzonedAddr(ip)
		if checkErr := s.scopeDialIPCheck(ctx, addr, port, display); checkErr != nil {
			if denial == nil {
				denial = checkErr
			}
			continue
		}
		attempted = true
		conn, dialErr := scopeDirectDialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), portStr))
		if dialErr == nil {
			return conn, nil
		}
		lastDialErr = dialErr
	}
	if attempted && lastDialErr != nil {
		return nil, lastDialErr
	}
	if denial != nil {
		return nil, denial
	}
	return nil, fmt.Errorf("dial %s: 没有可用的解析地址", display)
}

// scopeCheckRedirect re-runs the preflight for every redirect hop and pins the
// hop's resolved IPs for the direct dialer. Without it, only the first URL was
// judged and a redirect could leave scope (the proxy path has no dial-time check
// of its own). The 10-hop cap matches net/http's default, which we replace.
func (s *Server) scopeCheckRedirect() func(next *http.Request, via []*http.Request) error {
	return func(next *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if next == nil || next.URL == nil {
			return nil
		}
		target, err := s.scopeTargetForURL(next.Context(), next.URL)
		if err != nil {
			return err
		}
		*next = *next.WithContext(withScopePin(next.Context(), target))
		return nil
	}
}

// scopeDirectTransport returns a scope-enforcing transport for the direct path, or
// nil when scope is not attached. It MUST be a Clone of http.DefaultTransport: the
// direct path relies on its ProxyFromEnvironment, ForceAttemptHTTP2 and pool
// settings, and a bare &http.Transport{} would silently stop honoring HTTP_PROXY.
// When an environment proxy is in effect, the dial layer sees the proxy address and
// skips pin enforcement (preflight-only path, documented in safety.md §2.2).
func (s *Server) scopeDirectTransport() *http.Transport {
	if s.scopeRuntime() == nil {
		return nil
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok || base == nil {
		return nil
	}
	tr := base.Clone()
	tr.DialContext = s.scopeDialContext
	return tr
}

// unzonedAddr strips the IPv6 zone (e.g. fe80::1%eth0) so prefix/ip rules compare
// on the address itself; zones are link-local plumbing, not scope semantics.
func unzonedAddr(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	if addr.Zone() != "" {
		addr = addr.WithZone("")
	}
	return addr
}
