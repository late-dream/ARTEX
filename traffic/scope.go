package traffic

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/scope"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const (
	// scopeProxyResolveBudget bounds DNS for one proxy-side judgment. The proxy
	// goroutine is per-request, so a 2s worst case only delays that request.
	scopeProxyResolveBudget = 2 * time.Second
	// scopeProxyDNSCacheTTL caches successful lookups so keep-alive traffic to one
	// host does not re-resolve every request (and a rebinding answer cannot flip
	// a verdict mid-conversation).
	scopeProxyDNSCacheTTL = 30 * time.Second
	// scopeProxyDNSNegativeTTL caches failures briefly: a dead/typo host must not
	// pay 2s on every request.
	scopeProxyDNSNegativeTTL = 5 * time.Second
)

// scopeResolverFunc resolves a hostname for proxy-side scope judgments.
type scopeResolverFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// defaultScopeResolver is the production resolver; tests inject a fake through
// Traffic.scopeResolver (same package) and never touch real DNS.
var defaultScopeResolver scopeResolverFunc = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

type scopeDNSCacheEntry struct {
	addrs   []netip.Addr
	err     error
	expires time.Time
}

// lookupScopeHost resolves host with a TTL cache. Failures caused by caller
// cancellation are not cached; real failures (including deadline) are cached for
// a short negative TTL.
func (t *Traffic) lookupScopeHost(ctx context.Context, host string) ([]netip.Addr, error) {
	now := time.Now()
	t.scopeDNSCacheMu.Lock()
	if entry, ok := t.scopeDNSCache[host]; ok {
		if now.Before(entry.expires) {
			addrs := append([]netip.Addr(nil), entry.addrs...)
			t.scopeDNSCacheMu.Unlock()
			return addrs, entry.err
		}
		delete(t.scopeDNSCache, host)
	}
	t.scopeDNSCacheMu.Unlock()

	resolve := t.scopeResolver
	if resolve == nil {
		resolve = defaultScopeResolver
	}
	addrs, err := resolve(ctx, host)

	t.scopeDNSCacheMu.Lock()
	if t.scopeDNSCache == nil {
		t.scopeDNSCache = make(map[string]scopeDNSCacheEntry)
	}
	switch {
	case err == nil:
		t.scopeDNSCache[host] = scopeDNSCacheEntry{
			addrs:   append([]netip.Addr(nil), addrs...),
			expires: now.Add(scopeProxyDNSCacheTTL),
		}
	case !errors.Is(err, context.Canceled):
		t.scopeDNSCache[host] = scopeDNSCacheEntry{err: err, expires: now.Add(scopeProxyDNSNegativeTTL)}
	}
	t.scopeDNSCacheMu.Unlock()
	return addrs, err
}

// resolveScopeTarget fills Target.IPs: literal IPs are filled without DNS
// (scope-design §9), hostnames go through the injectable resolver with the 2s
// budget. A failure leaves IPs empty and the decision layer fails closed where
// the mode requires it.
func (t *Traffic) resolveScopeTarget(ctx context.Context, target scope.Target) scope.Target {
	if len(target.IPs) > 0 || target.Host == "" {
		return target
	}
	if addr, err := netip.ParseAddr(target.Host); err == nil {
		target.IPs = []netip.Addr{addr.Unmap()}
		return target
	}
	ips, err := t.lookupScopeHost(ctx, target.Host)
	if err != nil {
		return target
	}
	target.IPs = ips
	return target
}

// shouldIntercept is the MITM decision for CONNECT tunnels. Scope denial wins
// over the passthrough fail-open list: a denied CONNECT must be MITM'd so
// sink.Requestheaders can answer with a 403 instead of silently tunnelling the
// connection. The scope pre-check deliberately does NO DNS (accept/handshake
// path must stay fast): unresolved hostnames in lab become deny_ip_mismatch and
// therefore force MITM, while an explicit domain allow rule still matches by
// host and keeps the host tunnelled.
func (t *Traffic) shouldIntercept(req *http.Request) bool {
	if t.scopeDeniedWithoutDNS(req) {
		return true
	}
	_, tunnel := t.pass.Load(hostOnly(req.Host))
	return !tunnel
}

// scopeDeniedWithoutDNS judges the CONNECT target with IPs left empty. It is
// only a "must MITM?" hint — the authoritative decision runs in Requestheaders
// with resolution.
func (t *Traffic) scopeDeniedWithoutDNS(req *http.Request) bool {
	if req == nil {
		return false
	}
	rt := t.Scope()
	if rt == nil {
		return false
	}
	target := connectTarget(req.Host)
	decision, _ := rt.Evaluate(target, time.Now())
	return !decision.Allow
}

// connectTarget builds a scope target from a CONNECT authority ("host:port").
// A malformed authority yields an empty Target, which the decision layer reports
// as deny_invalid_target (fail-closed).
func connectTarget(hostport string) scope.Target {
	host := hostOnly(hostport)
	port := 443
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host = strings.Trim(h, "[]")
		if n, convErr := strconv.Atoi(p); convErr == nil {
			port = n
		} else {
			port = 0
		}
	}
	target, err := scope.TargetFromHostPort(host, port)
	if err != nil {
		return scope.Target{}
	}
	return target
}

// ClientConnected disables go-mitmproxy's upstream-certificate lookup: the
// interception certificate is generated locally (lazy MITM) instead of dialing the
// upstream and completing a TLS handshake before any addon can judge the inner
// request. Without it (library default UpstreamCert=true), a scope-denied CONNECT
// would still connect to the unauthorized target (TCP + SNI) and could only fail
// with 502 when that upstream is unreachable; with lazy certs Requestheaders can
// answer the synthetic 403 with no upstream contact. (M4)
func (s *sink) ClientConnected(conn *mproxy.ClientConn) {
	if conn != nil {
		conn.UpstreamCert = false
	}
}

// Requestheaders is the network-layer enforcement point. It runs before the
// request body is buffered, which matters for two reasons:
//   - it fires for streamed requests too (Request is skipped entirely once
//     f.Stream is true, e.g. bodies >= the 5MB StreamLargeBodies default), so a
//     large POST cannot bypass the judgment;
//   - go-mitmproxy's reply path only copies body bytes from BodyReader once
//     f.Response is set, so the synthetic 403 must carry a BodyReader (not just
//     Body) and its own Content-Length.
//
// CONNECT flows also call Requestheaders in go-mitmproxy's entry path, but that
// response is never checked afterwards — judging them would only add audit rows
// and block nothing, so they are skipped here.
func (s *sink) Requestheaders(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Request.URL == nil {
		return
	}
	if strings.EqualFold(f.Request.Method, http.MethodConnect) {
		return
	}
	rt := s.t.Scope()
	if rt == nil {
		return // not attached: only this short-circuit skips judgment (never mode==off)
	}

	rawURL := f.Request.URL.String()
	target, err := scope.TargetFromURL(rawURL)
	if err != nil {
		// Malformed absolute URL: fail closed via deny_invalid_target.
		target = scope.Target{URL: rawURL}
	}
	ctx, cancel := context.WithTimeout(context.Background(), scopeProxyResolveBudget)
	resolved := s.t.resolveScopeTarget(ctx, target)
	cancel()
	// 判定用的 IP 同时记入 pin 表：上游拨号（pinproxy.go）只连这组地址，
	// 不会在判定之后重新解析出另一个答案（DNS rebinding / 答案轮换）。
	if s.t.pins != nil {
		s.t.pins.put(resolved.Host, resolved.Port, resolved.IPs)
	}

	decision, digest := rt.Evaluate(resolved, time.Now())
	if decision.Allow {
		return // keep the normal request/response path untouched
	}

	if rec := rt.Recorder(); rec != nil {
		rec.Append(scope.Entry{
			Layer:        scope.LayerProxy,
			Method:       f.Request.Method,
			Target:       rawURL,
			Decision:     scope.DecisionDeny,
			Code:         decision.Code,
			Reason:       decision.Reason,
			PolicyDigest: digest,
		})
	}
	log.Printf("[scope] 拦截 %s %s（%s）", f.Request.Method, rawURL, decision.Code)

	msg := proxyScopeBlockMessage(resolved, decision.Code)
	resp := &mproxy.Response{
		StatusCode: http.StatusForbidden,
		Header: http.Header{
			"Content-Type":   {"text/plain; charset=utf-8"},
			"Content-Length": {strconv.Itoa(len(msg))},
		},
		BodyReader: strings.NewReader(msg),
	}
	// WebSocket 升级请求走 attacker.ServeHTTP 的另一条分支：那条分支只写
	// Response.Body、不读 BodyReader，因此补一份 Body 保证 WS 拒绝也有正文
	// （普通请求路径不会同时写 Body 和 BodyReader，避免正文重复）。
	if strings.EqualFold(f.Request.Header.Get("Upgrade"), "websocket") {
		resp.Body = []byte(msg)
	}
	f.Response = resp
}

// proxyScopeBlockMessage frames a scope denial as platform governance rather
// than a target-side defense, exactly like guard.systemBlockMessage: otherwise
// the agent treats the 403 as a WAF/403 and tries to bypass it.
func proxyScopeBlockMessage(target scope.Target, code string) string {
	host := target.Host
	if host == "" {
		host = target.URL
	}
	if host == "" {
		host = "未知目标"
	}
	return fmt.Sprintf("【ARTEX 平台管控·非目标防御】此调用被平台拦截。原因：目标不在授权范围内: %s（%s）。此操作被禁止。", host, code)
}
