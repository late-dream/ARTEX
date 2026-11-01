// Package enrich is the engine-side (non-AI) asset auto-completion layer described
// in docs/资产模型与自动关联设计.md §5: an async worker pool that resolves domains
// (dnsx) and probes web assets (HTTP, through the recording proxy) and writes the
// results back into the asset graph — creating IP/port nodes, resolves/exposes
// edges, and filling attrs.dns / attrs.http. DNS is ungated; HTTP probing is gated
// by RoE (§5.2).
package enrich

import (
	"context"
	"crypto/tls"
	"errors"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scope"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

type jobKind int

const (
	jobDNS  jobKind = iota // resolve a domain
	jobHTTP                // probe a web asset (site)
)

type job struct {
	kind jobKind
	id   int64  // asset id (domain for DNS, site for HTTP)
	arg  string // host (DNS) or url (HTTP)
}

// Engine owns the resolver, the proxy-routed HTTP client, and the worker pool.
type Engine struct {
	as     *db.AssetStore
	resolv *dnsx.DNSX
	client *http.Client
	// proxy returns the dynamic egress-proxy address for HTTP probes (manager:
	// Manager.ProxyAddr — the recording MITM with capture on, the global egress
	// proxy with capture off); evaluated per request so the capture toggle applies
	// live and "" = direct. It now only drives the scope-off client: scope probes
	// use scopeProxy below, because this accessor may expose a proxy that does not
	// enforce scope (the global egress proxy).
	proxy func() string
	// scopeProxy is the injected accessor for scope-enforced probe proxies. The
	// manager injects one that returns the recording MITM address only while
	// traffic capture is on, so a scope probe can never fall back to the global
	// egress proxy (which does not enforce scope). Atomic because SetScopeProxy
	// runs after construction while workers may already be probing. Nil = not
	// injected: legacy unit tests fall back to proxy (test-only; production always
	// injects it in NewManager).
	scopeProxy atomic.Pointer[func() string]
	// scope is the process-wide RoE runtime. Atomic, mirroring traffic/guard: the
	// manager injects it once, policy hot-update stays inside the Runtime.
	scope atomic.Pointer[scope.Runtime]
	// scopeResolver resolves probe hostnames for the preflight; nil = system
	// resolver. Tests inject a fake so they never touch real DNS.
	scopeResolver scopeResolverFunc
	// scopeDNSCache caches preflight lookups (success 30s / failure 5s).
	scopeDNSCacheMu sync.Mutex
	scopeDNSCache   map[string]scopeDNSCacheEntry

	jobs   chan job
	cool   sync.Map // dedup/cooldown: "kind:id" -> time.Time (last run)
	once   sync.Once
	closed chan struct{}
}

const (
	cooldown    = 5 * time.Minute
	httpTimeout = 12 * time.Second
	queueSize   = 1024
)

// New builds the engine. proxy() returns the dynamic egress-proxy address used by
// the scope-off probe client (so probes land in the traffic store when capture is
// on); it is evaluated per request so the runtime traffic-capture toggle takes
// effect live; "" = direct. Scope-enforced probes prefer the accessor injected via
// SetScopeProxy over it. Returns a usable engine even if the resolver fails to
// init (DNS becomes a no-op).
func New(as *db.AssetStore, proxy func() string, workers int) *Engine {
	if workers <= 0 {
		workers = 4
	}
	resolv, err := dnsx.New(dnsx.Options{
		BaseResolvers: dnsx.DefaultResolvers,
		MaxRetries:    3,
		QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
		Timeout:       4 * time.Second,
	})
	if err != nil {
		log.Printf("[enrich] dnsx 初始化失败，DNS 解析停用：%v", err)
		resolv = nil
	}
	e := &Engine{
		as:     as,
		resolv: resolv,
		client: buildClient(proxy),
		proxy:  proxy,
		jobs:   make(chan job, queueSize),
		closed: make(chan struct{}),
	}
	for i := 0; i < workers; i++ {
		go e.worker()
	}
	return e
}

// buildClient returns an HTTP client that dials via the recording proxy (resolved
// per-request via proxy(), so the traffic-capture toggle applies live) and skips
// TLS verification (the proxy re-signs with its MITM CA; targets are often
// self-signed — this is a pentest probe).
func buildClient(proxy func() string) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: httpTimeout,
	}
	if proxy != nil {
		tr.Proxy = func(*http.Request) (*url.URL, error) {
			p := proxy()
			if p == "" {
				return nil, nil // direct
			}
			return url.Parse(p)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   httpTimeout,
		// cap redirects; keep them within scope by re-checking at probe time
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ResolveDomain enqueues a DNS resolution for a domain asset (ungated). host is the
// FQDN. No-op for an empty engine.
func (e *Engine) ResolveDomain(id int64, host string) { e.enqueue(job{jobDNS, id, host}) }

// ProbeSite enqueues an HTTP probe for a web-asset (site). rawURL is the site URL.
func (e *Engine) ProbeSite(id int64, rawURL string) { e.enqueue(job{jobHTTP, id, rawURL}) }

func (e *Engine) enqueue(j job) {
	if e == nil || id0(j.id) || j.arg == "" {
		return
	}
	select {
	case e.jobs <- j:
	default: // queue full → drop (best-effort enrichment)
		log.Printf("[enrich] 队列已满，丢弃任务 kind=%d id=%d", j.kind, j.id)
	}
}

func id0(id int64) bool { return id <= 0 }

// Close stops the workers (idempotent).
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() { close(e.closed) })
}

func (e *Engine) worker() {
	for {
		select {
		case <-e.closed:
			return
		case j := <-e.jobs:
			if e.onCooldown(j) {
				continue
			}
			switch j.kind {
			case jobDNS:
				e.doDNS(j.id, j.arg)
			case jobHTTP:
				e.doHTTP(j.id, j.arg)
			}
		}
	}
}

// onCooldown returns true (skip) if this (kind,id) ran within the cooldown window.
func (e *Engine) onCooldown(j job) bool {
	key := string(rune(j.kind)) + ":" + itoa(j.id)
	if v, ok := e.cool.Load(key); ok {
		if t, ok := v.(time.Time); ok && time.Since(t) < cooldown {
			return true
		}
	}
	e.cool.Store(key, time.Now())
	return false
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---- DNS ----

func (e *Engine) doDNS(id int64, host string) {
	if e.resolv == nil {
		return
	}
	data, err := e.resolv.QueryMultiple(host)
	if err != nil || data == nil {
		return
	}
	ips := uniq(append(append([]string{}, data.A...), data.AAAA...))
	// Upsert resolved IPs into the asset store.
	for _, ip := range ips {
		_, _ = e.as.UpsertIP(db.UpsertIPReq{
			IP:           ip,
			BoundDomains: []string{host},
		})
	}
	// Record A records as subdomains if host looks like a subdomain.
	for _, a := range data.A {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "A",
			RecordValue: []string{a},
		})
	}
	for _, aaaa := range data.AAAA {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "AAAA",
			RecordValue: []string{aaaa},
		})
	}
	for _, cname := range data.CNAME {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "CNAME",
			RecordValue: []string{cname},
		})
	}
}

// ---- HTTP probe ----

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// httpProbe is the subset of a probe result written into the asset graph. Split
// out from doHTTP so scope/enforcement tests can exercise the request path without
// a live AssetStore.
type httpProbe struct {
	statusCode int
	bodyLen    int64
	title      string
}

func (e *Engine) doHTTP(id int64, rawURL string) {
	res, ok := e.probe(context.Background(), rawURL)
	if !ok {
		return
	}
	statusCode, bodyLen := res.statusCode, res.bodyLen
	_, _ = e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:           rawURL,
		StatusCode:    &statusCode,
		ContentLength: &bodyLen,
		PageTitle:     res.title,
	})
}

// probe performs the HTTP request after the scope preflight and client selection.
// When scope is active and the recording proxy is unavailable, it refuses to dial
// directly: a direct probe would bypass the only enforced network boundary.
func (e *Engine) probe(ctx context.Context, rawURL string) (httpProbe, bool) {
	host := hostOf(rawURL)
	if host == "" {
		return httpProbe{}, false
	}
	if !e.scopeCheckURL(ctx, rawURL) {
		return httpProbe{}, false
	}
	client, ok := e.probeClient(rawURL)
	if !ok {
		return httpProbe{}, false
	}
	req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if err != nil {
		return httpProbe{}, false
	}
	req.Header.Set("User-Agent", "artex-enrich/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return httpProbe{}, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // cap 1 MiB
	return httpProbe{
		statusCode: resp.StatusCode,
		bodyLen:    int64(len(body)),
		title:      extractTitle(body),
	}, true
}

// probeClient picks the client for one probe. With scope off (or unattached) the
// existing dynamic-proxy client is kept unchanged. With scope on, the probe must
// go through the recording proxy — the only network layer that enforces scope on
// the actual request — so the client is pinned to the scope proxy's current
// address. When no recording proxy is available the probe is skipped fail-closed
// instead of dialing the target or the global egress proxy directly.
func (e *Engine) probeClient(rawURL string) (*http.Client, bool) {
	rt := e.scopeRuntime()
	if rt == nil || rt.Policy().Mode == scope.ModeOff {
		return e.client, true
	}
	addr, injected := e.scopeProxyAddr()
	if !injected {
		// Test-only compatibility fallback: unit tests that build an Engine
		// directly (no manager) still hand in proxy. Production always injects
		// SetScopeProxy in NewManager, and that accessor returns "" when it cannot
		// offer a scope-enforcing proxy — never the global egress proxy.
		if e.proxy != nil {
			addr = e.proxy()
		}
	}
	if addr == "" {
		log.Printf("[enrich] 记录代理不可用（capture 关闭或未启动），跳过 HTTP 探活（避免绕过 scope 网络边界）：%s", rawURL)
		return nil, false
	}
	pu, err := url.Parse(addr)
	if err != nil {
		log.Printf("[enrich] 记录代理地址无效，跳过 HTTP 探活：%s（%v）", rawURL, err)
		return nil, false
	}
	if e.client == nil || e.client.Transport == nil {
		return nil, false
	}
	base, ok := e.client.Transport.(*http.Transport)
	if !ok || base == nil {
		return nil, false
	}
	tr := base.Clone()
	// Pin this probe to the proxy as evaluated now; re-reading the dynamic toggle
	// per request could route it direct after the scope-relevant proxy check.
	tr.Proxy = http.ProxyURL(pu)
	return &http.Client{
		Transport: tr,
		Timeout:   httpTimeout,
		// Keep probes redirect-free: every hop would otherwise need its own scope
		// decision, and asset enrichment only needs the first response.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, true
}

// ---- scope enforcement for probes ----

const (
	// scopeResolveBudget bounds the preflight DNS lookup; the probe itself keeps
	// its own 12s client timeout.
	scopeResolveBudget = 2 * time.Second
	scopeDNSCacheTTL   = 30 * time.Second
	scopeDNSNegTTL     = 5 * time.Second
)

type scopeResolverFunc func(ctx context.Context, host string) ([]netip.Addr, error)

var defaultScopeResolver scopeResolverFunc = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

type scopeDNSCacheEntry struct {
	addrs   []netip.Addr
	err     error
	expires time.Time
}

// SetScope injects the process-wide RoE runtime (nil-safe, mirrors traffic/guard).
func (e *Engine) SetScope(rt *scope.Runtime) {
	if e == nil {
		return
	}
	e.scope.Store(rt)
}

// SetScopeProxy injects the recording-proxy accessor used by scope-enforced HTTP
// probes (nil-safe). The manager passes a closure that returns the recording MITM
// address only while traffic capture is on and "" otherwise; probeClient then
// fails closed instead of probing through the global egress proxy, which does not
// enforce scope. Passing nil clears a previous injection.
func (e *Engine) SetScopeProxy(fn func() string) {
	if e == nil {
		return
	}
	if fn == nil {
		e.scopeProxy.Store(nil)
		return
	}
	e.scopeProxy.Store(&fn)
}

// scopeProxyAddr evaluates the injected scope-proxy accessor. injected=false means
// none was set (legacy tests; production always injects one in NewManager).
func (e *Engine) scopeProxyAddr() (addr string, injected bool) {
	if e == nil {
		return "", false
	}
	fn := e.scopeProxy.Load()
	if fn == nil || *fn == nil {
		return "", false
	}
	return (*fn)(), true
}

func (e *Engine) scopeRuntime() *scope.Runtime {
	if e == nil {
		return nil
	}
	return e.scope.Load()
}

func (e *Engine) lookupScopeHost(ctx context.Context, host string) ([]netip.Addr, error) {
	now := time.Now()
	e.scopeDNSCacheMu.Lock()
	if entry, ok := e.scopeDNSCache[host]; ok {
		if now.Before(entry.expires) {
			addrs := append([]netip.Addr(nil), entry.addrs...)
			e.scopeDNSCacheMu.Unlock()
			return addrs, entry.err
		}
		delete(e.scopeDNSCache, host)
	}
	e.scopeDNSCacheMu.Unlock()

	resolve := e.scopeResolver
	if resolve == nil {
		resolve = defaultScopeResolver
	}
	addrs, err := resolve(ctx, host)

	e.scopeDNSCacheMu.Lock()
	if e.scopeDNSCache == nil {
		e.scopeDNSCache = make(map[string]scopeDNSCacheEntry)
	}
	switch {
	case err == nil:
		e.scopeDNSCache[host] = scopeDNSCacheEntry{
			addrs:   append([]netip.Addr(nil), addrs...),
			expires: now.Add(scopeDNSCacheTTL),
		}
	case !errors.Is(err, context.Canceled):
		e.scopeDNSCache[host] = scopeDNSCacheEntry{err: err, expires: now.Add(scopeDNSNegTTL)}
	}
	e.scopeDNSCacheMu.Unlock()
	return addrs, err
}

func (e *Engine) resolveScopeTarget(ctx context.Context, target scope.Target) scope.Target {
	if len(target.IPs) > 0 || target.Host == "" {
		return target
	}
	if addr, err := netip.ParseAddr(target.Host); err == nil {
		target.IPs = []netip.Addr{scopeUnzoned(addr)}
		return target
	}
	ips, err := e.lookupScopeHost(ctx, target.Host)
	if err != nil {
		return target
	}
	target.IPs = ips
	return target
}

// scopeCheckURL resolves the probe host and judges it. false = skip the probe.
// DNS failures leave IPs empty and the decision layer fails closed where the mode
// requires it (lab/authorized), matching guard/proxy/http-tool semantics.
func (e *Engine) scopeCheckURL(ctx context.Context, rawURL string) bool {
	rt := e.scopeRuntime()
	if rt == nil {
		return true
	}
	target, err := scope.TargetFromURL(rawURL)
	if err != nil {
		log.Printf("[enrich] 跳过 HTTP 探活：目标非法 %s（%v）", hostOf(rawURL), err)
		return false
	}
	resolveCtx, cancel := context.WithTimeout(ctx, scopeResolveBudget)
	resolved := e.resolveScopeTarget(resolveCtx, target)
	cancel()
	decision, _ := rt.Evaluate(resolved, time.Now())
	if decision.Allow {
		return true
	}
	log.Printf("[enrich] 跳过 HTTP 探活（scope 拒绝）：%s（%s）", resolved.Host, decision.Code)
	return false
}

func scopeUnzoned(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	if addr.Zone() != "" {
		addr = addr.WithZone("")
	}
	return addr
}

func extractTitle(body []byte) string {
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(string(m[1])))
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func isBlank(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case float64:
		return x == 0
	case int:
		return x == 0
	}
	return false
}

func uniq(in []string) []string {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
