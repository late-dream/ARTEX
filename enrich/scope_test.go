package enrich

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/scope"
)

// newScopeEngine builds a probe engine with an injected scope runtime + fake
// resolver; proxy is the per-probe recording-proxy accessor (may return "").
func newScopeEngine(t *testing.T, mode scope.Mode, hosts map[string]string, proxy func() string) (*Engine, *atomic.Int32) {
	t.Helper()
	e := &Engine{
		proxy:  proxy,
		client: buildClient(proxy),
	}
	e.scope.Store(scope.NewRuntime(&scope.Policy{Version: 1, Mode: mode}, nil))
	var calls atomic.Int32
	e.scopeResolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		calls.Add(1)
		raw, ok := hosts[host]
		if !ok {
			return nil, fmt.Errorf("fake resolver: %q 未配置", host)
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("fake resolver: bad addr %q: %w", raw, err)
		}
		return []netip.Addr{addr}, nil
	}
	return e, &calls
}

// lab 下公网目标预检拒绝、私网目标放行；off 下普通公网放行但仍拒绝元数据。
func TestScopeCheckURLJudgesProbeTargets(t *testing.T) {
	e, _ := newScopeEngine(t, scope.ModeLab, map[string]string{
		"public.example": "1.1.1.1",
		"private.lab":    "10.0.0.5",
	}, func() string { return "" })
	ctx := context.Background()
	if e.scopeCheckURL(ctx, "http://public.example/") {
		t.Fatal("lab 下公网探测目标应被预检拒绝")
	}
	if !e.scopeCheckURL(ctx, "https://private.lab/") {
		t.Fatal("lab 下私网探测目标应放行")
	}

	off, _ := newScopeEngine(t, scope.ModeOff, nil, func() string { return "" })
	if !off.scopeCheckURL(ctx, "http://203.0.113.10/") {
		t.Fatal("off 模式普通公网探测目标应放行")
	}
	if off.scopeCheckURL(ctx, "http://169.254.169.254/latest/meta-data") {
		t.Fatal("off 模式仍应拒绝元数据探测目标")
	}
}

// 预检拒绝的探测不能碰到代理，更不能直连目标。
func TestProbeDeniedBeforeProxy(t *testing.T) {
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxySrv.Close()

	e, calls := newScopeEngine(t, scope.ModeLab, map[string]string{
		"blocked.example": "1.1.1.1",
	}, func() string { return proxySrv.URL })

	if _, ok := e.probe(context.Background(), "http://blocked.example/secret"); ok {
		t.Fatal("scope 拒绝的探测不应成功")
	}
	if got := proxyHits.Load(); got != 0 {
		t.Fatalf("scope 拒绝的探测不应请求代理，实际 %d 次", got)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("预检应只解析一次，实际 %d 次", got)
	}
}

// scope 生效但记录代理不可用时 fail-closed：不直连探测。
func TestProbeSkipsWithoutProxyWhenEnforced(t *testing.T) {
	e, _ := newScopeEngine(t, scope.ModeLab, map[string]string{
		"site.lab": "10.0.0.5",
	}, func() string { return "" })
	if _, ok := e.probe(context.Background(), "http://site.lab/"); ok {
		t.Fatal("记录代理不可用时不应直连探测（会绕过 scope 边界）")
	}
}

// scope 生效时探测必须走记录代理（由代理层按实际请求强制），且不受动态 proxy()
// 在请求时点变化影响（probeClient 固定本次探测的代理地址）。
func TestProbeRoutesThroughRecordingProxy(t *testing.T) {
	var proxyHits atomic.Int32
	var seenURL atomic.Value
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		seenURL.Store(r.URL.String())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer proxySrv.Close()

	// client 的动态 proxy 返回空（模拟 toggle 关闭），但 probe 的 proxy 访问器
	// 返回记录代理；probeClient 应固定使用后者。
	e, _ := newScopeEngine(t, scope.ModeLab, map[string]string{
		"site.lab": "10.0.0.5",
	}, func() string { return proxySrv.URL })
	e.client = buildClient(func() string { return "" })

	res, ok := e.probe(context.Background(), "http://site.lab/asset")
	if !ok {
		t.Fatal("代理可用且 scope 放行时探测应成功")
	}
	if res.statusCode != http.StatusOK {
		t.Fatalf("status=%d，期望 200", res.statusCode)
	}
	if got := proxyHits.Load(); got != 1 {
		t.Fatalf("探测应经记录代理发出，实际 %d 次", got)
	}
	if got, _ := seenURL.Load().(string); got != "http://site.lab/asset" {
		t.Fatalf("代理收到 URL=%q，期望绝对形式 http://site.lab/asset", got)
	}
}

// capture 关闭时 Manager 注入的 scopeProxy 返回 ""：即使旧的 proxy() 能给出全局
// egress 代理，scope 探活也必须 fail-closed，不得请求该代理、更不能直连目标。
func TestProbeScopeProxyEmptySkipsIgnoringLegacyProxy(t *testing.T) {
	var legacyHits atomic.Int32
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		legacyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer legacy.Close()

	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	// target.URL 的 host 是 127.0.0.1：lab 预检放行回环目标，所以只有 probeClient
	// 的 fail-closed 才能阻止请求到达代理/目标——两个计数同时为 0 才证明没有绕过。
	e, _ := newScopeEngine(t, scope.ModeLab, nil, func() string { return legacy.URL })
	e.SetScopeProxy(func() string { return "" })

	if _, ok := e.probe(context.Background(), target.URL); ok {
		t.Fatal("记录代理不可用时不应探测成功")
	}
	if got := legacyHits.Load(); got != 0 {
		t.Fatalf("scope 生效时不得退回全局代理，实际请求 %d 次", got)
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("scope 生效时不得直连目标，实际请求 %d 次", got)
	}
}

// scope 生效时探活只用注入的 scopeProxy（记录代理）；旧的动态 proxy() 即使指向
// 全局代理也不能被使用，且请求以绝对 URL 到达记录代理。
func TestProbeUsesInjectedScopeProxy(t *testing.T) {
	var scopeHits atomic.Int32
	var seenURL atomic.Value
	scopeProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scopeHits.Add(1)
		seenURL.Store(r.URL.String())
		w.WriteHeader(http.StatusOK)
	}))
	defer scopeProxy.Close()

	var legacyHits atomic.Int32
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		legacyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer legacy.Close()

	e, _ := newScopeEngine(t, scope.ModeLab, map[string]string{
		"site.lab": "10.0.0.5",
	}, func() string { return legacy.URL })
	e.SetScopeProxy(func() string { return scopeProxy.URL })

	res, ok := e.probe(context.Background(), "http://site.lab/asset")
	if !ok {
		t.Fatal("记录代理可用且 scope 放行时探测应成功")
	}
	if res.statusCode != http.StatusOK {
		t.Fatalf("status=%d，期望 200", res.statusCode)
	}
	if got := scopeHits.Load(); got != 1 {
		t.Fatalf("探测应经注入的记录代理发出，实际 %d 次", got)
	}
	if got := legacyHits.Load(); got != 0 {
		t.Fatalf("注入 scopeProxy 后不得使用旧的全局代理，实际请求 %d 次", got)
	}
	if got, _ := seenURL.Load().(string); got != "http://site.lab/asset" {
		t.Fatalf("记录代理收到 URL=%q，期望绝对形式 http://site.lab/asset", got)
	}
}

// off 模式且无代理：保持旧行为——直连探测（这里用本地 httptest 目标）。
func TestProbeOffAllowsDirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<title>lab</title>`))
	}))
	defer target.Close()

	e, _ := newScopeEngine(t, scope.ModeOff, nil, func() string { return "" })
	res, ok := e.probe(context.Background(), target.URL)
	if !ok {
		t.Fatal("off 模式无代理时直连探测应保持可用")
	}
	if res.statusCode != http.StatusOK || res.title != "lab" {
		t.Fatalf("探测结果异常: %+v", res)
	}
}

// off 模式必须保持改动前的行为：忽略 scopeProxy，继续用动态 client（这里 proxy()
// 返回 "" → 直连目标），scopeProxy 指向的代理不应收到任何请求。
func TestProbeOffIgnoresScopeProxy(t *testing.T) {
	var scopeHits atomic.Int32
	scopeProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scopeHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer scopeProxy.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	e, _ := newScopeEngine(t, scope.ModeOff, nil, func() string { return "" })
	e.SetScopeProxy(func() string { return scopeProxy.URL })

	res, ok := e.probe(context.Background(), target.URL)
	if !ok {
		t.Fatal("off 模式下动态 client 直连探测应保持可用")
	}
	if res.statusCode != http.StatusOK {
		t.Fatalf("status=%d，期望 200", res.statusCode)
	}
	if got := scopeHits.Load(); got != 0 {
		t.Fatalf("off 模式不应使用 scopeProxy，实际请求 %d 次", got)
	}
}

// 非法 URL 直接跳过，不发起任何请求。
func TestProbeInvalidURL(t *testing.T) {
	e, _ := newScopeEngine(t, scope.ModeLab, nil, func() string { return "" })
	if _, ok := e.probe(context.Background(), "://bad"); ok {
		t.Fatal("非法目标不应探测")
	}
}

// SetScope 必须 nil 安全，且与探测并发读取无数据竞争（配合 -race）。
func TestEngineSetScopeAtomic(t *testing.T) {
	e := &Engine{}
	if e.scopeRuntime() != nil {
		t.Fatal("未注入时 scopeRuntime 应为 nil")
	}
	e.SetScope(nil)
	if e.scopeRuntime() != nil {
		t.Fatal("SetScope(nil) 后应为 nil")
	}
	rt := scope.NewRuntime(&scope.Policy{Version: 1, Mode: scope.ModeOff}, nil)
	e.SetScope(rt)
	if e.scopeRuntime() != rt {
		t.Fatal("SetScope 应保存 runtime")
	}
}

// SetScopeProxy 必须 nil 安全（nil 接收者 / nil 函数），注入后按注入值返回，且与
// 并发读取无数据竞争（配合 -race）。
func TestEngineSetScopeProxyAtomic(t *testing.T) {
	var nilEngine *Engine
	nilEngine.SetScopeProxy(func() string { return "http://127.0.0.1:1" })
	nilEngine.SetScopeProxy(nil)

	e := &Engine{}
	if addr, injected := e.scopeProxyAddr(); injected || addr != "" {
		t.Fatalf("未注入时不应有 scope 代理：addr=%q injected=%v", addr, injected)
	}
	e.SetScopeProxy(func() string { return "http://127.0.0.1:8" })
	if addr, injected := e.scopeProxyAddr(); !injected || addr != "http://127.0.0.1:8" {
		t.Fatalf("注入后 addr=%q injected=%v", addr, injected)
	}
	e.SetScopeProxy(nil)
	if addr, injected := e.scopeProxyAddr(); injected || addr != "" {
		t.Fatalf("SetScopeProxy(nil) 后 addr=%q injected=%v", addr, injected)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if (i+j)%2 == 0 {
					e.SetScopeProxy(func() string { return "" })
					continue
				}
				e.SetScopeProxy(nil)
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_, _ = e.scopeProxyAddr()
			}
		}()
	}
	wg.Wait()
}
