package traffic

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/scope"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// SetScope 必须 nil 安全，且「替换指针」与「读取指针」并发时无数据竞争
// （配合 go test -race 验证）。判定接线后代理 goroutine 会并发读 Scope()。
// 用零值 Traffic 即可：这两个方法只碰 atomic.Pointer。
func TestTrafficSetScopeAtomic(t *testing.T) {
	tr := &Traffic{}
	if tr.Scope() != nil {
		t.Fatal("未注入时 Scope() 应为 nil")
	}
	tr.SetScope(nil) // nil 是合法值，不应 panic
	if tr.Scope() != nil {
		t.Fatal("SetScope(nil) 后 Scope() 应为 nil")
	}

	rt := scope.NewRuntime(nil, nil)
	tr.SetScope(rt)
	if tr.Scope() != rt {
		t.Fatal("Scope() 应返回注入的 runtime")
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			if i%2 == 0 {
				tr.SetScope(rt)
			} else {
				tr.SetScope(nil)
			}
		}
	}()
	for i := 0; i < 1000; i++ {
		_ = tr.Scope()
	}
	wg.Wait()
}

func scopeTestPolicy(mode scope.Mode) *scope.Policy {
	return &scope.Policy{Version: 1, Mode: mode}
}

func fakeScopeResolver(t *testing.T, hosts map[string][]string) scopeResolverFunc {
	t.Helper()
	resolved := make(map[string][]netip.Addr, len(hosts))
	for host, raw := range hosts {
		addrs := make([]netip.Addr, 0, len(raw))
		for _, s := range raw {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				t.Fatalf("测试地址 %q 非法: %v", s, err)
			}
			addrs = append(addrs, addr)
		}
		resolved[host] = addrs
	}
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		addrs, ok := resolved[host]
		if !ok {
			return nil, fmt.Errorf("fake dns: %q 未配置", host)
		}
		return addrs, nil
	}
}

func newScopeTestTraffic(t *testing.T, mode scope.Mode, hosts map[string][]string) (*Traffic, *scope.Recorder) {
	t.Helper()
	rec, err := scope.NewRecorder("", 0)
	if err != nil {
		t.Fatalf("内存审计 Recorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	tr := &Traffic{}
	tr.SetScope(scope.NewRuntime(scopeTestPolicy(mode), rec))
	tr.scopeResolver = fakeScopeResolver(t, hosts)
	return tr, rec
}

func scopeTestFlow(t *testing.T, method, rawURL string) *mproxy.Flow {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("测试 URL 非法: %v", err)
	}
	return &mproxy.Flow{Request: &mproxy.Request{Method: method, URL: u}}
}

// deny → 合成 403：body 必须能从 BodyReader 读出且非空（release 的 reply 只拷
// BodyReader，不设置 Body 会得到 403 + 空 body），Content-Length 必须自补。
func TestProxyScopeDeniesWithSynthetic403(t *testing.T) {
	tr, rec := newScopeTestTraffic(t, scope.ModeLab, map[string][]string{
		"public.example": {"203.0.113.10"},
	})
	f := scopeTestFlow(t, "POST", "https://public.example/api?token=secret")
	f.Stream = true // 与 deny 用例合并验证：流式请求同样走 Requestheaders

	s := &sink{t: tr}
	s.Requestheaders(f)

	if f.Response == nil {
		t.Fatal("deny 应设置合成响应")
	}
	if f.Response.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d，期望 403", f.Response.StatusCode)
	}
	if f.Response.BodyReader == nil {
		t.Fatal("必须设置 BodyReader（只设 Body 会返回空正文）")
	}
	body, err := io.ReadAll(f.Response.BodyReader)
	if err != nil {
		t.Fatalf("读取合成响应正文: %v", err)
	}
	if len(body) == 0 {
		t.Fatal("合成响应正文为空")
	}
	text := string(body)
	for _, want := range []string{"【ARTEX 平台管控·非目标防御】", "目标不在授权范围内", "public.example", scope.CodeDenyPublicEgress} {
		if !strings.Contains(text, want) {
			t.Fatalf("响应正文缺少 %q: %s", want, text)
		}
	}
	if got, want := f.Response.Header.Get("Content-Length"), strconv.Itoa(len(body)); got != want {
		t.Fatalf("Content-Length=%q，期望 %q", got, want)
	}
	if ct := f.Response.Header.Get("Content-Type"); !strings.Contains(ct, "text/plain") {
		t.Fatalf("Content-Type=%q，期望 text/plain", ct)
	}

	entries := rec.Recent(0)
	if len(entries) != 1 {
		t.Fatalf("审计条数=%d，期望 1", len(entries))
	}
	entry := entries[0]
	if entry.Layer != scope.LayerProxy || entry.Method != "POST" {
		t.Fatalf("layer/method=%q/%q，期望 proxy/POST", entry.Layer, entry.Method)
	}
	if entry.Decision != scope.DecisionDeny || entry.Code != scope.CodeDenyPublicEgress {
		t.Fatalf("decision/code=%q/%q", entry.Decision, entry.Code)
	}
	if !strings.Contains(entry.Target, "public.example") {
		t.Fatalf("审计 target=%q 应含目标 host", entry.Target)
	}
	if strings.Contains(entry.Target, "token=secret") {
		t.Fatalf("审计 target 未剥 query: %q", entry.Target)
	}
	if entry.PolicyDigest != tr.Scope().Digest() {
		t.Fatalf("digest=%q，期望 %q", entry.PolicyDigest, tr.Scope().Digest())
	}
	t.Logf("合成响应: status=%d headers=%v body=%s", f.Response.StatusCode, f.Response.Header, body)
	if raw, err := json.Marshal(entry); err == nil {
		t.Logf("scope 审计: %s", raw)
	}
}

// allow → 不设置 Response，完全走原有链路；审计只记拒绝；30s 缓存不重复解析。
func TestProxyScopeAllowsAndCachesDNS(t *testing.T) {
	tr, rec := newScopeTestTraffic(t, scope.ModeLab, nil)
	var calls int32
	tr.scopeResolver = func(context.Context, string) ([]netip.Addr, error) {
		atomic.AddInt32(&calls, 1)
		addr, _ := netip.ParseAddr("10.0.0.5")
		return []netip.Addr{addr}, nil
	}
	s := &sink{t: tr}
	for i := 0; i < 2; i++ {
		f := scopeTestFlow(t, "GET", "https://private.lab.internal/a")
		s.Requestheaders(f)
		if f.Response != nil {
			t.Fatalf("第 %d 次 allow 不应设置 Response", i+1)
		}
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("DNS 解析次数=%d，期望 1（30s 缓存）", got)
	}
	if got := len(rec.Recent(0)); got != 0 {
		t.Fatalf("allow 不应写 scope 审计（只记拒绝），实际 %d 条", got)
	}
}

// off 仍拒绝元数据；off 下普通公网目标放行。
func TestProxyScopeOffStillDeniesMetadata(t *testing.T) {
	tr, _ := newScopeTestTraffic(t, scope.ModeOff, nil)
	s := &sink{t: tr}

	metadata := scopeTestFlow(t, "GET", "http://169.254.169.254/latest/meta-data")
	s.Requestheaders(metadata)
	if metadata.Response == nil || metadata.Response.StatusCode != http.StatusForbidden {
		t.Fatal("off 模式仍应拒绝云元数据地址")
	}
	body, _ := io.ReadAll(metadata.Response.BodyReader)
	if !strings.Contains(string(body), scope.CodeDenyMetadata) {
		t.Fatalf("正文应含 %q: %s", scope.CodeDenyMetadata, body)
	}

	normal := scopeTestFlow(t, "GET", "http://203.0.113.10/")
	s.Requestheaders(normal)
	if normal.Response != nil {
		t.Fatal("off 模式普通公网目标应放行")
	}
}

// CONNECT 的 Requestheaders 之后 go-mitmproxy 不检查 response，判定它只会多写
// 审计、拦不住任何东西，必须跳过。
func TestProxyScopeSkipsConnectFlows(t *testing.T) {
	tr, rec := newScopeTestTraffic(t, scope.ModeLab, nil)
	f := scopeTestFlow(t, http.MethodConnect, "https://169.254.169.254:443")
	s := &sink{t: tr}
	s.Requestheaders(f)
	if f.Response != nil {
		t.Fatal("CONNECT flow 不应被处理")
	}
	if got := len(rec.Recent(0)); got != 0 {
		t.Fatalf("CONNECT flow 不应写审计，实际 %d 条", got)
	}
}

// f.Stream=true 的 flow 在 Requestheaders 阶段仍会被触发（Request 会被整体跳过），
// 这是放弃 Request、改用 Requestheaders 的核心收益。
func TestProxyScopeChecksStreamedFlows(t *testing.T) {
	tr, _ := newScopeTestTraffic(t, scope.ModeLab, map[string][]string{
		"public.example": {"203.0.113.10"},
	})
	f := scopeTestFlow(t, "POST", "https://public.example/upload")
	f.Stream = true
	s := &sink{t: tr}
	s.Requestheaders(f)
	if f.Response == nil || f.Response.StatusCode != http.StatusForbidden {
		t.Fatal("流式请求也必须被 scope 检查")
	}
}

// WebSocket 升级路径的 403 走另一条分支（只写 Body、不读 BodyReader），
// 因此合成响应要同时带 Body，否则 WS 客户端拿到 Content-Length 与空正文不一致。
func TestProxyScopeWebSocketDenyCarriesBody(t *testing.T) {
	tr, _ := newScopeTestTraffic(t, scope.ModeLab, map[string][]string{
		"public.example": {"203.0.113.10"},
	})
	f := scopeTestFlow(t, "GET", "https://public.example/ws")
	f.Request.Header = http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}}
	s := &sink{t: tr}
	s.Requestheaders(f)
	if f.Response == nil || f.Response.StatusCode != http.StatusForbidden {
		t.Fatal("WebSocket 升级请求也应被拦截")
	}
	if len(f.Response.Body) == 0 {
		t.Fatal("WS 分支需要 Response.Body 才能写出拒绝正文")
	}
	if got, want := f.Response.Header.Get("Content-Length"), strconv.Itoa(len(f.Response.Body)); got != want {
		t.Fatalf("Content-Length=%q，期望 %q", got, want)
	}
}

// shouldIntercept：scope deny 优先并强制 MITM；判定不做 DNS；显式 allow 域名
// 仍可走隧道；pass 名单只在 scope 放行时生效。
func TestTrafficShouldInterceptScopeFirst(t *testing.T) {
	// 未注入 runtime：维持原逻辑（pass 为空 → MITM）。
	plain := &Traffic{}
	if !plain.shouldIntercept(&http.Request{Host: "example.com:443"}) {
		t.Fatal("无 scope 时应按原逻辑 MITM")
	}

	// lab + 未解析域名 → deny_ip_mismatch → 强制 MITM，且不能触发 DNS。
	lab, _ := newScopeTestTraffic(t, scope.ModeLab, nil)
	lab.scopeResolver = func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("shouldIntercept 判定不应做 DNS")
		return nil, nil
	}
	if !lab.shouldIntercept(&http.Request{Host: "public.example:443"}) {
		t.Fatal("lab 下未解析域名的 CONNECT 应强制 MITM")
	}
	if !lab.shouldIntercept(&http.Request{Host: "169.254.169.254:443"}) {
		t.Fatal("元数据地址应强制 MITM")
	}

	// 显式 allow 的 domain 规则仍命中 allow_rule：scope 不强制 MITM，行为回到
	// 原有逻辑（默认仍 MITM；若该 host 已在 pass 名单里则可隧道）。
	allowTr := &Traffic{}
	allowRec, err := scope.NewRecorder("", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = allowRec.Close() })
	allowTr.SetScope(scope.NewRuntime(&scope.Policy{
		Version: 1,
		Mode:    scope.ModeLab,
		Allow:   []scope.Rule{{Type: "domain", Value: "allowed.example"}},
	}, allowRec))
	if !allowTr.shouldIntercept(&http.Request{Host: "allowed.example:443"}) {
		t.Fatal("scope allow 时应沿用原逻辑（默认 MITM）")
	}
	allowTr.pass.Store("allowed.example", struct{}{})
	if allowTr.shouldIntercept(&http.Request{Host: "allowed.example:443"}) {
		t.Fatal("scope allow 且命中 pass 名单时应隧道")
	}

	// off + pass 名单 → 隧道；scope deny（元数据）优先于 pass → 强制 MITM。
	off, _ := newScopeTestTraffic(t, scope.ModeOff, nil)
	off.pass.Store("tunnel.test", struct{}{})
	if off.shouldIntercept(&http.Request{Host: "tunnel.test:443"}) {
		t.Fatal("off 且命中 pass 名单时应隧道")
	}
	off.pass.Store("169.254.169.254", struct{}{})
	if !off.shouldIntercept(&http.Request{Host: "169.254.169.254:443"}) {
		t.Fatal("scope deny 应优先于 pass 名单，强制 MITM")
	}
}
