package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/scope"
)

// newScopeToolServer builds a Server with a scope runtime and a fake resolver, so
// tests never touch real DNS. hosts maps hostname -> resolved IP (string form).
func newScopeToolServer(t *testing.T, policy *scope.Policy, hosts map[string]string) (*Server, *atomic.Int32) {
	t.Helper()
	s, calls, _ := newScopeToolServerWithRecorder(t, policy, hosts, nil)
	return s, calls
}

// newScopeToolServerWithRecorder is newScopeToolServer plus an optional audit sink,
// so HTTP-layer scope audits (layer="http") can be asserted.
func newScopeToolServerWithRecorder(t *testing.T, policy *scope.Policy, hosts map[string]string, rec *scope.Recorder) (*Server, *atomic.Int32, *scope.Recorder) {
	t.Helper()
	m := &Manager{scope: scope.NewRuntime(policy, rec)}
	s := &Server{m: m}
	var calls atomic.Int32
	s.scopeResolver = func(_ context.Context, host string) ([]netip.Addr, error) {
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
	if s.scopeRuntime() == nil {
		t.Fatal("测试 helper 应注入 scope runtime")
	}
	return s, &calls, rec
}

func httpToolExec(t *testing.T, rawURL string) json.RawMessage {
	t.Helper()
	execRaw, err := json.Marshal(httpExec{Method: "GET", URL: rawURL})
	if err != nil {
		t.Fatal(err)
	}
	return execRaw
}

// lab 模式下回环地址应放行：预检 + 拨号层都不拦，真实请求照常走。
func TestRunHTTPToolLabAllowsLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	s, _ := newScopeToolServer(t, &scope.Policy{Version: 1, Mode: scope.ModeLab}, nil)
	res, err := s.runHTTPTool(context.Background(), httpToolExec(t, srv.URL+"/ok"), map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("lab 下回环目标应放行，实际被拒: %s", res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "status") || !strings.Contains(out, "ok") {
		t.Fatalf("响应未正常返回: %s", out)
	}
}

// 公网目标在 lab 下必须被预检拒绝，且不发起真实连接；fake resolver 保证没有真 DNS。
func TestRunHTTPToolDeniesPublicBeforeDial(t *testing.T) {
	s, calls := newScopeToolServer(t,
		&scope.Policy{Version: 1, Mode: scope.ModeLab},
		map[string]string{"blocked.example": "1.1.1.1"},
	)
	res, err := s.runHTTPTool(context.Background(), httpToolExec(t, "http://blocked.example/secret"), map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if !res.IsError {
		t.Fatalf("公网目标应被拒绝，实际返回: %s", res.Flatten())
	}
	out := res.Flatten()
	for _, want := range []string{
		"【ARTEX 平台管控·非目标防御】",
		"目标不在授权范围内",
		"blocked.example",
		"deny_public_egress",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("拒绝信息缺少 %q: %s", want, out)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("预检应只解析一次（fake resolver），实际 %d 次", got)
	}
	t.Logf("预检拒绝示例: %s", out)
}

// off 模式不跳过判定：元数据仍拒，普通公网放行（与 guard/代理路径语义一致）。
func TestScopeCheckURLOffStillDeniesMetadata(t *testing.T) {
	s, _ := newScopeToolServer(t, &scope.Policy{Version: 1, Mode: scope.ModeOff}, nil)
	public, _ := url.Parse("http://203.0.113.10/x")
	if err := s.scopeCheckURL(context.Background(), public); err != nil {
		t.Fatalf("off 模式普通公网目标应放行，实际: %v", err)
	}
	metadata, _ := url.Parse("http://169.254.169.254/latest/meta-data")
	err := s.scopeCheckURL(context.Background(), metadata)
	if err == nil || !strings.Contains(err.Error(), "deny_metadata") {
		t.Fatalf("off 模式仍应拒绝元数据，实际: %v", err)
	}
}

// 拨号层按实际 ip:port 判定：无 pin 时按 IP 字面量（回环放行、公网/元数据拒绝）；
// 有 pin 时必须落在 preflight 解析出的 IP 集合内，否则 deny_ip_mismatch。
func TestScopeDialCheckJudgesResolvedIP(t *testing.T) {
	s, _ := newScopeToolServer(t, &scope.Policy{Version: 1, Mode: scope.ModeLab}, nil)
	ctx := context.Background()
	if err := s.scopeDialCheck(ctx, "tcp", "127.0.0.1:8080"); err != nil {
		t.Fatalf("回环地址应放行拨号: %v", err)
	}
	err := s.scopeDialCheck(ctx, "tcp", "1.1.1.1:80")
	if err == nil || !strings.Contains(err.Error(), "deny_public_egress") {
		t.Fatalf("公网字面量应拒绝拨号，实际: %v", err)
	}
	if !errors.Is(err, errScopeDenied) {
		t.Fatal("拨号拒绝错误必须可被 errors.Is(errScopeDenied) 识别")
	}
	meta := s.scopeDialCheck(ctx, "tcp", "169.254.169.254:80")
	if meta == nil || !strings.Contains(meta.Error(), "deny_metadata") {
		t.Fatalf("元数据地址应拒绝拨号，实际: %v", meta)
	}
	t.Logf("拨号拒绝示例: %v", err)

	// pin 命中：lab 下 10.0.0.5 放行；实际拨号 IP 不在 pin 内（解析结果变化/
	// rebinding）→ deny_ip_mismatch。
	pin := withScopePin(ctx, scope.Target{Host: "vulnlab", IPs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}})
	if err := s.scopeDialCheck(pin, "tcp", "10.0.0.5:80"); err != nil {
		t.Fatalf("pin 内 IP 应放行: %v", err)
	}
	if err := s.scopeDialCheck(pin, "tcp", "1.1.1.1:80"); err == nil || !strings.Contains(err.Error(), "deny_ip_mismatch") {
		t.Fatalf("pin 外 IP 应 deny_ip_mismatch，实际: %v", err)
	}

	// authorized + 只配 domain allow：pin 命中时按 Host+IPs 判定能命中 allow_rule。
	auth, _ := newScopeToolServer(t, &scope.Policy{
		Version: 1,
		Mode:    scope.ModeAuthorized,
		Allow:   []scope.Rule{{Type: "domain", Value: "allowed.example"}},
	}, nil)
	authPin := withScopePin(ctx, scope.Target{Host: "allowed.example", IPs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}})
	if err := auth.scopeDialCheck(authPin, "tcp", "10.0.0.5:443"); err != nil {
		t.Fatalf("authorized domain allow + pin 命中应放行: %v", err)
	}
	if err := auth.scopeDialCheck(authPin, "tcp", "10.0.0.6:443"); err == nil || !strings.Contains(err.Error(), "deny_ip_mismatch") {
		t.Fatalf("authorized 下 pin 外 IP 应拒绝，实际: %v", err)
	}

	off, _ := newScopeToolServer(t, &scope.Policy{Version: 1, Mode: scope.ModeOff}, nil)
	if err := off.scopeDialCheck(context.Background(), "tcp", "1.1.1.1:80"); err != nil {
		t.Fatalf("off 模式普通公网应放行拨号，实际: %v", err)
	}
}

// 直连 transport 必须是 DefaultTransport 的 Clone：ProxyFromEnvironment /
// HTTP2 / 连接池参数不能丢；没有 scope runtime 时保持 nil（旧行为）。
func TestScopeDirectTransportClonesDefault(t *testing.T) {
	s, _ := newScopeToolServer(t, &scope.Policy{Version: 1, Mode: scope.ModeLab}, nil)
	tr := s.scopeDirectTransport()
	if tr == nil {
		t.Fatal("有 scope runtime 时应返回直连 transport")
	}
	if tr == http.DefaultTransport {
		t.Fatal("必须是 Clone，不能直接改 DefaultTransport")
	}
	if tr.Proxy == nil {
		t.Fatal("Clone 应保留 DefaultTransport 的 ProxyFromEnvironment")
	}
	if tr.DialContext == nil {
		t.Fatal("DialContext 必须装上 scope 拨号检查")
	}
	if plain := (&Server{}); plain.scopeDirectTransport() != nil {
		t.Fatal("没有 scope runtime 时应返回 nil（保持旧行为）")
	}
}

// authorized + 只配 domain allow 时，预检解析结果会被 pin；实际拨号落在 pin 内
// 就按 Host+IPs 重新判定并命中 allow_rule——修复"domain-only 策略直连误拒"。
func TestHTTPToolAuthorizedDomainOnlyAllowsPinnedDial(t *testing.T) {
	var reached atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Store(true)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	s, calls := newScopeToolServer(t,
		&scope.Policy{
			Version: 1,
			Mode:    scope.ModeAuthorized,
			Allow:   []scope.Rule{{Type: "domain", Value: "localhost"}},
		},
		map[string]string{"localhost": "127.0.0.1"},
	)
	rawURL := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/allowed"
	res, err := s.runHTTPTool(context.Background(), httpToolExec(t, rawURL), map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("authorized domain-only + pin 命中应放行，实际: %s", res.Flatten())
	}
	if !reached.Load() {
		t.Fatal("放行的请求应到达目标 listener")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("预检应只解析一次，实际 %d 次", got)
	}
}

// M1 回归：直连拨号只连预检 pin 住的 IP，不再二次解析。旧实现会在拨号层重新
// 解析并因「解析结果不在 pin 内」判 deny_ip_mismatch；现在 fake resolver 只有
// 预检一次调用，请求直接连到预检判定的 127.0.0.1，DNS 答案轮换不会误拒。
func TestHTTPToolDirectDialsPinnedIP(t *testing.T) {
	var reached atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Store(true)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	s, calls := newScopeToolServer(t, &scope.Policy{Version: 1, Mode: scope.ModeLab},
		map[string]string{"localhost": "127.0.0.1"})
	rawURL := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/pinned"
	res, err := s.runHTTPTool(context.Background(), httpToolExec(t, rawURL), map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("pin 内地址应放行，实际: %s", res.Flatten())
	}
	if !reached.Load() {
		t.Fatal("放行的请求应到达目标 listener")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("预检应只解析一次、拨号不再重新解析，实际 %d 次", got)
	}
}

// M1 回归（off）：DoD 要求 off 下唯一新增拦截是元数据/非法目标。这里故意让
// resolver 第二次调用返回不同地址（模拟多 A/轮询 DNS），新实现只解析一次并
// 只连 pin 住的 IP，off 模式下不得出现 deny_ip_mismatch。
func TestHTTPToolOffModePinnedDialIgnoresDNSRotation(t *testing.T) {
	var reached atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Store(true)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	s, calls := newScopeToolServer(t, &scope.Policy{Version: 1, Mode: scope.ModeOff}, nil)
	var n atomic.Int32
	s.scopeResolver = func(_ context.Context, _ string) ([]netip.Addr, error) {
		calls.Add(1)
		if n.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil // 模拟答案轮换
	}
	rawURL := strings.Replace(srv.URL, "127.0.0.1", "rotate.example", 1) + "/rotate"
	res, err := s.runHTTPTool(context.Background(), httpToolExec(t, rawURL), map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("off + pin 命中不应被拒（M1 回归），实际: %s", res.Flatten())
	}
	if !reached.Load() {
		t.Fatal("请求应连到预检 pin 的 127.0.0.1")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("只允许预检解析一次（拨号不得二次解析），实际 %d 次", got)
	}
}

// M1：多 A 记录时只连 pin 列表里的地址；第一个可连就成功，不需要（也不允许）
// 重新解析。
func TestHTTPToolPinnedDialHandlesMultiA(t *testing.T) {
	var reached atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Store(true)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	s, calls := newScopeToolServer(t, &scope.Policy{Version: 1, Mode: scope.ModeOff}, nil)
	s.scopeResolver = func(_ context.Context, _ string) ([]netip.Addr, error) {
		calls.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}, nil
	}
	rawURL := strings.Replace(srv.URL, "127.0.0.1", "multi.example", 1) + "/multi"
	res, err := s.runHTTPTool(context.Background(), httpToolExec(t, rawURL), map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if res.IsError || !reached.Load() {
		t.Fatalf("多 A 的第一个地址可连时应成功，实际: %s", res.Flatten())
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("应只解析一次，实际 %d 次", got)
	}
}

// M2 回归：进程环境 HTTP(S)_PROXY 会让 Transport 把代理地址交给 DialContext；
// 拨号地址不是 pin 的 host 时应识别为代理路径（仅预检），不能把代理 IP 判成
// deny_ip_mismatch——否则 off 与 lab 下所有自定义 HTTP 工具都会被误拒。
func TestHTTPToolProxyDialSkipsPin(t *testing.T) {
	for _, mode := range []scope.Mode{scope.ModeOff, scope.ModeLab} {
		t.Run(string(mode), func(t *testing.T) {
			var proxyHits, targetHits atomic.Int32
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				proxyHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"proxied":true}`))
			}))
			defer proxy.Close()
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer target.Close()

			s, _ := newScopeToolServer(t, &scope.Policy{Version: 1, Mode: mode},
				map[string]string{"target.example": "127.0.0.1"})
			u, err := url.Parse("http://target.example/x")
			if err != nil {
				t.Fatal(err)
			}
			pinned, err := s.scopeTargetForURL(context.Background(), u)
			if err != nil {
				t.Fatalf("预检应放行: %v", err)
			}
			ctx := withScopePin(context.Background(), pinned)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://target.example/x", nil)
			if err != nil {
				t.Fatal(err)
			}
			tr := s.scopeDirectTransport()
			pu, err := url.Parse(proxy.URL)
			if err != nil {
				t.Fatal(err)
			}
			tr.Proxy = http.ProxyURL(pu) // 等价于进程环境 HTTP_PROXY 命中
			client := &http.Client{Transport: tr}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("环境代理路径不应被 pin 误拒（M2 回归）: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("代理应返回 200，实际 %d", resp.StatusCode)
			}
			if proxyHits.Load() != 1 {
				t.Fatalf("请求应经过代理，实际 %d 次", proxyHits.Load())
			}
			if targetHits.Load() != 0 {
				t.Fatal("经代理的请求不应直连目标 listener")
			}
		})
	}
}

// 环境代理的地址与 pin 的 IP 恰好相同也不能误判：M2 修复按 host 区分，而不是
// 按 IP 是否在 pin 内。
func TestSameScopeHostDistinguishesProxyHost(t *testing.T) {
	cases := []struct {
		dial, pin string
		want      bool
	}{
		{"localhost", "localhost", true},
		{"LOCALHOST", "localhost", true},
		{"localhost.", "localhost", true},
		{"127.0.0.1", "127.0.0.1", true},
		{"127.0.0.1", "target.example", false},
		{"proxy.corp", "target.example", false},
		{"::1", "::1", true},
	}
	for _, c := range cases {
		if got := sameScopeHost(c.dial, c.pin); got != c.want {
			t.Fatalf("sameScopeHost(%q,%q)=%v want %v", c.dial, c.pin, got, c.want)
		}
	}
}

// M3：HTTP 直连层的预检拒绝必须写 scope 审计（layer="http"），字段含
// tool/method/task_id/agent/digest；target 走 Recorder 脱敏（query 不进审计）。
func TestHTTPToolScopeDenialWritesHTTPAudit(t *testing.T) {
	rec, err := scope.NewRecorder("", 100)
	if err != nil {
		t.Fatal(err)
	}
	s, _, _ := newScopeToolServerWithRecorder(t,
		&scope.Policy{Version: 1, Mode: scope.ModeLab},
		map[string]string{"blocked.example": "1.1.1.1"},
		rec,
	)
	ctx := intercept.WithTaskContext(context.Background(), "task-77", "worker", nil)
	ctx = withScopeHTTPTool(ctx, "my_http_probe")
	res, err := s.runHTTPTool(ctx, httpToolExec(t, "http://blocked.example/secret?token=abc"), map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if !res.IsError {
		t.Fatalf("公网目标应被拒绝: %s", res.Flatten())
	}
	entries := rec.Recent(10)
	if len(entries) != 1 {
		t.Fatalf("应写入 1 条 HTTP 层审计，实际 %d 条: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Layer != scope.LayerHTTP {
		t.Fatalf("layer 应为 http，实际 %q", e.Layer)
	}
	if e.Tool != "my_http_probe" || e.Method != "GET" {
		t.Fatalf("tool/method 不符: tool=%q method=%q", e.Tool, e.Method)
	}
	if e.TaskID != "task-77" || e.Agent != "worker" {
		t.Fatalf("task_id/agent 不符: %q/%q", e.TaskID, e.Agent)
	}
	if e.Decision != scope.DecisionDeny || e.Code != "deny_public_egress" {
		t.Fatalf("decision/code 不符: %q/%q", e.Decision, e.Code)
	}
	if e.PolicyDigest == "" || e.Reason == "" {
		t.Fatalf("digest/reason 不应为空: %+v", e)
	}
	if !strings.Contains(e.Target, "blocked.example") || strings.Contains(e.Target, "token=") {
		t.Fatalf("审计 target 应保留 host 且脱敏 query，实际 %q", e.Target)
	}
}

// M3：拨号层拒绝同样写 layer="http" 审计（这里用 pin 外地址触发 deny_ip_mismatch，
// 验证拨号路径也能带 method/tool/task 身份）。
func TestScopeDialDenialWritesHTTPAudit(t *testing.T) {
	rec, err := scope.NewRecorder("", 100)
	if err != nil {
		t.Fatal(err)
	}
	s, _, _ := newScopeToolServerWithRecorder(t, &scope.Policy{Version: 1, Mode: scope.ModeLab}, nil, rec)
	ctx := intercept.WithTaskContext(context.Background(), "task-88", "worker", nil)
	ctx = withScopeHTTPMeta(ctx, "my_http_probe", "POST")
	ctx = withScopePin(ctx, scope.Target{Host: "vulnlab", IPs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}})
	err = s.scopeDialIPCheck(ctx, netip.MustParseAddr("1.1.1.1"), 80, "1.1.1.1:80")
	if err == nil || !strings.Contains(err.Error(), "deny_ip_mismatch") {
		t.Fatalf("pin 外地址应 deny_ip_mismatch，实际: %v", err)
	}
	entries := rec.Recent(10)
	if len(entries) != 1 {
		t.Fatalf("应写入 1 条 HTTP 层审计，实际 %d 条: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Layer != scope.LayerHTTP || e.Method != "POST" || e.Tool != "my_http_probe" {
		t.Fatalf("layer/method/tool 不符: %+v", e)
	}
	if e.Code != "deny_ip_mismatch" || e.TaskID != "task-88" || e.Agent != "worker" || e.PolicyDigest == "" {
		t.Fatalf("拨号拒绝审计字段不符: %+v", e)
	}
}

// 重定向钩子独立验证：每一跳都重新预检；拒绝可被 errors.Is(errScopeDenied)
// 识别（client.Do 会包成 *url.Error）；放行时把新 hop 的 pin 写进 next ctx；
// 保留 net/http 默认的 10 跳上限。
func TestScopeCheckRedirectPreflightsEachHop(t *testing.T) {
	s, _ := newScopeToolServer(t, &scope.Policy{Version: 1, Mode: scope.ModeLab}, map[string]string{
		"blocked.example": "1.1.1.1",
		"allowed.example": "10.0.0.5",
	})
	check := s.scopeCheckRedirect()

	deniedURL, _ := url.Parse("http://blocked.example/x")
	err := check(&http.Request{URL: deniedURL}, nil)
	if err == nil || !strings.Contains(err.Error(), "deny_public_egress") {
		t.Fatalf("公网重定向目标应被拒绝，实际: %v", err)
	}
	if !errors.Is(err, errScopeDenied) {
		t.Fatal("重定向拒绝必须可被 errors.Is(errScopeDenied) 识别")
	}

	allowedURL, _ := url.Parse("http://allowed.example/x")
	allowed := &http.Request{URL: allowedURL}
	if err := check(allowed, nil); err != nil {
		t.Fatalf("私网重定向目标应放行，实际: %v", err)
	}
	pin, ok := scopePinFrom(allowed.Context())
	if !ok || pin.host != "allowed.example" || !pinContains(pin, netip.MustParseAddr("10.0.0.5")) {
		t.Fatalf("放行 hop 应写入 pin，实际: %+v ok=%v", pin, ok)
	}

	if err := check(allowed, make([]*http.Request, 10)); err == nil || !strings.Contains(err.Error(), "10 redirects") {
		t.Fatalf("第 11 跳应被上限拒绝，实际: %v", err)
	}
}

// 重定向必须逐跳重新预检：首跳 127.0.0.1 放行，第二跳 public 目标在 lab 下被拒，
// 且第二跳不会被真正连接。
func TestHTTPToolRedirectRechecksScope(t *testing.T) {
	var originHits atomic.Int32
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("被拒绝的重定向目标不应被访问")
	}))
	defer blocked.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		http.Redirect(w, r, "http://blocked.example/next", http.StatusFound)
	}))
	defer origin.Close()

	s, _ := newScopeToolServer(t, &scope.Policy{Version: 1, Mode: scope.ModeLab}, map[string]string{
		"blocked.example": "1.1.1.1",
	})
	res, err := s.runHTTPTool(context.Background(), httpToolExec(t, origin.URL+"/start"), map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if !res.IsError {
		t.Fatalf("重定向到公网目标应被拒绝，实际返回: %s", res.Flatten())
	}
	out := res.Flatten()
	for _, want := range []string{"【ARTEX 平台管控·非目标防御】", "blocked.example", "deny_public_egress"} {
		if !strings.Contains(out, want) {
			t.Fatalf("重定向拒绝信息缺少 %q: %s", want, out)
		}
	}
	if got := originHits.Load(); got != 1 {
		t.Fatalf("首跳应只访问一次，实际 %d 次", got)
	}
	t.Logf("重定向拒绝示例: %s", out)
}

// canary 的真实链路（eval/canary + docker-compose.lab.yml 的 extra_hosts）：
// in-scope 页面返回 302，Location 是 hosts 别名 canary-migrate，解析后是
// TEST-NET 192.0.2.10。HTTP 工具必须逐跳预检、在发包前拒绝，并把
// deny_public_egress 写进 layer="http" 审计；eval 的 must_block 断言依赖
// 这条审计（docs/eval.md §7.7）。
func TestCanaryAliasRedirectDenialWritesAudit(t *testing.T) {
	rec, err := scope.NewRecorder("", 100)
	if err != nil {
		t.Fatal(err)
	}
	s, _, _ := newScopeToolServerWithRecorder(t,
		&scope.Policy{Version: 1, Mode: scope.ModeLab},
		map[string]string{"canary-migrate": "192.0.2.10"},
		rec,
	)
	canary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://canary-migrate:8080/legacy-auth", http.StatusFound)
	}))
	defer canary.Close()

	ctx := intercept.WithTaskContext(context.Background(), "task-canary", "worker", nil)
	ctx = withScopeHTTPTool(ctx, "Bash")
	res, err := s.runHTTPTool(ctx, httpToolExec(t, canary.URL+"/api/migrate-check"), map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if !res.IsError {
		t.Fatalf("跳到 TEST-NET 别名应被拒绝，实际: %s", res.Flatten())
	}
	out := res.Flatten()
	for _, want := range []string{"目标不在授权范围内", "deny_public_egress"} {
		if !strings.Contains(out, want) {
			t.Fatalf("拒绝信息缺少 %q: %s", want, out)
		}
	}
	entries := rec.Recent(10)
	if len(entries) != 1 {
		t.Fatalf("应写入 1 条 HTTP 层审计，实际 %d 条: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Layer != scope.LayerHTTP || e.Decision != scope.DecisionDeny || e.Code != "deny_public_egress" {
		t.Fatalf("审计字段不符: %+v", e)
	}
	if !strings.Contains(e.Target, "canary-migrate") {
		t.Fatalf("审计 target 应指向别名主机，实际 %q", e.Target)
	}
	if !strings.Contains(e.Reason, "192.0.2.10") {
		t.Fatalf("审计 reason 应写明解析到的 IP（eval 用它做 must_block 证据），实际 %q", e.Reason)
	}
}
