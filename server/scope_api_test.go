package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/scope"
)

// newScopeAPIFixture builds a real Manager (PG + scope runtime/audit sink) and the
// authenticated HTTP handler. Skips when no test database is configured; TestMain
// already serializes shared-PG packages via its advisory lock.
func newScopeAPIFixture(t *testing.T) (*Manager, http.Handler, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	// Full Server: the task-creation path (hot-update test) needs the engine.
	s := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir())
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return m, s.Handler(), token
}

func scopeAPICall(t *testing.T, h http.Handler, token, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func scopeAPIDecode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("响应不是 JSON（code=%d body=%s）: %v", rec.Code, rec.Body.String(), err)
	}
	return out
}

func scopeAPIAuditEntries(t *testing.T, rec *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var out []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("audit 响应不是 JSON 数组（code=%d body=%s）: %v", rec.Code, rec.Body.String(), err)
	}
	return out
}

const scopeAPILabPolicy = `{"policy":{"version":1,"mode":"lab","allow":[{"type":"cidr","value":"127.0.0.0/8"}]}}`

func TestScopeAPIGetPutHotUpdate(t *testing.T) {
	m, h, token := newScopeAPIFixture(t)

	if rec := scopeAPICall(t, h, "", http.MethodGet, "/api/scope", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("未鉴权 GET 应为 401，实际 %d", rec.Code)
	}
	rec := scopeAPICall(t, h, token, http.MethodGet, "/api/scope", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/scope = %d (%s)", rec.Code, rec.Body.String())
	}
	got := scopeAPIDecode(t, rec)
	for _, key := range []string{"mode", "digest", "policy", "stats", "path"} {
		if _, ok := got[key]; !ok {
			t.Fatalf("GET 响应缺少 %q: %v", key, got)
		}
	}
	stats, _ := got["stats"].(map[string]any)
	if stats["allow"] != float64(0) || stats["deny"] != float64(0) {
		t.Fatalf("初始 stats 应为 0: %v", stats)
	}
	initialDigest, _ := got["digest"].(string)
	if initialDigest == "" {
		t.Fatal("初始 digest 为空")
	}

	if rec := scopeAPICall(t, h, "", http.MethodPut, "/api/scope", scopeAPILabPolicy); rec.Code != http.StatusUnauthorized {
		t.Fatalf("未鉴权 PUT 应为 401，实际 %d", rec.Code)
	}
	// 非法策略：allow 里出现 port（扁平 OR 下等于放行任意主机的该端口）。
	badPolicy := `{"policy":{"version":1,"mode":"lab","allow":[{"type":"port","value":"80"}]}}`
	rec = scopeAPICall(t, h, token, http.MethodPut, "/api/scope", badPolicy)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法策略 PUT 应为 400，实际 %d (%s)", rec.Code, rec.Body.String())
	}
	if m.Scope().Digest() != initialDigest {
		t.Fatal("非法 PUT 改变了内存策略")
	}
	// 半截 JSON。
	if rec := scopeAPICall(t, h, token, http.MethodPut, "/api/scope", `{"policy":{`); rec.Code != http.StatusBadRequest {
		t.Fatalf("半截 JSON PUT 应为 400，实际 %d", rec.Code)
	}
	if m.Scope().Digest() != initialDigest {
		t.Fatal("半截 JSON PUT 改变了内存策略")
	}

	rec = scopeAPICall(t, h, token, http.MethodPut, "/api/scope", scopeAPILabPolicy)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT 合法策略 = %d (%s)", rec.Code, rec.Body.String())
	}
	put := scopeAPIDecode(t, rec)
	if put["changed"] != true {
		t.Fatalf("首次 PUT 应 changed=true: %v", put)
	}
	newDigest, _ := put["digest"].(string)
	if newDigest == "" || newDigest == initialDigest {
		t.Fatalf("digest 未变化: before=%q after=%q", initialDigest, newDigest)
	}
	if put["mode"] != string(scope.ModeLab) {
		t.Fatalf("PUT 返回 mode=%v", put["mode"])
	}
	// Runtime 对象本身不变，只换内部 policy 指针（热更新不遍历、不重接线）。
	rt := m.Scope()
	got = scopeAPIDecode(t, scopeAPICall(t, h, token, http.MethodGet, "/api/scope", ""))
	if got["digest"] != newDigest || got["mode"] != string(scope.ModeLab) {
		t.Fatalf("GET 未反映新策略: %v", got)
	}
	if m.Scope() != rt {
		t.Fatal("热更新不应替换 Runtime 对象")
	}

	// 相同 digest 再 PUT：不重复写盘（mtime 不变）。
	statBefore, err := os.Stat(m.ScopePath())
	if err != nil {
		t.Fatalf("策略文件应已写入: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	rec = scopeAPICall(t, h, token, http.MethodPut, "/api/scope", scopeAPILabPolicy)
	again := scopeAPIDecode(t, rec)
	if again["changed"] != false {
		t.Fatalf("同 digest PUT 应 changed=false: %v", again)
	}
	statAfter, err := os.Stat(m.ScopePath())
	if err != nil {
		t.Fatal(err)
	}
	if !statAfter.ModTime().Equal(statBefore.ModTime()) {
		t.Fatalf("同 digest PUT 不应重写文件: %v → %v", statBefore.ModTime(), statAfter.ModTime())
	}
}

// check 只判定：不发目标请求、不写审计、不计数；输入错误返回 400。
func TestScopeAPICheckHasNoSideEffects(t *testing.T) {
	_, h, token := newScopeAPIFixture(t)
	if rec := scopeAPICall(t, h, token, http.MethodPut, "/api/scope", scopeAPILabPolicy); rec.Code != http.StatusOK {
		t.Fatalf("准备策略失败: %d %s", rec.Code, rec.Body.String())
	}
	if rec := scopeAPICall(t, h, "", http.MethodPost, "/api/scope/check", `{"url":"http://127.0.0.1/"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("未鉴权 check 应为 401，实际 %d", rec.Code)
	}

	rec := scopeAPICall(t, h, token, http.MethodPost, "/api/scope/check", `{"host":"127.0.0.1","port":8080}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("check loopback = %d (%s)", rec.Code, rec.Body.String())
	}
	out := scopeAPIDecode(t, rec)
	if out["allow"] != true || out["code"] != scope.CodeAllowRule {
		t.Fatalf("loopback 应命中 allow 规则: %v", out)
	}
	target, _ := out["target"].(map[string]any)
	ips, _ := target["ips"].([]any)
	if len(ips) != 1 {
		t.Fatalf("check 应回填字面量 IP: %v", target)
	}
	if gotIP, _ := ips[0].(string); gotIP != "127.0.0.1" {
		t.Fatalf("check 应回填字面量 IP: %v", target)
	}

	out = scopeAPIDecode(t, scopeAPICall(t, h, token, http.MethodPost, "/api/scope/check", `{"url":"http://1.1.1.1/"}`))
	if out["allow"] != false || out["code"] != scope.CodeDenyPublicEgress {
		t.Fatalf("公网字面量应拒绝: %v", out)
	}
	out = scopeAPIDecode(t, scopeAPICall(t, h, token, http.MethodPost, "/api/scope/check", `{"url":"http://169.254.169.254/latest"}`))
	if out["allow"] != false || out["code"] != scope.CodeDenyMetadata {
		t.Fatalf("元数据地址应拒绝: %v", out)
	}

	for _, body := range []string{
		`{}`,
		`{"url":"http://127.0.0.1/","host":"127.0.0.1","port":80}`,
		`{"host":"127.0.0.1"}`,
		`{"host":"127.0.0.1","port":70000}`,
		`{"url":"://bad"}`,
	} {
		if rec := scopeAPICall(t, h, token, http.MethodPost, "/api/scope/check", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("非法 check 请求体 %s 应 400，实际 %d (%s)", body, rec.Code, rec.Body.String())
		}
	}

	// 不写审计、不计数。
	if entries := scopeAPIAuditEntries(t, scopeAPICall(t, h, token, http.MethodGet, "/api/scope/audit?limit=10", "")); len(entries) != 0 {
		t.Fatalf("check 不应写审计: %v", entries)
	}
	stats, _ := scopeAPIDecode(t, scopeAPICall(t, h, token, http.MethodGet, "/api/scope", ""))["stats"].(map[string]any)
	if stats["allow"] != float64(0) || stats["deny"] != float64(0) {
		t.Fatalf("check 不应计数: %v", stats)
	}
}

// 审计端点：limit 校验、鉴权、最近条目与 stats。
func TestScopeAPIAudit(t *testing.T) {
	m, h, token := newScopeAPIFixture(t)
	if rec := scopeAPICall(t, h, "", http.MethodGet, "/api/scope/audit", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("未鉴权 audit 应为 401，实际 %d", rec.Code)
	}
	for _, q := range []string{"?limit=0", "?limit=abc", "?limit=2001"} {
		if rec := scopeAPICall(t, h, token, http.MethodGet, "/api/scope/audit"+q, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("audit %s 应 400，实际 %d", q, rec.Code)
		}
	}
	rec := scopeAPICall(t, h, token, http.MethodGet, "/api/scope/audit?limit=5", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("audit = %d (%s)", rec.Code, rec.Body.String())
	}
	if entries := scopeAPIAuditEntries(t, rec); len(entries) != 0 {
		t.Fatalf("新 Manager 审计应为空: %v", entries)
	}

	// 直接向共享 Recorder 追加一条，确认 API 读的是同一个 sink。
	recorder := m.Scope().Recorder()
	if recorder == nil {
		t.Skip("scope audit recorder unavailable")
	}
	recorder.Append(scope.Entry{
		Layer: scope.LayerGuard, Tool: "Bash", Target: "http://127.0.0.1:8080/x",
		Decision: scope.DecisionAllow, Code: scope.CodeAllowLabDefault, PolicyDigest: m.Scope().Digest(),
	})
	entries := scopeAPIAuditEntries(t, scopeAPICall(t, h, token, http.MethodGet, "/api/scope/audit?limit=5", ""))
	if len(entries) != 1 {
		t.Fatalf("audit 应返回 1 条，实际 %d", len(entries))
	}
	if entries[0]["tool"] != "Bash" || entries[0]["decision"] != string(scope.DecisionAllow) {
		t.Fatalf("audit 条目异常: %v", entries[0])
	}
	stats, _ := scopeAPIDecode(t, scopeAPICall(t, h, token, http.MethodGet, "/api/scope", ""))["stats"].(map[string]any)
	if stats["allow"] != float64(1) || stats["deny"] != float64(0) {
		t.Fatalf("audit stats 异常: %v", stats)
	}
}

// 热更新后新建任务拿到同一个 Runtime（Guard 判定用新策略），不是旧快照。
func TestScopeAPIHotUpdateReachesNewTaskGuard(t *testing.T) {
	m, h, token := newScopeAPIFixture(t)
	if rec := scopeAPICall(t, h, token, http.MethodPut, "/api/scope", scopeAPILabPolicy); rec.Code != http.StatusOK {
		t.Fatalf("准备策略失败: %d %s", rec.Code, rec.Body.String())
	}
	digest := m.Scope().Digest()

	var taskID string
	for i := 0; i < 5; i++ {
		rec := scopeAPICall(t, h, token, http.MethodPost, "/api/tasks",
			`{"description":"scope api hot update","goal":"验证热更新共享 Runtime"}`)
		if rec.Code == http.StatusCreated {
			var created map[string]any
			created = scopeAPIDecode(t, rec)
			taskID, _ = created["id"].(string)
			break
		}
		if rec.Code < 500 {
			t.Fatalf("创建任务失败: %d (%s)", rec.Code, rec.Body.String())
		}
		time.Sleep(300 * time.Millisecond)
	}
	if taskID == "" {
		t.Fatal("创建任务未返回 id")
	}
	t.Cleanup(func() {
		_ = scopeAPICall(t, h, token, http.MethodDelete, "/api/tasks/"+taskID, "")
	})

	task := m.ResolveTask(taskID)
	if task == nil || task.Guard == nil {
		t.Fatalf("新任务/Guard 不存在: task=%v", task)
	}
	if task.Guard.Scope() != m.Scope() {
		t.Fatal("新任务 Guard 未共享 Manager 的 scope Runtime")
	}
	if task.Guard.Scope().Digest() != digest {
		t.Fatalf("新任务 Guard digest=%q，期望 %q", task.Guard.Scope().Digest(), digest)
	}
	decision, _ := task.Guard.Scope().Evaluate(scope.Target{
		Host: "1.1.1.1", Port: 80, IPs: []netip.Addr{netip.MustParseAddr("1.1.1.1")},
	}, time.Now())
	if decision.Allow || decision.Code != scope.CodeDenyPublicEgress {
		t.Fatalf("新任务判定未使用 lab 策略: %+v", decision)
	}
}
