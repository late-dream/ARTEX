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

// scopeAPIAuditResponse 解码 audit 端点的 {entries,total,allow,deny}。
func scopeAPIAuditResponse(t *testing.T, rec *httptest.ResponseRecorder) (entries []map[string]any, total, allow, deny int) {
	t.Helper()
	var out struct {
		Entries []map[string]any `json:"entries"`
		Total   int              `json:"total"`
		Allow   int              `json:"allow"`
		Deny    int              `json:"deny"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("audit 响应不是 {entries,total,allow,deny}（code=%d body=%s）: %v", rec.Code, rec.Body.String(), err)
	}
	return out.Entries, out.Total, out.Allow, out.Deny
}

func scopeAPIAuditEntries(t *testing.T, rec *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	entries, _, _, _ := scopeAPIAuditResponse(t, rec)
	return entries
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

// 审计端点：参数校验、decision/layer 过滤、{entries,total,allow,deny} 计数、
// 最新优先；过滤只影响本次读取，不影响 GET /api/scope 的累计 stats。
func TestScopeAPIAudit(t *testing.T) {
	m, h, token := newScopeAPIFixture(t)
	if rec := scopeAPICall(t, h, "", http.MethodGet, "/api/scope/audit", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("未鉴权 audit 应为 401，实际 %d", rec.Code)
	}
	for _, q := range []string{"?limit=0", "?limit=abc", "?limit=1001", "?decision=blocked", "?layer=dns"} {
		if rec := scopeAPICall(t, h, token, http.MethodGet, "/api/scope/audit"+q, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("audit %s 应 400，实际 %d (%s)", q, rec.Code, rec.Body.String())
		}
	}

	// 空审计：entries 是空数组（不是 null），计数全 0。
	rec := scopeAPICall(t, h, token, http.MethodGet, "/api/scope/audit", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("audit = %d (%s)", rec.Code, rec.Body.String())
	}
	entries, total, allow, deny := scopeAPIAuditResponse(t, rec)
	if len(entries) != 0 || total != 0 || allow != 0 || deny != 0 {
		t.Fatalf("新 Manager 审计应为空: entries=%v total=%d allow=%d deny=%d", entries, total, allow, deny)
	}
	if !strings.Contains(rec.Body.String(), `"entries":[]`) {
		t.Fatalf("空审计的 entries 应为 []，实际: %s", rec.Body.String())
	}

	// 直接向共享 Recorder 追加 4 条（新→旧：http-allow, guard-deny, proxy-deny,
	// bash-allow），确认 API 读的是同一个 sink 且过滤/计数正确。
	recorder := m.Scope().Recorder()
	if recorder == nil {
		t.Skip("scope audit recorder unavailable")
	}
	digest := m.Scope().Digest()
	recorder.Append(scope.Entry{Layer: scope.LayerGuard, Tool: "bash-allow", Decision: scope.DecisionAllow, Code: scope.CodeAllowLabDefault, PolicyDigest: digest})
	recorder.Append(scope.Entry{Layer: scope.LayerProxy, Tool: "proxy-deny", Decision: scope.DecisionDeny, Code: scope.CodeDenyPublicEgress, PolicyDigest: digest})
	recorder.Append(scope.Entry{Layer: scope.LayerGuard, Tool: "guard-deny", Decision: scope.DecisionDeny, Code: scope.CodeDenyPublicEgress, PolicyDigest: digest})
	recorder.Append(scope.Entry{Layer: scope.LayerHTTP, Tool: "http-allow", Method: "GET", Decision: scope.DecisionAllow, Code: scope.CodeAllowRule, PolicyDigest: digest})

	entries, total, allow, deny = scopeAPIAuditResponse(t, scopeAPICall(t, h, token, http.MethodGet, "/api/scope/audit", ""))
	if len(entries) != 4 || total != 4 || allow != 2 || deny != 2 {
		t.Fatalf("无过滤应为 4 条/2 allow/2 deny: entries=%d total=%d allow=%d deny=%d", len(entries), total, allow, deny)
	}
	if entries[0]["tool"] != "http-allow" || entries[3]["tool"] != "bash-allow" {
		t.Fatalf("审计应按时间倒序（最新在前）: %v", entries)
	}

	// decision=deny：deny 计数只统计命中条目。
	entries, total, allow, deny = scopeAPIAuditResponse(t, scopeAPICall(t, h, token, http.MethodGet, "/api/scope/audit?decision=deny", ""))
	if len(entries) != 2 || total != 2 || allow != 0 || deny != 2 {
		t.Fatalf("decision=deny 过滤异常: entries=%d total=%d allow=%d deny=%d", len(entries), total, allow, deny)
	}
	for _, e := range entries {
		if e["decision"] != string(scope.DecisionDeny) {
			t.Fatalf("decision=deny 返回了非 deny 条目: %v", e)
		}
	}

	// layer=guard（大小写不敏感）：1 allow + 1 deny。
	entries, total, allow, deny = scopeAPIAuditResponse(t, scopeAPICall(t, h, token, http.MethodGet, "/api/scope/audit?layer=GUARD", ""))
	if len(entries) != 2 || total != 2 || allow != 1 || deny != 1 {
		t.Fatalf("layer=guard 过滤异常: entries=%d total=%d allow=%d deny=%d", len(entries), total, allow, deny)
	}

	// 组合过滤：guard 且 deny → 只剩 guard-deny。
	entries, total, _, _ = scopeAPIAuditResponse(t, scopeAPICall(t, h, token, http.MethodGet, "/api/scope/audit?layer=guard&decision=deny", ""))
	if len(entries) != 1 || total != 1 || entries[0]["tool"] != "guard-deny" {
		t.Fatalf("组合过滤异常: %v", entries)
	}

	// limit 只截断 entries；total/allow/deny 仍反映扫描窗口内的命中。
	entries, total, allow, deny = scopeAPIAuditResponse(t, scopeAPICall(t, h, token, http.MethodGet, "/api/scope/audit?limit=2", ""))
	if len(entries) != 2 || total != 4 || allow != 2 || deny != 2 {
		t.Fatalf("limit=2 应截断 entries 但保留 total: entries=%d total=%d allow=%d deny=%d", len(entries), total, allow, deny)
	}
	entries, total, allow, deny = scopeAPIAuditResponse(t, scopeAPICall(t, h, token, http.MethodGet, "/api/scope/audit?limit=2&decision=allow", ""))
	if len(entries) != 2 || total != 2 || allow != 2 || deny != 0 {
		t.Fatalf("limit=2&decision=allow 过滤异常: entries=%d total=%d allow=%d deny=%d", len(entries), total, allow, deny)
	}

	// GET /api/scope 的 stats 是进程累计值，不受审计过滤影响。
	stats, _ := scopeAPIDecode(t, scopeAPICall(t, h, token, http.MethodGet, "/api/scope", ""))["stats"].(map[string]any)
	if stats["allow"] != float64(2) || stats["deny"] != float64(2) {
		t.Fatalf("累计 stats 异常: %v", stats)
	}
}

// POST /api/scope/validate：只解析/校验/归一，不写文件、不换策略指针、不写审计。
func TestScopeAPIValidateDoesNotPersist(t *testing.T) {
	m, h, token := newScopeAPIFixture(t)
	initialDigest := m.Scope().Digest()
	if _, err := os.Stat(m.ScopePath()); !os.IsNotExist(err) {
		t.Fatalf("初始不应存在策略文件: %v", err)
	}

	if rec := scopeAPICall(t, h, "", http.MethodPost, "/api/scope/validate", `{"version":1,"mode":"lab"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("未鉴权 validate 应为 401，实际 %d", rec.Code)
	}

	// 与当前 off 空策略等价：ok + digest 相同 + 无 diff。
	rec := scopeAPICall(t, h, token, http.MethodPost, "/api/scope/validate", `{"version":1,"mode":"off"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("validate 等价策略 = %d (%s)", rec.Code, rec.Body.String())
	}
	out := scopeAPIDecode(t, rec)
	if out["ok"] != true || out["digest"] != initialDigest {
		t.Fatalf("等价策略应 ok 且 digest 一致: %v", out)
	}
	if _, hasDiff := out["diff"]; hasDiff {
		t.Fatalf("与当前策略等价时不应返回 diff: %v", out)
	}

	// 合法但不同于当前：返回 ok/digest/diff，且不落盘、不换指针。
	const labBody = `{"version":1,"mode":"lab","allow":[{"type":"cidr","value":"127.0.0.0/8"}],"deny":[],"budget":{"max_requests_per_target":500}}`
	rec = scopeAPICall(t, h, token, http.MethodPost, "/api/scope/validate", labBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("validate 合法策略 = %d (%s)", rec.Code, rec.Body.String())
	}
	out = scopeAPIDecode(t, rec)
	if out["ok"] != true {
		t.Fatalf("validate 应返回 ok=true: %v", out)
	}
	digest, _ := out["digest"].(string)
	if digest == "" || digest == initialDigest {
		t.Fatalf("validate digest = %q（initial=%q）", digest, initialDigest)
	}
	diff, _ := out["diff"].(map[string]any)
	if diff["changed"] != true || diff["mode_from"] != string(scope.ModeOff) || diff["mode_to"] != string(scope.ModeLab) {
		t.Fatalf("diff 摘要异常: %v", diff)
	}
	if diff["allow_from"] != float64(0) || diff["allow_to"] != float64(1) {
		t.Fatalf("diff 规则条数异常: %v", diff)
	}
	if m.Scope().Digest() != initialDigest {
		t.Fatal("validate 不应改变运行时策略")
	}
	if _, err := os.Stat(m.ScopePath()); !os.IsNotExist(err) {
		t.Fatalf("validate 不应写策略文件: %v", err)
	}
	if stats, _ := scopeAPIDecode(t, scopeAPICall(t, h, token, http.MethodGet, "/api/scope", ""))["stats"].(map[string]any); stats["allow"] != float64(0) || stats["deny"] != float64(0) {
		t.Fatalf("validate 不应写审计/计数: %v", stats)
	}

	// 非法输入一律 400，错误信息中文且带字段定位（不回显策略正文）。
	bads := []struct {
		body string
		want string
	}{
		{`{"version":1,"mode":"bogus"}`, "mode"},
		{`{"version":1,"allow":[{"type":"port","value":"80"}]}`, "allow[0]"},
		{`{"version":1,"modee":"lab"}`, "unknown field"},
		{`{`, "解析策略 JSON"},
		{``, "请求体为空"},
		{`null`, "null"},
	}
	for _, tc := range bads {
		rec := scopeAPICall(t, h, token, http.MethodPost, "/api/scope/validate", tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("validate 非法输入 %q 应 400，实际 %d (%s)", tc.body, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("validate 错误应含 %q，实际: %s", tc.want, rec.Body.String())
		}
	}
	if m.Scope().Digest() != initialDigest {
		t.Fatal("非法 validate 不应改变运行时策略")
	}
}

// GET /api/scope/preset/lab：返回默认 lab 策略，结构与 digest 正确且无副作用。
func TestScopeAPIPresetLab(t *testing.T) {
	m, h, token := newScopeAPIFixture(t)
	if rec := scopeAPICall(t, h, "", http.MethodGet, "/api/scope/preset/lab", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("未鉴权 preset 应为 401，实际 %d", rec.Code)
	}
	rec := scopeAPICall(t, h, token, http.MethodGet, "/api/scope/preset/lab", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("preset/lab = %d (%s)", rec.Code, rec.Body.String())
	}
	// 原始响应必须是可直接放进 textarea 的合法策略 JSON。
	p, err := scope.ParsePolicy(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("preset 响应不是合法策略: %v", err)
	}
	want := scope.DefaultLabPolicy()
	if p.Mode != scope.ModeLab || p.Version != 1 {
		t.Fatalf("preset 模式/版本异常: mode=%q version=%d", p.Mode, p.Version)
	}
	if len(p.Allow) != 6 || len(p.Deny) != 2 {
		t.Fatalf("preset 规则数异常: allow=%d deny=%d", len(p.Allow), len(p.Deny))
	}
	if p.Budget != want.Budget {
		t.Fatalf("preset budget = %+v，期望 %+v", p.Budget, want.Budget)
	}
	if got, wantDigest := p.Digest(), want.Digest(); got != wantDigest {
		t.Fatalf("preset digest = %s，期望 %s", got, wantDigest)
	}

	// 无副作用：不换运行时策略、不写策略文件。
	if m.Scope().Digest() == p.Digest() {
		t.Fatal("preset 不应改变运行时策略")
	}
	if _, err := os.Stat(m.ScopePath()); !os.IsNotExist(err) {
		t.Fatalf("preset 不应写策略文件: %v", err)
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
