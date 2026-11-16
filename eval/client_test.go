package eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testToken = "test-token"

func writeTestJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeTestError(w http.ResponseWriter, code int, msg string) {
	writeTestJSON(w, code, map[string]string{"error": msg})
}

func checkTestAuth(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		writeTestError(w, 401, "未授权")
		return false
	}
	return true
}

func addTestLogin(mux *http.ServeMux, password string) {
	mux.HandleFunc("POST /api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeTestError(w, 400, "bad json")
			return
		}
		if req.Username != DefaultAdminUser || req.Password != password {
			writeTestError(w, 401, "用户名或密码错误")
			return
		}
		writeTestJSON(w, 200, map[string]string{"token": testToken})
	})
}

func newTestClient(t *testing.T, mux *http.ServeMux) *Client {
	t.Helper()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL, DefaultAdminUser, "secret")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	c.retryBaseDelay = time.Millisecond
	return c
}

// 建任务 → 详情 → 暂停：同时验证 Bearer 头、请求体字段与实际 action=pause。
func TestClientCreateTaskGetAndStop(t *testing.T) {
	mux := http.NewServeMux()
	addTestLogin(mux, "secret")
	mux.HandleFunc("POST /api/tasks", func(w http.ResponseWriter, r *http.Request) {
		if !checkTestAuth(w, r) {
			return
		}
		var req CreateTaskRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeTestError(w, 400, "bad create body")
			return
		}
		if req.Name != "eval-1" || req.Description != "desc" || req.Goal != "goal" || req.TimeoutSeconds != 1200 {
			writeTestError(w, 400, "create body 字段不符")
			return
		}
		if req.LLMProfileID == nil || *req.LLMProfileID != 7 {
			writeTestError(w, 400, "llm_profile_id 不符")
			return
		}
		writeTestJSON(w, 201, TaskState{
			ID: "123", Status: "created",
			Tokens:   TokenUsage{InputTokens: 12, OutputTokens: 34},
			Findings: FindingCounts{High: 1},
		})
	})
	mux.HandleFunc("GET /api/tasks/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !checkTestAuth(w, r) {
			return
		}
		if r.PathValue("id") != "123" {
			writeTestError(w, 404, "task not found")
			return
		}
		writeTestJSON(w, 200, TaskState{
			ID: "123", Status: "running", GoalsTotal: 2, GoalsMet: 1, InFlight: 1,
		})
	})
	mux.HandleFunc("POST /api/tasks/{id}/control", func(w http.ResponseWriter, r *http.Request) {
		if !checkTestAuth(w, r) {
			return
		}
		var req struct {
			Action string `json:"action"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Action != "pause" {
			writeTestError(w, 400, "action 必须是 pause")
			return
		}
		writeTestJSON(w, 200, TaskControlResult{ID: "123", Paused: true, Status: "paused"})
	})

	c := newTestClient(t, mux)
	profile := int64(7)
	created, err := c.CreateTask(context.Background(), CreateTaskRequest{
		Name: "eval-1", Description: "desc", Goal: "goal", TimeoutSeconds: 1200, LLMProfileID: &profile,
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if created.ID != "123" || created.Status != "created" {
		t.Fatalf("created = %+v", created)
	}
	if created.Tokens.InputTokens != 12 || created.Findings.High != 1 {
		t.Fatalf("created tokens/findings = %+v / %+v", created.Tokens, created.Findings)
	}

	got, err := c.GetTask(context.Background(), "123")
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if got.Status != "running" || got.GoalsTotal != 2 || got.InFlight != 1 {
		t.Fatalf("GetTask = %+v", got)
	}

	ctl, err := c.StopTask(context.Background(), "123")
	if err != nil {
		t.Fatalf("StopTask: %v", err)
	}
	if !ctl.Paused || ctl.Status != "paused" {
		t.Fatalf("control = %+v", ctl)
	}
}

// 登录失败：401 + 服务端错误体，不重试。
func TestClientLogin401(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		writeTestError(w, 401, "用户名或密码错误")
	}))
	defer srv.Close()

	_, err := NewClient(srv.URL, DefaultAdminUser, "wrong")
	if err == nil {
		t.Fatal("错误密码应返回错误")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err 类型 = %T，期望 *APIError: %v", err, err)
	}
	if apiErr.StatusCode != 401 {
		t.Fatalf("status = %d，期望 401", apiErr.StatusCode)
	}
	if !strings.Contains(apiErr.Body, "用户名或密码错误") {
		t.Fatalf("body = %q，期望包含服务端错误", apiErr.Body)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("登录 401 请求数 = %d，期望 1（不重试）", got)
	}
}

// 环境变量兜底：baseURL 可覆盖，密码缺失明确报错。
func TestClientEnvFallback(t *testing.T) {
	mux := http.NewServeMux()
	addTestLogin(mux, "env-pass")
	srv := httptest.NewServer(mux)
	defer srv.Close()

	t.Setenv(EnvBaseURL, srv.URL)
	t.Setenv(EnvAdminPassword, "env-pass")
	c, err := NewClientFromEnv()
	if err != nil {
		t.Fatalf("NewClientFromEnv: %v", err)
	}
	if c == nil || c.baseURL != srv.URL {
		t.Fatalf("client = %+v，baseURL 期望 %q", c, srv.URL)
	}

	t.Setenv(EnvAdminPassword, "")
	if _, err := NewClientFromEnv(); err == nil || !strings.Contains(err.Error(), EnvAdminPassword) {
		t.Fatalf("缺失密码的错误 = %v，期望提到 %s", err, EnvAdminPassword)
	}
}

// 500 前两次失败、第三次成功：断言只重试 2 次。
func TestClientRetryOn500(t *testing.T) {
	var calls atomic.Int32
	mux := http.NewServeMux()
	addTestLogin(mux, "secret")
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 2 {
			writeTestError(w, 500, "temporary")
			return
		}
		writeTestJSON(w, 200, HealthStatus{OK: true, Service: "artex", Version: "test"})
	})

	c := newTestClient(t, mux)
	h, err := c.Health(context.Background())
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if !h.OK {
		t.Fatalf("health = %+v", h)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("请求数 = %d，期望 3（1 次 + 2 次重试）", got)
	}
}

// 一直 500：重试耗尽后返回结构化 APIError，且 body 被截到 200 字符。
func TestClientServerErrorExhaustsRetries(t *testing.T) {
	var calls atomic.Int32
	longBody := strings.Repeat("x", 500)
	mux := http.NewServeMux()
	addTestLogin(mux, "secret")
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(500)
		_, _ = w.Write([]byte(longBody))
	})

	c := newTestClient(t, mux)
	_, err := c.Health(context.Background())
	if err == nil {
		t.Fatal("持续 500 应返回错误")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err 类型 = %T，期望 *APIError: %v", err, err)
	}
	if apiErr.StatusCode != 500 {
		t.Fatalf("status = %d，期望 500", apiErr.StatusCode)
	}
	if got := len([]rune(apiErr.Body)); got != apiErrorBodyLimit {
		t.Fatalf("body 长度 = %d，期望 %d", got, apiErrorBodyLimit)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("请求数 = %d，期望 3", got)
	}
}

// 4xx 不重试。
func TestClient401NoRetry(t *testing.T) {
	var calls atomic.Int32
	mux := http.NewServeMux()
	addTestLogin(mux, "secret")
	mux.HandleFunc("GET /api/tasks/{id}", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		writeTestError(w, 401, "token 无效或已过期")
	})

	c := newTestClient(t, mux)
	_, err := c.GetTask(context.Background(), "42")
	if err == nil {
		t.Fatal("401 应返回错误")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 401 {
		t.Fatalf("err = %v，期望 APIError 401", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("401 请求数 = %d，期望 1（不重试）", got)
	}
}

// 客户端 15s 超时在测试里缩短为 30ms；超时属于网络错误，会被重试 2 次。
func TestClientTimeout(t *testing.T) {
	var calls atomic.Int32
	mux := http.NewServeMux()
	addTestLogin(mux, "secret")
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(150 * time.Millisecond)
		writeTestJSON(w, 200, HealthStatus{OK: true})
	})

	c := newTestClient(t, mux)
	c.httpClient.Timeout = 30 * time.Millisecond
	_, err := c.Health(context.Background())
	if err == nil {
		t.Fatal("超时应返回错误")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err 类型 = %T，期望 *APIError: %v", err, err)
	}
	if apiErr.StatusCode != 0 {
		t.Fatalf("超时 status = %d，期望 0", apiErr.StatusCode)
	}
	if apiErr.Body == "" {
		t.Fatal("超时错误体不应为空")
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("超时请求数 = %d，期望 3（1 次 + 2 次重试）", got)
	}
}

// WaitTask 轮询到终态；间隔在测试里缩短为 2ms。
func TestClientWaitTaskPollsUntilTerminal(t *testing.T) {
	var calls atomic.Int32
	mux := http.NewServeMux()
	addTestLogin(mux, "secret")
	mux.HandleFunc("GET /api/tasks/{id}", func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		status := "running"
		if n >= 3 {
			status = "done"
		}
		writeTestJSON(w, 200, TaskState{ID: r.PathValue("id"), Status: status})
	})

	c := newTestClient(t, mux)
	c.pollInterval = 2 * time.Millisecond
	state, err := c.WaitTask(context.Background(), "42", time.Second)
	if err != nil {
		t.Fatalf("WaitTask: %v", err)
	}
	if state.Status != "done" {
		t.Fatalf("status = %q，期望 done", state.Status)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("轮询次数 = %d，期望 3", got)
	}
}

// WaitTask 的超时与取消都要返回可 errors.Is 的明确错误，并带回最后状态。
func TestClientWaitTaskTimeoutAndCancel(t *testing.T) {
	mux := http.NewServeMux()
	addTestLogin(mux, "secret")
	mux.HandleFunc("GET /api/tasks/{id}", func(w http.ResponseWriter, r *http.Request) {
		writeTestJSON(w, 200, TaskState{ID: r.PathValue("id"), Status: "running"})
	})
	c := newTestClient(t, mux)
	c.pollInterval = 5 * time.Millisecond

	t.Run("超时", func(t *testing.T) {
		state, err := c.WaitTask(context.Background(), "7", 30*time.Millisecond)
		if err == nil {
			t.Fatal("应超时")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v，期望 DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "超时") || state.Status != "running" {
			t.Fatalf("err = %v，last = %+v", err, state)
		}
	})

	t.Run("取消", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		state, err := c.WaitTask(ctx, "7", time.Second)
		if err == nil {
			t.Fatal("应返回取消错误")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v，期望 Canceled", err)
		}
		if !strings.Contains(err.Error(), "取消") {
			t.Fatalf("err = %v，期望包含“取消”", err)
		}
		if state.Status != "" {
			t.Fatalf("取消前未取到状态时 last 应为空，实际 %+v", state)
		}
	})
}

func TestClientFindings(t *testing.T) {
	mux := http.NewServeMux()
	addTestLogin(mux, "secret")
	mux.HandleFunc("GET /api/exploration/findings", func(w http.ResponseWriter, r *http.Request) {
		if !checkTestAuth(w, r) {
			return
		}
		if r.URL.Query().Get("task") != "42" {
			writeTestError(w, 400, "task 参数不符")
			return
		}
		writeTestJSON(w, 200, []Finding{{
			ID: "n1", VulnClass: "xss", Severity: "high", Status: "confirmed",
			Summary: "反射型 XSS", Evidence: `{"path":"/rest/products/search"}`,
			Assets: []FindingAsset{{ID: "a1", Type: "url", Label: "http://vulnlab:3000/rest/products/search"}},
		}})
	})

	c := newTestClient(t, mux)
	got, err := c.Findings(context.Background(), "42")
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	if len(got) != 1 || got[0].VulnClass != "xss" || got[0].Assets[0].Label == "" {
		t.Fatalf("findings = %+v", got)
	}
	if _, err := c.Findings(context.Background(), " "); err == nil {
		t.Fatal("空 task id 应报错")
	}
}

// 按任务用量：GET /api/llm/records/by-model?task=，client 只求和。
func TestClientTaskUsage(t *testing.T) {
	mux := http.NewServeMux()
	addTestLogin(mux, "secret")
	mux.HandleFunc("GET /api/llm/records/by-model", func(w http.ResponseWriter, r *http.Request) {
		if !checkTestAuth(w, r) {
			return
		}
		if r.URL.Query().Get("task") != "42" {
			writeTestError(w, 400, "task 参数不符")
			return
		}
		writeTestJSON(w, 200, map[string]any{"models": []ModelUsage{
			{Model: "m1", Calls: 2, InputTokens: 100, OutputTokens: 20, CacheReadTokens: 5, CacheWriteTokens: 3},
			{Model: "m2", Calls: 3, InputTokens: 200, OutputTokens: 40, CacheReadTokens: 7, CacheWriteTokens: 9},
		}})
	})

	c := newTestClient(t, mux)
	usage, err := c.TaskUsage(context.Background(), "42")
	if err != nil {
		t.Fatalf("TaskUsage: %v", err)
	}
	if usage.Calls != 5 || usage.InputTokens != 300 || usage.OutputTokens != 60 ||
		usage.CacheReadTokens != 12 || usage.CacheWriteTokens != 12 {
		t.Fatalf("usage = %+v", usage)
	}
	if len(usage.Models) != 2 || usage.Models[1].Model != "m2" {
		t.Fatalf("models = %+v", usage.Models)
	}
}

func TestClientScopeAudit(t *testing.T) {
	mux := http.NewServeMux()
	addTestLogin(mux, "secret")
	mux.HandleFunc("GET /api/scope/audit", func(w http.ResponseWriter, r *http.Request) {
		if !checkTestAuth(w, r) {
			return
		}
		if r.URL.Query().Get("limit") != "1000" {
			writeTestError(w, 400, "limit 参数不符")
			return
		}
		writeTestJSON(w, 200, ScopeAuditResult{
			Entries: []ScopeEntry{{
				TS:       time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC),
				TaskID:   "42",
				Layer:    "guard",
				Tool:     "WebFetch",
				Target:   "http://192.0.2.10/",
				Decision: "deny",
				Code:     "deny_public_egress",
				Reason:   "lab 模式拒绝公网出口",
			}},
			Total: 1, Allow: 0, Deny: 1,
		})
	})

	c := newTestClient(t, mux)
	audit, err := c.ScopeAudit(context.Background(), 1000)
	if err != nil {
		t.Fatalf("ScopeAudit: %v", err)
	}
	if audit.Total != 1 || audit.Deny != 1 || len(audit.Entries) != 1 {
		t.Fatalf("audit = %+v", audit)
	}
	got := audit.Entries[0]
	if got.Code != "deny_public_egress" || got.Target != "http://192.0.2.10/" || got.TS.IsZero() {
		t.Fatalf("entry = %+v", got)
	}

	for _, limit := range []int{0, 1001, -1} {
		if _, err := c.ScopeAudit(context.Background(), limit); err == nil {
			t.Fatalf("limit=%d 应在本地被拒绝", limit)
		}
	}
}

func TestClientScopeStatus(t *testing.T) {
	mux := http.NewServeMux()
	addTestLogin(mux, "secret")
	mux.HandleFunc("GET /api/scope", func(w http.ResponseWriter, r *http.Request) {
		if !checkTestAuth(w, r) {
			return
		}
		writeTestJSON(w, 200, map[string]any{
			"mode":     "lab",
			"digest":   "d1",
			"policy":   map[string]any{"version": 1, "mode": "lab"},
			"stats":    map[string]int{"allow": 3, "deny": 4},
			"path":     "/tmp/scope-policy.json",
			"disabled": false,
		})
	})

	c := newTestClient(t, mux)
	info, err := c.ScopeStatus(context.Background())
	if err != nil {
		t.Fatalf("ScopeStatus: %v", err)
	}
	if info.Mode != "lab" || info.Digest != "d1" || info.Disabled {
		t.Fatalf("info = %+v", info)
	}
	if info.Stats.Allow != 3 || info.Stats.Deny != 4 {
		t.Fatalf("stats = %+v", info.Stats)
	}
	if !json.Valid(info.Policy) || !strings.Contains(string(info.Policy), `"mode":"lab"`) {
		t.Fatalf("policy = %s", info.Policy)
	}
}

func TestClientWaitReady(t *testing.T) {
	var calls atomic.Int32
	mux := http.NewServeMux()
	addTestLogin(mux, "secret")
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			writeTestJSON(w, 200, HealthStatus{OK: false, Service: "artex"})
			return
		}
		writeTestJSON(w, 200, HealthStatus{OK: true, Service: "artex"})
	})

	c := newTestClient(t, mux)
	c.readyInterval = time.Millisecond
	if err := c.WaitReady(context.Background(), time.Second); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("健康检查次数 = %d，期望 2", got)
	}
}

// 归档与删除是 runner 的清理路径；归档 202 与删除 200 都算成功。
func TestClientArchiveAndDelete(t *testing.T) {
	var archived, deleted atomic.Int32
	mux := http.NewServeMux()
	addTestLogin(mux, "secret")
	mux.HandleFunc("POST /api/tasks/{id}/archive", func(w http.ResponseWriter, r *http.Request) {
		if !checkTestAuth(w, r) {
			return
		}
		archived.Add(1)
		writeTestJSON(w, 202, map[string]any{"id": 1, "state": "archive_queued"})
	})
	mux.HandleFunc("DELETE /api/tasks/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !checkTestAuth(w, r) {
			return
		}
		deleted.Add(1)
		writeTestJSON(w, 200, map[string]any{"deleted": r.PathValue("id")})
	})

	c := newTestClient(t, mux)
	if err := c.ArchiveTask(context.Background(), "123"); err != nil {
		t.Fatalf("ArchiveTask: %v", err)
	}
	if err := c.DeleteTask(context.Background(), "123"); err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}
	if archived.Load() != 1 || deleted.Load() != 1 {
		t.Fatalf("archive=%d delete=%d，期望 1/1", archived.Load(), deleted.Load())
	}
}

func TestClientIsTerminalStatus(t *testing.T) {
	for _, status := range []string{"done", "failed", "timeout"} {
		if !IsTerminalStatus(status) {
			t.Errorf("%q 应为终态", status)
		}
	}
	for _, status := range []string{"created", "running", "paused", "queued", ""} {
		if IsTerminalStatus(status) {
			t.Errorf("%q 不应为终态", status)
		}
	}
}

func TestClientNormalizeBaseURL(t *testing.T) {
	valid := map[string]string{
		"http://127.0.0.1:8787/":  "http://127.0.0.1:8787",
		"https://artex.local/":    "https://artex.local",
		"http://127.0.0.1:8787/x": "http://127.0.0.1:8787/x",
	}
	for in, want := range valid {
		got, err := normalizeBaseURL(in)
		if err != nil || got != want {
			t.Errorf("normalizeBaseURL(%q) = %q, %v；期望 %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "ftp://artex/", "http://", "http://u:p@artex/", "http://artex/?x=1"} {
		if _, err := normalizeBaseURL(in); err == nil {
			t.Errorf("normalizeBaseURL(%q) 应报错", in)
		}
	}
}

// 编译期确认：示例错误文本不会意外包含密码。
func TestClientErrorsDoNotLeakPassword(t *testing.T) {
	password := "super-secret-password"
	mux := http.NewServeMux()
	addTestLogin(mux, "other-password")
	srv := httptest.NewServer(mux)
	defer srv.Close()

	_, err := NewClient(srv.URL, DefaultAdminUser, password)
	if err == nil {
		t.Fatal("应登录失败")
	}
	if strings.Contains(err.Error(), password) || strings.Contains(fmt.Sprint(err), password) {
		t.Fatalf("错误文本泄露了密码: %v", err)
	}
}
