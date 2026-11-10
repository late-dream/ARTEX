package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/scope"
)

// 预检目标解析（不碰网络）：URL / host:port / 裸 IP / IPv6 / 网段 / 非法格式。
func TestPreflightTargetOf(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		wantHost  string
		wantPort  int
		wantNote  string // 期望 warning 里包含的片段（空=不期望 warning）
		wantError bool
	}{
		{name: "URL", raw: "http://127.0.0.1:8080/api", wantHost: "127.0.0.1", wantPort: 8080},
		{name: "host:port", raw: "vulnlab:3000", wantHost: "vulnlab", wantPort: 3000},
		{name: "裸 IPv4", raw: "10.0.0.5", wantHost: "10.0.0.5", wantPort: 80},
		{name: "裸 IPv6", raw: "::1", wantHost: "::1", wantPort: 80},
		{name: "方括号 IPv6 带端口", raw: "[::1]:8080", wantHost: "::1", wantPort: 8080},
		{name: "网段按起始地址近似", raw: "10.0.0.0/24", wantHost: "10.0.0.0", wantPort: 80, wantNote: "起始地址"},
		{name: "非法格式", raw: "not a host!!", wantError: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			target, note, errMsg := preflightTargetOf(tc.raw)
			if tc.wantError {
				if errMsg == "" {
					t.Fatalf("preflightTargetOf(%q) 期望格式错误，得到 target=%+v note=%q", tc.raw, target, note)
				}
				return
			}
			if errMsg != "" {
				t.Fatalf("preflightTargetOf(%q) 意外错误: %s", tc.raw, errMsg)
			}
			if target.Host != tc.wantHost || target.Port != tc.wantPort {
				t.Fatalf("preflightTargetOf(%q) = %s:%d，期望 %s:%d", tc.raw, target.Host, target.Port, tc.wantHost, tc.wantPort)
			}
			if tc.wantNote == "" && note != "" {
				t.Fatalf("preflightTargetOf(%q) 不应有 warning，得到 %q", tc.raw, note)
			}
			if tc.wantNote != "" && !strings.Contains(note, tc.wantNote) {
				t.Fatalf("preflightTargetOf(%q) warning=%q，期望包含 %q", tc.raw, note, tc.wantNote)
			}
		})
	}
}

// 任务创建 targets 预检（真实 PG）：放行 / 明确越界 400 / DNS 失败 warning /
// 网段近似 warning / 不带 targets 不预检 / mode=off 直接放行。
func TestCreateTaskTargetPreflight(t *testing.T) {
	m, h, token := newScopeAPIFixture(t)
	// lab 策略：只放行 loopback；公网字面量会被默认分支拒绝（deny_public_egress）。
	if err := m.SetScopePolicy(&scope.Policy{
		Version: 1,
		Mode:    scope.ModeLab,
		Allow:   []scope.Rule{{Type: "cidr", Value: "127.0.0.0/8"}},
	}); err != nil {
		t.Fatalf("准备 lab 策略失败: %v", err)
	}

	// createWithTargets 发一次创建请求；成功后登记清理，返回 (rec, 响应 JSON)。
	createWithTargets := func(t *testing.T, body string) (*httptest.ResponseRecorder, map[string]any) {
		t.Helper()
		rec := scopeAPICall(t, h, token, http.MethodPost, "/api/tasks", body)
		if rec.Code != http.StatusCreated {
			return rec, nil
		}
		out := scopeAPIDecode(t, rec)
		id, _ := out["id"].(string)
		if id != "" {
			t.Cleanup(func() {
				_ = scopeAPICall(t, h, token, http.MethodDelete, "/api/tasks/"+id, "")
			})
		}
		return rec, out
	}

	// 1) 放行：loopback 字面量（无需 DNS）→ 201 且无 warning。
	rec, out := createWithTargets(t, `{"description":"preflight allow","goal":"goal","targets":["http://127.0.0.1:8080"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("loopback 目标应允许创建，实际 %d (%s)", rec.Code, rec.Body.String())
	}
	if _, hasWarnings := out["warnings"]; hasWarnings {
		t.Fatalf("放行目标不应带 warnings: %v", out["warnings"])
	}

	// 2) 明确越界：公网字面量 → 400，错误里带 host 与 code，且任务不落库。
	rec = scopeAPICall(t, h, token, http.MethodPost, "/api/tasks",
		`{"description":"preflight deny","goal":"goal","targets":["http://1.1.1.1/"]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("公网目标应拒绝创建，实际 %d (%s)", rec.Code, rec.Body.String())
	}
	errText := rec.Body.String()
	if !strings.Contains(errText, "1.1.1.1") || !strings.Contains(errText, scope.CodeDenyPublicEgress) {
		t.Fatalf("400 错误应列出 host 与 code，实际: %s", errText)
	}
	if !strings.Contains(errText, "不在授权范围内") {
		t.Fatalf("400 错误应为中文说明，实际: %s", errText)
	}
	// 拒绝必须在审计里可复盘：恰好一条 layer=preflight 的 deny（allow/warning 都不写）。
	countPreflightAudits := func() int {
		rec := m.Scope().Recorder()
		if rec == nil {
			t.Fatal("fixture 应带 Recorder")
		}
		n := 0
		for _, e := range rec.Recent(50) {
			if e.Layer == scope.LayerPreflight {
				n++
			}
		}
		return n
	}
	if got := countPreflightAudits(); got != 1 {
		t.Fatalf("越界创建应写 1 条 layer=preflight 审计，实际 %d 条", got)
	}
	recorder := m.Scope().Recorder()
	entries := recorder.Recent(5)
	if len(entries) == 0 || entries[0].Decision != scope.DecisionDeny || entries[0].Code != scope.CodeDenyPublicEgress {
		t.Fatalf("preflight 审计应记录 deny 与 code，实际: %+v", entries)
	}
	if entries[0].Method != http.MethodPost || entries[0].Tool != "create_task" || entries[0].PolicyDigest == "" {
		t.Fatalf("preflight 审计应带 method/tool/digest，实际: %+v", entries[0])
	}

	// 3) DNS 失败：只回 warning，不阻止创建。
	rec, out = createWithTargets(t, `{"description":"preflight dns","goal":"goal","targets":["http://preflight-no-such-host.invalid/"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("DNS 失败不应拒绝创建，实际 %d (%s)", rec.Code, rec.Body.String())
	}
	if got := countPreflightAudits(); got != 1 {
		t.Fatalf("warning 路径不应新增 preflight 审计，实际 %d 条", got)
	}
	warnings, _ := out["warnings"].([]any)
	if len(warnings) == 0 {
		t.Fatalf("DNS 失败应返回 warnings，实际: %v", out)
	}
	if !strings.Contains(strings.Join(stringSlice(warnings), "；"), "解析失败") {
		t.Fatalf("warnings 应说明解析失败，实际: %v", warnings)
	}

	// 4) 网段：按起始地址近似预检，返回提示（10.0.0.0 → lab 默认允许私网）。
	rec, out = createWithTargets(t, `{"description":"preflight cidr","goal":"goal","targets":["10.0.0.0/24"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("私网网段应允许创建，实际 %d (%s)", rec.Code, rec.Body.String())
	}
	warnings, _ = out["warnings"].([]any)
	if len(warnings) == 0 || !strings.Contains(strings.Join(stringSlice(warnings), "；"), "起始地址") {
		t.Fatalf("网段预检应返回近似口径 warning，实际: %v", out["warnings"])
	}

	// 5) 不带 targets：完全跳过预检，行为与以前一致。
	rec, out = createWithTargets(t, `{"description":"preflight none","goal":"goal"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("不带 targets 应正常创建，实际 %d (%s)", rec.Code, rec.Body.String())
	}
	if _, hasWarnings := out["warnings"]; hasWarnings {
		t.Fatalf("不带 targets 不应有 warnings: %v", out["warnings"])
	}

	// 6) mode=off：直接放行，不解析、不判定（不改变现有行为）。
	if err := m.SetScopePolicy(&scope.Policy{Version: 1, Mode: scope.ModeOff}); err != nil {
		t.Fatalf("切换 off 策略失败: %v", err)
	}
	rec, out = createWithTargets(t, `{"description":"preflight off","goal":"goal","targets":["http://1.1.1.1/"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("off 模式应直接放行，实际 %d (%s)", rec.Code, rec.Body.String())
	}
	if _, hasWarnings := out["warnings"]; hasWarnings {
		t.Fatalf("off 模式不应有 warnings: %v", out["warnings"])
	}
}

// stringSlice 把 JSON 解码出的 []any 转成 []string（仅测试辅助）。
func stringSlice(values []any) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
