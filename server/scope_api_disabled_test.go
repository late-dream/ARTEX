package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/scope"
)

// 显式 -scope-mode off 的进程是只读的：GET 报告 disabled=true，PUT 返回 409 且
// 不写盘——应急停止不能从 UI 撤销（否则一次保存就把拦截重新打开）。
func TestScopeAPIDisabledIsReadOnly(t *testing.T) {
	policyPath := filepath.Join(t.TempDir(), "scope-policy.json")
	m := &Manager{
		scope:         scope.NewRuntime(nil, nil), // off 空策略
		scopePath:     policyPath,
		scopeDisabled: true,
	}
	s := &Server{m: m}

	// GET：mode=off、disabled=true、path 仍是真实策略路径（文件可保留不动）。
	rec := httptest.NewRecorder()
	s.scopeGet(rec, httptest.NewRequest(http.MethodGet, "/api/scope", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET 状态码 = %d，期望 200: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Mode     string `json:"mode"`
		Disabled bool   `json:"disabled"`
		Path     string `json:"path"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("GET 响应不是合法 JSON: %v", err)
	}
	if !got.Disabled {
		t.Fatal("禁用态 GET 应返回 disabled=true")
	}
	if got.Mode != string(scope.ModeOff) {
		t.Fatalf("禁用态 mode = %q，期望 off", got.Mode)
	}
	if got.Path != policyPath {
		t.Fatalf("禁用态 path = %q，期望 %q（文件保留，不能换成假路径）", got.Path, policyPath)
	}

	// PUT：合法策略也必须 409，且不落盘、不改运行时。
	const body = `{"policy":{"version":1,"mode":"lab","allow":[{"type":"cidr","value":"127.0.0.0/8"}]}}`
	rec = httptest.NewRecorder()
	s.scopePut(rec, httptest.NewRequest(http.MethodPut, "/api/scope", bytes.NewReader([]byte(body))))
	if rec.Code != http.StatusConflict {
		t.Fatalf("禁用态 PUT 状态码 = %d，期望 409: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "已按 -scope-mode off 禁用") {
		t.Fatalf("409 响应应带中文原因，实际: %s", rec.Body.String())
	}
	if _, err := os.Stat(policyPath); !os.IsNotExist(err) {
		t.Fatalf("禁用态 PUT 不应写策略文件: %v", err)
	}
	if gotMode := m.Scope().Policy().Mode; gotMode != scope.ModeOff {
		t.Fatalf("禁用态 PUT 不应改动运行时策略，mode = %q", gotMode)
	}
}
