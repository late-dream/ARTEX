package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/selfupdate"
)

// 未注入更新源的构建：/api/update/check 必须直接返回"已禁用"，不能去请求 GitHub
// （上游仓库已下线，请求只会 404 并被误报成"检查失败"）。
// 这里不依赖构建标志，用包级变量 + t.Cleanup 还原，避免污染同包其他用例。
func TestUpdateCheckDisabledWithoutRepo(t *testing.T) {
	old := selfupdate.Repo
	selfupdate.Repo = ""
	t.Cleanup(func() { selfupdate.Repo = old })

	s := &Server{}
	rec := httptest.NewRecorder()
	s.updateCheck(rec, httptest.NewRequest(http.MethodGet, "/api/update/check", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("解析响应: %v", err)
	}
	if disabled, _ := out["disabled"].(bool); !disabled {
		t.Fatalf("disabled = %v, want true", out["disabled"])
	}
	if repo, _ := out["repo"].(string); repo != "" {
		t.Fatalf("repo = %q, want 空", repo)
	}
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, "未配置更新源") {
		t.Fatalf("error = %q, 应包含「未配置更新源」", msg)
	}
	if _, ok := out["latest"]; ok {
		t.Fatalf("未配置更新源时不应带 latest 字段: %v", out["latest"])
	}
}

// 未配置更新源时 apply 也必须拒绝，不能走到下载逻辑。
func TestUpdateApplyRejectedWithoutRepo(t *testing.T) {
	old := selfupdate.Repo
	selfupdate.Repo = ""
	t.Cleanup(func() { selfupdate.Repo = old })

	s := &Server{}
	rec := httptest.NewRecorder()
	s.updateApply(rec, httptest.NewRequest(http.MethodPost, "/api/update/apply", nil))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "未配置更新源") {
		t.Fatalf("body = %q, 应包含「未配置更新源」", rec.Body.String())
	}
}
