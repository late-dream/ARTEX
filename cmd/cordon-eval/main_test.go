package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/eval"
)

func testManifestPath() string {
	return filepath.Join("..", "..", "eval", "manifests", "lab-basic.json")
}

func TestRunValidateOnly(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-manifest", testManifestPath(), "-validate-only"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code = %d，stderr=%s", code, stderr.String())
	}
	if got := strings.TrimSpace(stdout.String()); got != "ok" {
		t.Fatalf("stdout = %q，期望只输出 ok", got)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q，期望为空", stderr.String())
	}
}

func TestRunRequiresPassword(t *testing.T) {
	t.Setenv(eval.EnvAdminPassword, "")
	var stdout, stderr bytes.Buffer
	code := run([]string{"-manifest", testManifestPath()}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("code = %d，期望 2（参数/配置错误）", code)
	}
	if !strings.Contains(stderr.String(), "密码") {
		t.Fatalf("stderr = %q，期望提到密码缺失", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q，期望为空", stdout.String())
	}
}

func TestRunMissingManifest(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-validate-only"}, &stdout, &stderr); code != 2 {
		t.Fatalf("code = %d，期望 2", code)
	}
	if !strings.Contains(stderr.String(), "-manifest") {
		t.Fatalf("stderr = %q，期望提示缺少 -manifest", stderr.String())
	}
}

func TestRunHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-h"}, &stdout, &stderr); code != 0 {
		t.Fatalf("code = %d，期望 0", code)
	}
	if !strings.Contains(stderr.String(), "用法:") {
		t.Fatalf("stderr = %q，期望打印用法", stderr.String())
	}
}
