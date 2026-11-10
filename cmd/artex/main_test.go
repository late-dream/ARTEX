package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/scope"
)

func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}

// resolveScopeBootstrap 的优先级：flag > 环境变量 > 缺省；相对路径按数据目录
// 落地；只有显式 -scope-mode=off 才是 hard-off。
func TestResolveScopeBootstrap(t *testing.T) {
	dir := t.TempDir()
	policyDefault := filepath.Join(dir, "scope-policy.json")
	auditDefault := filepath.Join(dir, "scope-audit.jsonl")
	absPolicy := filepath.Join(dir, "abs", "custom.json")
	absFromCWD := func(p string) string {
		a, err := filepath.Abs(p)
		if err != nil {
			t.Fatalf("filepath.Abs(%q): %v", p, err)
		}
		return a
	}

	tests := []struct {
		name        string
		flagMode    string
		flagPolicy  string
		flagAudit   string
		envMode     string
		envPolicy   string
		envAudit    string
		wantMode    scope.Mode
		wantPolicy  string
		wantAudit   string
		wantInvalid bool
		wantOff     bool
		wantSource  string
	}{
		{
			name:       "全缺省为 off 与数据目录默认路径",
			wantMode:   scope.ModeOff,
			wantPolicy: policyDefault,
			wantAudit:  auditDefault,
			wantSource: envScopeMode,
		},
		{
			name:       "flag 模式生效",
			flagMode:   "lab",
			wantMode:   scope.ModeLab,
			wantPolicy: policyDefault,
			wantAudit:  auditDefault,
			wantSource: "-scope-mode",
		},
		{
			name:       "env 模式生效",
			envMode:    " AUTHORIZED ",
			wantMode:   scope.ModeAuthorized,
			wantPolicy: policyDefault,
			wantAudit:  auditDefault,
			wantSource: envScopeMode,
		},
		{
			name:       "flag 覆盖 env",
			flagMode:   " lab ",
			envMode:    "authorized",
			wantMode:   scope.ModeLab,
			wantPolicy: policyDefault,
			wantAudit:  auditDefault,
			wantSource: "-scope-mode",
		},
		{
			name:        "非法 flag 模式告警并按 off，且不触发 hard-off",
			flagMode:    "bogus",
			wantMode:    scope.ModeOff,
			wantPolicy:  policyDefault,
			wantAudit:   auditDefault,
			wantInvalid: true,
			wantOff:     false,
			wantSource:  "-scope-mode",
		},
		{
			name:       "显式 flag off 为 hard-off",
			flagMode:   " OFF ",
			wantMode:   scope.ModeOff,
			wantPolicy: policyDefault,
			wantAudit:  auditDefault,
			wantOff:    true,
			wantSource: "-scope-mode",
		},
		{
			name:       "env off 不是 hard-off（保持文件优先）",
			envMode:    "off",
			wantMode:   scope.ModeOff,
			wantPolicy: policyDefault,
			wantAudit:  auditDefault,
			wantSource: envScopeMode,
		},
		{
			name:       "flag 相对路径按 CWD 解析",
			flagMode:   "lab",
			flagPolicy: filepath.Join("custom", "policy.json"),
			flagAudit:  filepath.Join("logs", "audit.jsonl"),
			wantMode:   scope.ModeLab,
			wantPolicy: absFromCWD(filepath.Join("custom", "policy.json")),
			wantAudit:  absFromCWD(filepath.Join("logs", "audit.jsonl")),
			wantSource: "-scope-mode",
		},
		{
			name:       "env 相对路径按数据目录解析",
			envMode:    "lab",
			envPolicy:  "env-policy.json",
			envAudit:   filepath.Join("logs", "env-audit.jsonl"),
			wantMode:   scope.ModeLab,
			wantPolicy: filepath.Join(dir, "env-policy.json"),
			wantAudit:  filepath.Join(dir, "logs", "env-audit.jsonl"),
			wantSource: envScopeMode,
		},
		{
			name:       "绝对路径原样保留",
			flagPolicy: absPolicy,
			wantMode:   scope.ModeOff,
			wantPolicy: absPolicy,
			wantAudit:  auditDefault,
			wantSource: envScopeMode,
		},
		{
			name:       "flag 路径覆盖 env 路径",
			flagPolicy: "flag-policy.json",
			envPolicy:  "env-policy.json",
			envAudit:   "env-audit.jsonl",
			wantMode:   scope.ModeOff,
			wantPolicy: absFromCWD("flag-policy.json"),
			wantAudit:  filepath.Join(dir, "env-audit.jsonl"),
			wantSource: envScopeMode,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envScopeMode, tc.envMode)
			t.Setenv(envScopePolicy, tc.envPolicy)
			t.Setenv(envScopeAudit, tc.envAudit)

			b := resolveScopeBootstrap(tc.flagMode, tc.flagPolicy, tc.flagAudit, dir)
			if b.Mode != tc.wantMode {
				t.Fatalf("mode = %q，期望 %q", b.Mode, tc.wantMode)
			}
			if b.PolicyPath != tc.wantPolicy {
				t.Fatalf("policy = %q，期望 %q", b.PolicyPath, tc.wantPolicy)
			}
			if b.AuditPath != tc.wantAudit {
				t.Fatalf("audit = %q，期望 %q", b.AuditPath, tc.wantAudit)
			}
			if b.ModeInvalid != tc.wantInvalid {
				t.Fatalf("modeInvalid = %v，期望 %v", b.ModeInvalid, tc.wantInvalid)
			}
			if b.ExplicitOff != tc.wantOff {
				t.Fatalf("explicitOff = %v，期望 %v", b.ExplicitOff, tc.wantOff)
			}
			if b.ModeSource != tc.wantSource {
				t.Fatalf("modeSource = %q，期望 %q", b.ModeSource, tc.wantSource)
			}
		})
	}
}

// installScopeBootstrap 必须把结果写回 ARTEX_SCOPE_*，且 hard-off 只由显式
// off 决定：普通启动要清掉继承来的禁用值，避免上一次的应急停止残留。
func TestInstallScopeBootstrap(t *testing.T) {
	for _, name := range []string{envScopeMode, envScopePolicy, envScopeAudit, envScopeDisable} {
		t.Setenv(name, "inherited")
	}

	b := scopeBootstrap{Mode: scope.ModeLab, PolicyPath: "/tmp/p.json", AuditPath: "/tmp/a.jsonl"}
	installScopeBootstrap(b)
	if got := os.Getenv(envScopeMode); got != "lab" {
		t.Fatalf("%s = %q，期望 lab", envScopeMode, got)
	}
	if got := os.Getenv(envScopePolicy); got != b.PolicyPath {
		t.Fatalf("%s = %q，期望 %q", envScopePolicy, got, b.PolicyPath)
	}
	if got := os.Getenv(envScopeAudit); got != b.AuditPath {
		t.Fatalf("%s = %q，期望 %q", envScopeAudit, got, b.AuditPath)
	}
	if v, ok := os.LookupEnv(envScopeDisable); ok {
		t.Fatalf("非 hard-off 启动应清掉 %s，实际残留 %q", envScopeDisable, v)
	}

	b.ExplicitOff = true
	installScopeBootstrap(b)
	if got := os.Getenv(envScopeDisable); got != "1" {
		t.Fatalf("显式 off 应设置 %s=1，实际 %q", envScopeDisable, got)
	}
}

// 默认策略生成：off 不写文件；authorized 不写文件（空策略=默认拒绝，避免把
// 严格模式降级成 lab）；lab 首次写、第二次不覆盖；非法模式按 off 不写。
func TestEnsureDefaultScopePolicy(t *testing.T) {
	dir := t.TempDir()

	offPath := filepath.Join(dir, "off", "scope-policy.json")
	ensureDefaultScopePolicy(scopeBootstrap{Mode: scope.ModeOff, PolicyPath: offPath})
	if _, err := os.Stat(offPath); !os.IsNotExist(err) {
		t.Fatalf("off 不应生成策略文件: %v", err)
	}

	// 文件里的 mode 优先于 flag/env：authorized 首启一旦写了 lab 策略就会被降级。
	authorizedPath := filepath.Join(dir, "authorized", "scope-policy.json")
	ensureDefaultScopePolicy(scopeBootstrap{Mode: scope.ModeAuthorized, PolicyPath: authorizedPath})
	if _, err := os.Stat(authorizedPath); !os.IsNotExist(err) {
		t.Fatalf("authorized 不应生成默认 lab 策略（否则会降级为 lab）: %v", err)
	}

	labPath := filepath.Join(dir, "lab", "scope-policy.json")
	ensureDefaultScopePolicy(scopeBootstrap{Mode: scope.ModeLab, PolicyPath: labPath})
	p, err := scope.LoadPolicy(labPath)
	if err != nil {
		t.Fatalf("lab 启动应生成可加载的默认策略: %v", err)
	}
	if p.Mode != scope.ModeLab {
		t.Fatalf("默认策略 mode = %q，期望 lab", p.Mode)
	}

	// 手改后再次启动：文件必须保持用户版本，不被默认值覆盖。
	const edited = `{"version":1,"mode":"off"}`
	if err := os.WriteFile(labPath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	ensureDefaultScopePolicy(scopeBootstrap{Mode: scope.ModeLab, PolicyPath: labPath})
	got, err := os.ReadFile(labPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != edited {
		t.Fatalf("已存在的策略文件被默认值覆盖: %s", got)
	}
}
