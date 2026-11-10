package server

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/scope"
)

// clearScopeEnv 隔离外部 shell 里的 scope 配置，保证用例只依赖自己设置的值。
func clearScopeEnv(t *testing.T) {
	t.Helper()
	t.Setenv(envScopePolicy, "")
	t.Setenv(envScopeAudit, "")
	t.Setenv(envScopeMode, "")
	t.Setenv(envScopeDisable, "")
}

// initScopeManager 构造一个不碰 PostgreSQL 的 Manager，只为跑 initScope /
// closeScope / SetScopePolicy。本机没有可用 PG 时，这些用例仍能被验收命令
// `-run 'Manager|Lifecycle'` 真实执行。
func initScopeManager(t *testing.T) *Manager {
	t.Helper()
	m := &Manager{dir: t.TempDir()}
	m.initScope()
	t.Cleanup(m.closeScope)
	return m
}

// 默认值：策略文件不存在 → off 空策略；策略/审计路径落在数据目录下；
// 审计文件被创建（骨架阶段只建文件，不写判定记录）。
func TestManagerInitScopeDefaults(t *testing.T) {
	clearScopeEnv(t)
	m := initScopeManager(t)

	rt := m.Scope()
	if rt == nil {
		t.Fatal("NewManager 路径初始化后 Scope() 不应为 nil")
	}
	if got := rt.Policy().Mode; got != scope.ModeOff {
		t.Fatalf("缺省 mode 应为 off，实际 %q", got)
	}
	if got, want := m.ScopePath(), filepath.Join(m.dir, "scope-policy.json"); got != want {
		t.Fatalf("默认策略路径 = %q，期望 %q", got, want)
	}
	auditPath := filepath.Join(m.dir, "scope-audit.jsonl")
	if _, err := os.Stat(auditPath); err != nil {
		t.Fatalf("默认审计文件未创建: %v", err)
	}
	if rt.Recorder() == nil {
		t.Fatal("默认应注入落盘 Recorder")
	}
	if rt.Digest() == "" {
		t.Fatal("off 空策略也应有 digest")
	}
	if m.ScopeDisabled() {
		t.Fatal("未显式 -scope-mode off 时不应处于只读禁用态")
	}
}

// ARTEX_SCOPE_MODE 只在策略文件缺失时决定空策略的模式；非法值必须回退 off，
// 不能让一个拼写错误悄悄放宽范围。
func TestManagerInitScopeModeFromEnv(t *testing.T) {
	tests := []struct {
		raw  string
		want scope.Mode
	}{
		{"", scope.ModeOff},
		{"off", scope.ModeOff},
		{"lab", scope.ModeLab},
		{" AUTHORIZED ", scope.ModeAuthorized},
		{"bogus", scope.ModeOff},
	}
	for _, tc := range tests {
		t.Run(tc.raw, func(t *testing.T) {
			clearScopeEnv(t)
			t.Setenv(envScopeMode, tc.raw)
			m := initScopeManager(t)
			if got := m.Scope().Policy().Mode; got != tc.want {
				t.Fatalf("ARTEX_SCOPE_MODE=%q 应得到 mode=%q，实际 %q", tc.raw, tc.want, got)
			}
			if m.Scope().Digest() == "" {
				t.Fatal("空策略也应有 digest")
			}
		})
	}
}

// 显式 -scope-mode=off（cmd/artex 通过 ARTEX_SCOPE_DISABLE 交接）：跳过策略
// 文件加载，运行时按 off，但文件必须保持原样——重启去掉 flag 即可恢复。
func TestManagerInitScopeExplicitOffSkipsPolicyFile(t *testing.T) {
	clearScopeEnv(t)
	m := &Manager{dir: t.TempDir()}
	path := filepath.Join(m.dir, "scope-policy.json")
	const body = `{"version":1,"mode":"lab","allow":[{"type":"cidr","value":"127.0.0.0/8"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envScopeDisable, "true") // 显式 off：文件存在也不加载

	var buf bytes.Buffer
	oldWriter := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(oldWriter) })

	m.initScope()
	t.Cleanup(m.closeScope)

	if got := m.Scope().Policy().Mode; got != scope.ModeOff {
		t.Fatalf("显式 off 应按 off 运行，实际 mode=%q", got)
	}
	if got := m.ScopePath(); got != path {
		t.Fatalf("ScopePath() = %q，期望 %q", got, path)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("策略文件不应被删除: %v", err)
	}
	if string(got) != body {
		t.Fatalf("策略文件内容被改动: %s", got)
	}
	if m.Scope().Recorder() == nil {
		t.Fatal("显式 off 不应影响审计出口")
	}
	if !m.ScopeDisabled() {
		t.Fatal("显式 off 后 ScopeDisabled() 应为 true")
	}
	// 应急停止必须单向：运行期保存策略要被拒绝，且不能写盘。
	err = m.SetScopePolicy(&scope.Policy{Version: 1, Mode: scope.ModeLab})
	if !errors.Is(err, ErrScopeDisabled) {
		t.Fatalf("显式 off 下 SetScopePolicy 应返回 ErrScopeDisabled，实际: %v", err)
	}
	if got, readErr := os.ReadFile(path); readErr != nil || string(got) != body {
		t.Fatalf("被拒绝的保存不应改动策略文件: err=%v body=%s", readErr, got)
	}
	logged := buf.String()
	if !strings.Contains(logged, "跳过策略文件加载") {
		t.Fatalf("应记录跳过加载日志，实际: %s", logged)
	}
	// 成功摘要由 cmd/artex 统一打印，Manager 不再重复"策略已加载"；这里确认禁用
	// 分支也不会出现任何"已加载"字样。
	if strings.Contains(logged, "策略已加载") {
		t.Fatalf("显式 off 不应打印策略已加载，实际: %s", logged)
	}
}

// 策略文件存在时必须按文件加载（文件里的 mode 优先于 ARTEX_SCOPE_MODE），
// 运行时 digest 与重新 LoadPolicy 的结果一致。
func TestManagerInitScopeLoadsPolicyFile(t *testing.T) {
	clearScopeEnv(t)
	m := &Manager{dir: t.TempDir()}
	path := filepath.Join(m.dir, "custom-scope.json")
	const body = `{"version":1,"mode":"lab","allow":[{"type":"cidr","value":"127.0.0.0/8"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envScopePolicy, path)
	t.Setenv(envScopeMode, "off") // 文件存在时必须被忽略
	auditPath := filepath.Join(m.dir, "audit", "scope.jsonl")
	t.Setenv(envScopeAudit, auditPath)

	m.initScope()
	t.Cleanup(m.closeScope)

	want, err := scope.LoadPolicy(path)
	if err != nil {
		t.Fatalf("测试策略本身应合法: %v", err)
	}
	if got := m.Scope().Policy().Mode; got != scope.ModeLab {
		t.Fatalf("应使用文件里的 mode=lab，实际 %q", got)
	}
	if got, wantDigest := m.Scope().Digest(), want.Digest(); got != wantDigest {
		t.Fatalf("运行时 digest = %s，期望 %s", got, wantDigest)
	}
	if got := m.ScopePath(); got != path {
		t.Fatalf("ScopePath() = %q，期望 %q", got, path)
	}
	if _, err := os.Stat(auditPath); err != nil {
		t.Fatalf("审计父目录应被自动创建: %v", err)
	}
}

// 相对路径的 env 覆盖按数据目录解析，不受进程 CWD 影响。
func TestManagerInitScopeRelativeEnvPathResolvesAgainstDataDir(t *testing.T) {
	clearScopeEnv(t)
	m := &Manager{dir: t.TempDir()}
	t.Setenv(envScopePolicy, filepath.Join("custom", "scope.json"))
	t.Setenv(envScopeAudit, filepath.Join("custom", "scope.jsonl"))

	m.initScope()
	t.Cleanup(m.closeScope)

	want := filepath.Join(m.dir, "custom", "scope.json")
	if got := m.ScopePath(); got != want {
		t.Fatalf("相对 env 路径应落在数据目录下: got %q want %q", got, want)
	}
}

// 策略文件坏掉时按 off 运行且不阻止启动（本任务无返回值，核心是"不 panic、
// mode 为 off、审计仍可用"）。
func TestManagerInitScopeInvalidPolicyFallsBackToOff(t *testing.T) {
	clearScopeEnv(t)
	m := &Manager{dir: t.TempDir()}
	path := filepath.Join(m.dir, "broken-policy.json")
	if err := os.WriteFile(path, []byte(`{"version":1,`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envScopePolicy, path)

	m.initScope()
	t.Cleanup(m.closeScope)

	if got := m.Scope().Policy().Mode; got != scope.ModeOff {
		t.Fatalf("坏策略应按 off 运行，实际 mode=%q", got)
	}
	if m.Scope().Recorder() == nil {
		t.Fatal("坏策略不应影响审计出口")
	}
}

// 审计路径不可写时降级为内存记录，仍可用于判定/写审计，只是不落盘。
func TestManagerInitScopeAuditUnavailableFallsBackToMemory(t *testing.T) {
	clearScopeEnv(t)
	m := &Manager{dir: t.TempDir()}
	blocked := filepath.Join(m.dir, "audit-blocked")
	if err := os.MkdirAll(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	// 路径是目录：OpenFile 必然失败，触发内存降级。
	t.Setenv(envScopeAudit, blocked)

	m.initScope()
	t.Cleanup(m.closeScope)

	rec := m.Scope().Recorder()
	if rec == nil {
		t.Fatal("审计降级后仍应有内存 Recorder")
	}
	rec.Append(scope.Entry{Decision: scope.DecisionDeny, Layer: scope.LayerGuard})
	if got := len(rec.Recent(0)); got != 1 {
		t.Fatalf("内存审计应保留 1 条记录，实际 %d", got)
	}
}

// SetScopePolicy：先落盘再换指针；round-trip 可重新加载；调用方后续改入参
// 不影响运行时；非法策略既不落盘也不换指针。
func TestManagerSetScopePolicyPersistsAndHotSwaps(t *testing.T) {
	clearScopeEnv(t)
	m := initScopeManager(t)
	offDigest := m.Scope().Digest()

	if err := m.SetScopePolicy(nil); err == nil {
		t.Fatal("nil 策略应报错")
	}

	p := &scope.Policy{
		Mode:  scope.ModeLab,
		Allow: []scope.Rule{{Type: "cidr", Value: "127.0.0.0/8"}},
	}
	if err := m.SetScopePolicy(p); err != nil {
		t.Fatalf("写入合法策略失败: %v", err)
	}
	if got := m.Scope().Policy().Mode; got != scope.ModeLab {
		t.Fatalf("运行时未热替换，mode=%q", got)
	}
	if got := m.Scope().Policy().Version; got != 1 {
		t.Fatalf("Normalize 应回填 version=1，实际 %d", got)
	}
	if m.Scope().Digest() == offDigest {
		t.Fatal("策略变化后 digest 不应保持不变")
	}

	reloaded, err := scope.LoadPolicy(m.ScopePath())
	if err != nil {
		t.Fatalf("落盘策略应可被重新加载: %v", err)
	}
	if got, want := reloaded.Digest(), m.Scope().Digest(); got != want {
		t.Fatalf("文件 digest = %s，运行时 digest = %s，二者必须一致", got, want)
	}

	// 调用方继续改自己持有的对象，不应影响已热替换的运行时策略。
	p.Mode = scope.ModeOff
	if got := m.Scope().Policy().Mode; got != scope.ModeLab {
		t.Fatalf("运行时策略被调用方后续修改污染，mode=%q", got)
	}

	// 非法策略：必须报错、不落盘、不换指针。
	if err := m.SetScopePolicy(&scope.Policy{Mode: "bogus"}); err == nil {
		t.Fatal("非法 mode 应被拒绝")
	}
	if got := m.Scope().Policy().Mode; got != scope.ModeLab {
		t.Fatalf("非法策略不应替换运行时策略，mode=%q", got)
	}
	still, err := scope.LoadPolicy(m.ScopePath())
	if err != nil {
		t.Fatalf("非法策略不应覆盖已有文件: %v", err)
	}
	if got, want := still.Digest(), m.Scope().Digest(); got != want {
		t.Fatalf("文件被非法策略覆盖: file=%s runtime=%s", got, want)
	}
}

// closeScope 必须幂等，且对没有 Runtime 的 Manager（测试字面量）安全。
func TestManagerCloseScopeIdempotent(t *testing.T) {
	clearScopeEnv(t)
	m := initScopeManager(t)
	m.closeScope()
	m.closeScope()

	(&Manager{}).closeScope() // nil runtime：不 panic
}

// 策略加载错误里的规则值必须打码：日志会进日志页/SSE，策略可能含客户域名/CIDR。
// 但错误类型与字段定位要保留，否则策略作者无法定位是哪条规则写错了。
func TestRedactScopeError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantKeep []string
		wantGone []string
	}{
		{
			name:     "CIDR 值打码",
			err:      errors.New(`加载策略文件 /tmp/p.json: 校验策略: allow[0]: value: 非法 CIDR "10.0.0.999/8": invalid CIDR address`),
			wantKeep: []string{"allow[0]", "非法 CIDR", "加载策略文件 /tmp/p.json"},
			wantGone: []string{"10.0.0.999/8"},
		},
		{
			name:     "域名值打码",
			err:      fmt.Errorf("加载策略文件 /tmp/p.json: %w", errors.New(`deny[2]: value: 未知的通配域名 "*.secret.customer.example*"（只允许 *.example.com 形式）`)),
			wantKeep: []string{"deny[2]", "未知的通配域名"},
			wantGone: []string{"secret.customer.example"},
		},
		{
			name:     "mode 值打码",
			err:      errors.New(`mode: 未知模式 "bogus-mode"（只允许 off/lab/authorized）`),
			wantKeep: []string{"未知模式", "off/lab/authorized"},
			wantGone: []string{"bogus-mode"},
		},
		{
			name:     "JSON unknown field 保留键名",
			err:      errors.New(`解析策略 JSON: json: unknown field "modee"`),
			wantKeep: []string{`unknown field "modee"`},
		},
		{
			name:     "无引号错误原样保留",
			err:      errors.New("策略 JSON 为空"),
			wantKeep: []string{"策略 JSON 为空"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := redactScopeError(tc.err)
			for _, want := range tc.wantKeep {
				if !strings.Contains(got, want) {
					t.Fatalf("打码后缺少 %q: %s", want, got)
				}
			}
			for _, gone := range tc.wantGone {
				if strings.Contains(got, gone) {
					t.Fatalf("策略值 %q 未被打码: %s", gone, got)
				}
			}
		})
	}
}

// 端到端校验：initScope 的失败日志不能带出策略文件里的值。
func TestManagerInitScopeLoadFailureLogRedactsPolicyValues(t *testing.T) {
	clearScopeEnv(t)
	m := &Manager{dir: t.TempDir()}
	path := filepath.Join(m.dir, "policy.json")
	const body = `{"version":1,"mode":"lab","allow":[{"type":"domain","value":"*.secret.customer.example*"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envScopePolicy, path)

	var buf bytes.Buffer
	oldWriter := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(oldWriter) })

	m.initScope()
	t.Cleanup(m.closeScope)

	logged := buf.String()
	if !strings.Contains(logged, "策略加载失败") {
		t.Fatalf("应记录加载失败日志，实际: %s", logged)
	}
	if strings.Contains(logged, "secret.customer.example") {
		t.Fatalf("策略值进入了日志: %s", logged)
	}
	if !strings.Contains(logged, "allow[0]") {
		t.Fatalf("日志应保留字段定位 allow[0]: %s", logged)
	}
	if got := m.Scope().Policy().Mode; got != scope.ModeOff {
		t.Fatalf("坏策略应按 off 运行，实际 mode=%q", got)
	}
}

// ARTEX_SCOPE_AUDIT_MAX_BYTES 解析：缺省/非法回默认，0 显式关闭轮转。
func TestScopeAuditMaxBytesEnv(t *testing.T) {
	clearScopeEnv(t)
	t.Setenv(envScopeAuditMaxBytes, "")
	if got := scopeAuditMaxBytes(); got != defaultScopeAuditMaxBytes {
		t.Fatalf("缺省应为 %d，实际 %d", defaultScopeAuditMaxBytes, got)
	}

	tests := []struct {
		raw  string
		want int64
	}{
		{"0", 0},
		{"1024", 1024},
		{"-5", defaultScopeAuditMaxBytes},
		{"abc", defaultScopeAuditMaxBytes},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("raw=%q", tc.raw), func(t *testing.T) {
			t.Setenv(envScopeAuditMaxBytes, tc.raw)
			if got := scopeAuditMaxBytes(); got != tc.want {
				t.Fatalf("ARTEX_SCOPE_AUDIT_MAX_BYTES=%q 应得到 %d，实际 %d", tc.raw, tc.want, got)
			}
		})
	}
}

// initScope 必须把上限真正接到 Recorder：写到阈值后数据目录里应出现 .1 备份。
func TestManagerInitScopeWiresAuditRotation(t *testing.T) {
	clearScopeEnv(t)
	t.Setenv(envScopeAuditMaxBytes, "300")
	m := initScopeManager(t)

	rec := m.Scope().Recorder()
	if rec == nil {
		t.Fatal("默认应注入落盘 Recorder")
	}
	for i := 0; i < 6; i++ {
		rec.Append(scope.Entry{TaskID: fmt.Sprintf("t-%d", i), Decision: scope.DecisionAllow, Reason: strings.Repeat("x", 80)})
	}
	backup := filepath.Join(m.dir, "scope-audit.jsonl") + ".1"
	if _, err := os.Stat(backup); err != nil {
		t.Fatalf("达到 ARTEX_SCOPE_AUDIT_MAX_BYTES 后应生成轮转备份: %v", err)
	}
}
