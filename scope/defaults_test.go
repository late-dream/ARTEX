package scope

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// 默认策略必须自洽：能过 Validate、mode=lab、规则与预算与任务书一致。
func TestDefaultLabPolicyValid(t *testing.T) {
	p := DefaultLabPolicy()
	if err := p.Validate(); err != nil {
		t.Fatalf("默认策略应通过校验: %v", err)
	}
	if p.Version != 1 {
		t.Fatalf("version = %d，期望 1", p.Version)
	}
	if p.Mode != ModeLab {
		t.Fatalf("mode = %q，期望 %q", p.Mode, ModeLab)
	}

	wantAllow := []string{
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"::1/128",
		"fd00::/8",
	}
	if got := ruleValues(p.Allow); !equalStrings(got, wantAllow) {
		t.Fatalf("allow = %v，期望 %v", got, wantAllow)
	}
	wantDeny := []string{"169.254.169.254/32", "fd00:ec2::254/128"}
	if got := ruleValues(p.Deny); !equalStrings(got, wantDeny) {
		t.Fatalf("deny = %v，期望 %v", got, wantDeny)
	}
	for i, r := range append(append([]Rule{}, p.Allow...), p.Deny...) {
		if r.Type != "cidr" {
			t.Fatalf("规则[%d] type = %q，期望 cidr", i, r.Type)
		}
	}

	wantBudget := Budget{MaxRequestsPerTarget: 500, MaxConcurrentPerTarget: 2, MaxDurationSeconds: 600}
	if p.Budget != wantBudget {
		t.Fatalf("budget = %+v，期望 %+v", p.Budget, wantBudget)
	}
	if p.Window != nil {
		t.Fatalf("默认策略不应限制时间窗口: %+v", p.Window)
	}
	if p.Digest() == "" {
		t.Fatal("默认策略应有非空 digest")
	}

	// 每次调用返回独立对象：调用方改一份不能污染下一次调用。
	other := DefaultLabPolicy()
	other.Allow[0].Value = "203.0.113.0/24"
	other.Budget.MaxRequestsPerTarget = 1
	if DefaultLabPolicy().Allow[0].Value != "127.0.0.0/8" {
		t.Fatal("两次 DefaultLabPolicy 共享了规则切片")
	}
}

// 文件不存在 → 创建（含父目录）、0600、能被 LoadPolicy 原样读回、无临时文件残留。
func TestWritePolicyIfAbsentCreatesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "scope-policy.json")
	created, err := WritePolicyIfAbsent(path, DefaultLabPolicy())
	if err != nil {
		t.Fatalf("首次写入失败: %v", err)
	}
	if !created {
		t.Fatal("文件不存在时应返回 created=true")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("写入后文件应存在: %v", err)
	}
	// Windows 没有 Unix 权限位（os.Stat 的 perm 是合成值），只在类 Unix 平台断言。
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("文件权限 = %o，期望 600", info.Mode().Perm())
	}

	loaded, err := LoadPolicy(path)
	if err != nil {
		t.Fatalf("写入的 JSON 应能被 LoadPolicy 读回: %v", err)
	}
	if got, want := loaded.Digest(), DefaultLabPolicy().Digest(); got != want {
		t.Fatalf("读回 digest = %s，期望 %s", got, want)
	}
	if loaded.Mode != ModeLab {
		t.Fatalf("读回 mode = %q，期望 lab", loaded.Mode)
	}

	// 原子写不应留下临时文件。
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".scope-policy-") {
			t.Fatalf("残留临时文件: %s", e.Name())
		}
	}
}

// 文件已存在 → 不覆盖、返回 created=false，内容逐字节不变。
func TestWritePolicyIfAbsentKeepsExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scope-policy.json")
	const body = `{"version":1,"mode":"off","allow":[{"type":"domain","value":"vulnlab"}],"deny":[],"budget":{}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	created, err := WritePolicyIfAbsent(path, DefaultLabPolicy())
	if err != nil {
		t.Fatalf("已存在时不应报错: %v", err)
	}
	if created {
		t.Fatal("文件已存在时应返回 created=false")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != body {
		t.Fatalf("已存在的策略文件被覆盖: %s", got)
	}
	p, err := LoadPolicy(path)
	if err != nil {
		t.Fatalf("原文件应是合法策略: %v", err)
	}
	if p.Mode != ModeOff {
		t.Fatalf("读回 mode = %q，期望原文件的 off", p.Mode)
	}
}

// 非法入参 / 非法策略必须报错且不落盘：写坏的文件会让下次启动降级成 off。
func TestWritePolicyIfAbsentRejectsInvalidInput(t *testing.T) {
	dir := t.TempDir()

	if _, err := WritePolicyIfAbsent("", DefaultLabPolicy()); err == nil {
		t.Fatal("空路径应报错")
	}
	path := filepath.Join(dir, "port-is-file", "scope-policy.json")
	if _, err := WritePolicyIfAbsent(path, nil); err == nil {
		t.Fatal("nil 策略应报错")
	}

	bad := &Policy{Mode: "bogus"}
	badPath := filepath.Join(dir, "bad.json")
	if _, err := WritePolicyIfAbsent(badPath, bad); err == nil {
		t.Fatal("非法策略应报错")
	}
	if _, err := os.Stat(badPath); !os.IsNotExist(err) {
		t.Fatalf("非法策略不应落盘: %v", err)
	}
}

// 父级路径是普通文件时，创建目录失败必须返回可诊断的错误。
func TestWritePolicyIfAbsentReportsWriteError(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocked")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := WritePolicyIfAbsent(filepath.Join(blocker, "scope-policy.json"), DefaultLabPolicy())
	if err == nil {
		t.Fatal("父级是文件时应返回错误")
	}
	if !strings.Contains(err.Error(), "创建策略目录") {
		t.Fatalf("错误应带失败动作与路径，实际: %v", err)
	}
}

// 发布步骤在目标已存在时必须原子失败：不覆盖、清理临时文件、返回 created=false。
func TestWritePolicyIfAbsentPublishNoClobber(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scope-policy.json")
	const existing = `{"version":1,"mode":"off"}`
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}

	// 模拟"检查文件不存在、发布前被其他进程抢先创建"的竞态窗口。
	tmp, err := os.CreateTemp(dir, ".scope-policy-*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.WriteString(`{"version":1,"mode":"lab"}`); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}
	created, err := publishScopeFile(tmpName, path)
	if err != nil {
		t.Fatalf("目标已存在时不应报错: %v", err)
	}
	if created {
		t.Fatal("目标已存在时发布应返回 created=false")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != existing {
		t.Fatalf("发布覆盖了已存在的文件: %s", got)
	}
	if _, err := os.Stat(tmpName); !os.IsNotExist(err) {
		t.Fatalf("发布失败后临时文件未清理: %v", err)
	}

	// 目标不存在：发布成功，内容来自临时文件。
	other := filepath.Join(dir, "new.json")
	tmp2, err := os.CreateTemp(dir, ".scope-policy-*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	tmp2Name := tmp2.Name()
	const wantNew = `{"version":1,"mode":"lab"}`
	if _, err := tmp2.WriteString(wantNew); err != nil {
		t.Fatal(err)
	}
	if err := tmp2.Close(); err != nil {
		t.Fatal(err)
	}
	created, err = publishScopeFile(tmp2Name, other)
	if err != nil {
		t.Fatalf("目标不存在时发布失败: %v", err)
	}
	if !created {
		t.Fatal("目标不存在时发布应返回 created=true")
	}
	got, err = os.ReadFile(other)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != wantNew {
		t.Fatalf("发布后内容 = %q，期望 %q", got, wantNew)
	}
}

// 硬链接不可用时的 O_EXCL 回退：目标已存在时绝不覆盖（并发首启不会写坏用户策略）。
func TestWritePolicyFileExclusiveNoClobber(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scope-policy.json")
	const first = `{"version":1,"mode":"off"}`
	created, err := writePolicyFileExclusive(path, []byte(first))
	if err != nil || !created {
		t.Fatalf("首次创建: created=%v err=%v", created, err)
	}
	created, err = writePolicyFileExclusive(path, []byte(`{"version":1,"mode":"lab"}`))
	if err != nil {
		t.Fatalf("目标已存在时不应报错: %v", err)
	}
	if created {
		t.Fatal("目标已存在时应返回 created=false")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != first {
		t.Fatalf("O_EXCL 发布覆盖了已存在的文件: %s", got)
	}
}

// 默认策略能被 JSON 往返而不改变 digest（落盘格式 = 加载后语义）。
func TestDefaultLabPolicyJSONRoundTrip(t *testing.T) {
	p := DefaultLabPolicy()
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParsePolicy(data)
	if err != nil {
		t.Fatalf("默认策略序列化后应仍可解析: %v", err)
	}
	if got, want := back.Digest(), p.Digest(); got != want {
		t.Fatalf("往返 digest = %s，期望 %s", got, want)
	}
}

func ruleValues(rules []Rule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Value)
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
