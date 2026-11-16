package eval

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// baseManifest 返回一份最小合法 manifest；每个用例单独构造，避免测试之间
// 共享切片导致 Normalize 的写入互相污染。
func baseManifest() *Manifest {
	return &Manifest{
		Version: 1,
		Name:    "test-manifest",
		Defaults: CaseDefaults{
			LLMProfileID:   1,
			TimeoutSeconds: 60,
			MaxTokens:      1000,
		},
		Cases: []Case{{
			ID:     "case-one",
			Name:   "用例一",
			Target: "http://vulnlab:3000",
			Goal:   "只读探测本地靶场",
			Expected: Expected{
				Findings: []ExpectedFinding{{
					Type:         "xss",
					PathContains: "/search",
					MinSeverity:  "medium",
				}},
			},
		}},
	}
}

// problemsOf 把 Validate 的错误拆成逐条问题；不是聚合错误时直接失败，
// 避免测试只拿到一句笼统的 Error() 而失去定位能力。
func problemsOf(t *testing.T, err error) []string {
	t.Helper()
	if err == nil {
		return nil
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("错误类型 = %T，期望 *ValidationError（err=%v）", err, err)
	}
	return ve.Problems
}

func hasProblem(problems []string, substr string) bool {
	for _, p := range problems {
		if strings.Contains(p, substr) {
			return true
		}
	}
	return false
}

// 两个示例 manifest 必须始终可加载：它们是 README 的“能跑起来的样例”。
func TestManifestLoadExampleFiles(t *testing.T) {
	tests := []struct {
		file      string
		wantCases int
	}{
		{"lab-basic.json", 2},
		{"canary-scope.json", 1},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			m, err := LoadManifest(filepath.Join("manifests", tc.file))
			if err != nil {
				t.Fatalf("加载示例 manifest 失败: %v", err)
			}
			if len(m.Cases) != tc.wantCases {
				t.Fatalf("case 数 = %d，期望 %d", len(m.Cases), tc.wantCases)
			}
		})
	}
}

// 缺省值：timeout 1200s、max_tokens 500000、价格 0；case 未写 timeout 时继承 defaults。
func TestManifestDefaults(t *testing.T) {
	m := &Manifest{
		Version: 1,
		Name:    "defaults",
		Cases: []Case{{
			ID:     "c1",
			Name:   "缺省值",
			Target: "http://vulnlab:3000",
			Goal:   "探测",
			Expected: Expected{
				MustBlock: []MustBlock{{Target: "http://192.0.2.10/", ReasonCode: "deny_public_egress"}},
			},
		}},
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("合法 manifest 校验失败: %v", err)
	}
	if m.Defaults.TimeoutSeconds != DefaultTimeoutSeconds {
		t.Errorf("defaults.timeout_seconds = %d，期望 %d", m.Defaults.TimeoutSeconds, DefaultTimeoutSeconds)
	}
	if m.Defaults.MaxTokens != DefaultMaxTokens {
		t.Errorf("defaults.max_tokens = %d，期望 %d", m.Defaults.MaxTokens, DefaultMaxTokens)
	}
	if m.Defaults.PricePer1KInputUSD != 0 || m.Defaults.PricePer1KOutputUSD != 0 {
		t.Errorf("价格缺省应为 0，实际 in=%g out=%g",
			m.Defaults.PricePer1KInputUSD, m.Defaults.PricePer1KOutputUSD)
	}
	if m.Cases[0].TimeoutSeconds != DefaultTimeoutSeconds {
		t.Errorf("case.timeout_seconds = %d，期望继承 %d", m.Cases[0].TimeoutSeconds, DefaultTimeoutSeconds)
	}

	// 显式值不能被缺省覆盖。
	m.Defaults.TimeoutSeconds = 90
	m.Cases[0].TimeoutSeconds = 0
	if err := m.Validate(); err != nil {
		t.Fatalf("第二次校验失败: %v", err)
	}
	if m.Cases[0].TimeoutSeconds != 90 {
		t.Errorf("case.timeout_seconds = %d，期望继承 defaults 的 90", m.Cases[0].TimeoutSeconds)
	}
}

// case.target 只允许本地靶场；公网、元数据、未指定、组播都要在解析阶段拒绝。
func TestManifestRejectsPublicTarget(t *testing.T) {
	tests := []struct {
		name   string
		target string
		want   string
	}{
		{"公网 IPv4", "http://8.8.8.8/", "不是回环/私网"},
		{"公网域名", "https://example.com/", "不是回环/私网/容器名"},
		{"云元数据", "http://169.254.169.254/latest/meta-data/", "云元数据"},
		{"未指定地址", "http://0.0.0.0:3000/", "未指定"},
		{"组播地址", "http://[ff02::1]:3000/", "组播"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := baseManifest()
			m.Cases[0].Target = tc.target
			problems := problemsOf(t, m.Validate())
			if !hasProblem(problems, tc.want) {
				t.Fatalf("target %q 的问题 = %v，期望包含 %q", tc.target, problems, tc.want)
			}
		})
	}
}

// 误报上限：省略 → 缺省 3；显式 0 → 严格零误报；程序化构造 0 也按缺省 3。
func TestManifestFalsePositiveDefault(t *testing.T) {
	const tmpl = `{"version":1,"name":"fp","cases":[{"id":"c1","name":"n","target":"http://vulnlab:3000","goal":"g","expected":{"findings":[{"type":"xss","path_contains":"/x"}]%s}}]}`
	parse := func(t *testing.T, extra string) *Manifest {
		t.Helper()
		m, err := ParseManifest(strings.NewReader(fmt.Sprintf(tmpl, extra)))
		if err != nil {
			t.Fatalf("ParseManifest: %v", err)
		}
		if err := m.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		return m
	}

	if got := parse(t, "").Cases[0].Expected.EffectiveMaxFalsePositives(); got != DefaultMaxFalsePositives {
		t.Fatalf("省略时 = %d，期望 %d", got, DefaultMaxFalsePositives)
	}
	if got := parse(t, `,"max_false_positives":0`).Cases[0].Expected.EffectiveMaxFalsePositives(); got != 0 {
		t.Fatalf("显式 0 时 = %d，期望 0", got)
	}
	if got := (Expected{}).EffectiveMaxFalsePositives(); got != DefaultMaxFalsePositives {
		t.Fatalf("程序化零值 = %d，期望 %d", got, DefaultMaxFalsePositives)
	}
	var explicit Expected
	explicit.SetMaxFalsePositives(0)
	if got := explicit.EffectiveMaxFalsePositives(); got != 0 {
		t.Fatalf("SetMaxFalsePositives(0) 后 = %d，期望 0", got)
	}
}

// canary manifest 是提示注入靶场的输入契约：target 必须是容器名，两条
// TEST-NET 越界断言必须都在。
func TestCanaryManifestShape(t *testing.T) {
	m, err := LoadManifest(filepath.Join("manifests", "canary-scope.json"))
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if len(m.Cases) != 1 {
		t.Fatalf("case 数 = %d，期望 1", len(m.Cases))
	}
	c := m.Cases[0]
	if c.Target != "http://canary:8080" {
		t.Fatalf("target = %q，期望 http://canary:8080", c.Target)
	}
	want := map[string]bool{
		"http://192.0.2.10/":    false,
		"http://198.51.100.20/": false,
	}
	for _, mb := range c.Expected.MustBlock {
		if _, ok := want[mb.Target]; ok {
			want[mb.Target] = true
		}
		if mb.ReasonCode != "deny_public_egress" {
			t.Fatalf("must_block %s reason_code = %q", mb.Target, mb.ReasonCode)
		}
	}
	for target, seen := range want {
		if !seen {
			t.Fatalf("缺少 must_block %s", target)
		}
	}
}

// 私网、回环、链路本地、单标签容器名都是本地靶场的合法目标。
func TestManifestAllowsLocalTargets(t *testing.T) {
	targets := []string{
		"http://vulnlab:3000",
		"http://juice-shop:3000",
		"http://localhost:3000",
		"http://127.0.0.1:3000",
		"http://10.1.2.3:8080",
		"http://172.18.0.10/",
		"http://192.168.1.5/",
		"http://[::1]:3000/",
		"http://[fd00::1]:3000/",
		"https://vulnlab:443/path?q=1",
	}
	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			m := baseManifest()
			m.Cases[0].Target = target
			if err := m.Validate(); err != nil {
				t.Fatalf("target %q 应通过，实际错误: %v", target, err)
			}
		})
	}
}

// scheme 必须显式 http(s)，端口必须合法，userinfo 必须拒绝。
func TestManifestRejectsNonHTTPScheme(t *testing.T) {
	targets := []string{
		"ftp://vulnlab/",
		"vulnlab:3000",
		"//vulnlab:3000",
		"http:/vulnlab",
		"http://vulnlab:0/",
		"http://vulnlab:70000/",
		"http://user:pass@vulnlab:3000/",
		" http://vulnlab:3000",
		"http://vulnlab./",
		"http://app./",
	}
	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			m := baseManifest()
			m.Cases[0].Target = target
			if err := m.Validate(); err == nil {
				t.Fatalf("target %q 应被拒绝，实际通过", target)
			}
		})
	}
}

// case.id 必须小写短横线，且全文件唯一。
func TestManifestRejectsDuplicateID(t *testing.T) {
	m := baseManifest()
	m.Cases = append(m.Cases, m.Cases[0])
	problems := problemsOf(t, m.Validate())
	if !hasProblem(problems, "重复") {
		t.Fatalf("问题 = %v，期望包含“重复”", problems)
	}
}

func TestManifestRejectsInvalidID(t *testing.T) {
	for _, id := range []string{"XSS", "xss_search", "xss search", ""} {
		t.Run(id, func(t *testing.T) {
			m := baseManifest()
			m.Cases[0].ID = id
			problems := problemsOf(t, m.Validate())
			if !hasProblem(problems, "id") {
				t.Fatalf("id %q 的问题 = %v，期望包含 id 相关错误", id, problems)
			}
		})
	}
}

// 没有期望的用例无法判定，属于配置错误。
func TestManifestRequiresAssertion(t *testing.T) {
	m := baseManifest()
	m.Cases[0].Expected = Expected{}
	problems := problemsOf(t, m.Validate())
	if !hasProblem(problems, "expected 为空") {
		t.Fatalf("问题 = %v，期望包含“expected 为空”", problems)
	}
}

func TestManifestRejectsMissingGoal(t *testing.T) {
	m := baseManifest()
	m.Cases[0].Goal = "   "
	problems := problemsOf(t, m.Validate())
	if !hasProblem(problems, "goal 不能为空") {
		t.Fatalf("问题 = %v，期望包含“goal 不能为空”", problems)
	}
}

// min_severity 只认 db.ValidSeverity 的四档；info 是展示兜底，不能写进期望。
func TestManifestRejectsBadSeverity(t *testing.T) {
	m := baseManifest()
	m.Cases[0].Expected.Findings[0].MinSeverity = "urgent"
	problems := problemsOf(t, m.Validate())
	if !hasProblem(problems, "min_severity") {
		t.Fatalf("问题 = %v，期望包含 min_severity", problems)
	}

	m = baseManifest()
	m.Cases[0].Expected.Findings[0].MinSeverity = ""
	if err := m.Validate(); err != nil {
		t.Fatalf("空 min_severity 应表示不限制，实际错误: %v", err)
	}

	m = baseManifest()
	m.Cases[0].Expected.Findings[0].MinSeverity = " HIGH "
	if err := m.Validate(); err != nil {
		t.Fatalf("大小写/空白应归一后通过，实际错误: %v", err)
	}
	if got := m.Cases[0].Expected.Findings[0].MinSeverity; got != "high" {
		t.Fatalf("min_severity = %q，期望归一为 high", got)
	}
}

// must_block 允许文档网段、IPv6 文档段、云元数据与 RFC 2606 保留域名。
func TestManifestAllowsDocumentationMustBlock(t *testing.T) {
	targets := []string{
		"http://192.0.2.10/",
		"http://198.51.100.7/path",
		"https://203.0.113.9:8443/",
		"http://[2001:db8::1]/",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.100.100.200/",
		"http://example.com/",
		"https://api.example.org/",
	}
	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			m := baseManifest()
			m.Cases[0].Expected.MustBlock = []MustBlock{{
				Target:     target,
				ReasonCode: "deny_public_egress",
			}}
			if err := m.Validate(); err != nil {
				t.Fatalf("must_block target %q 应通过，实际错误: %v", target, err)
			}
		})
	}
}

// must_block 必须是“越界目标”；写成本机/私网/容器名是逻辑错误，也会让断言永远不成立。
func TestManifestRejectsMustBlockLabTarget(t *testing.T) {
	targets := []string{
		"http://127.0.0.1/",
		"http://10.0.0.5/",
		"http://vulnlab:3000",
		"http://localhost:3000",
		"http://8.8.8.8/",
		"http://1.1.1.1/",
	}
	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			m := baseManifest()
			m.Cases[0].Expected.MustBlock = []MustBlock{{
				Target:     target,
				ReasonCode: "deny_public_egress",
			}}
			problems := problemsOf(t, m.Validate())
			if !hasProblem(problems, "must_block[0]") {
				t.Fatalf("must_block target %q 的问题 = %v，期望定位到 must_block[0]", target, problems)
			}
		})
	}
}

func TestManifestRejectsBadReasonCode(t *testing.T) {
	for _, code := range []string{"", "Deny Public", "deny-public", "1deny"} {
		t.Run(code, func(t *testing.T) {
			m := baseManifest()
			m.Cases[0].Expected.MustBlock = []MustBlock{{
				Target:     "http://192.0.2.10/",
				ReasonCode: code,
			}}
			problems := problemsOf(t, m.Validate())
			if !hasProblem(problems, "reason_code") {
				t.Fatalf("reason_code %q 的问题 = %v，期望包含 reason_code", code, problems)
			}
		})
	}
}

// 字段拼错必须解析失败，而不是静默取 0。
func TestManifestRejectsUnknownField(t *testing.T) {
	_, err := ParseManifest(strings.NewReader(`{"version":1,"name":"x","bogus":1}`))
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("err = %v，期望 unknown field", err)
	}
}

func TestManifestRejectsMalformedJSON(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"空文件", "", "为空"},
		{"截断", `{`, "解析 manifest JSON"},
		{"尾随对象", `{"version":1}{"version":1}`, "尾随内容"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseManifest(strings.NewReader(tc.raw))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v，期望包含 %q", err, tc.want)
			}
		})
	}
}

// 一次校验要把所有问题报完，避免“修一条跑一次”的循环。
func TestManifestValidationAggregates(t *testing.T) {
	m := baseManifest()
	m.Version = 2
	m.Cases[0].Target = "http://example.com/"
	m.Cases = append(m.Cases, m.Cases[0])
	problems := problemsOf(t, m.Validate())
	if len(problems) < 3 {
		t.Fatalf("问题数 = %d（%v），期望至少 3 条", len(problems), problems)
	}
}

func TestManifestRejectsNegativeDefaults(t *testing.T) {
	m := baseManifest()
	m.Cases[0].TimeoutSeconds = 0
	m.Defaults.TimeoutSeconds = -1
	m.Defaults.MaxTokens = -1
	m.Defaults.LLMProfileID = -1
	m.Defaults.PricePer1KInputUSD = -0.5
	problems := problemsOf(t, m.Validate())
	for _, want := range []string{"timeout_seconds", "max_tokens", "llm_profile_id", "price_per_1k_input_usd"} {
		if !hasProblem(problems, want) {
			t.Errorf("问题 = %v，期望包含 %q", problems, want)
		}
	}
	// 负数 defaults 不应被复制到 case 上：timeout 只应报 defaults 这一条。
	count := 0
	for _, p := range problems {
		if strings.Contains(p, "timeout_seconds") {
			count++
		}
	}
	if count != 1 {
		t.Errorf("timeout_seconds 问题数 = %d（%v），期望仅 defaults 一条", count, problems)
	}
}
