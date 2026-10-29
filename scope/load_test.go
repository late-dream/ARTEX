package scope

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// manyRules 生成 n 条单条合法但重复的规则，用于测试数量上限（Validate 先查数量再编译）。
func manyRules(n int) []Rule {
	rules := make([]Rule, n)
	for i := range rules {
		rules[i] = Rule{Type: "ip", Value: "127.0.0.1"}
	}
	return rules
}

func TestParsePolicy(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		wantErr string // 空串表示期望成功
	}{
		{"最小合法策略", `{"version":1,"mode":"off"}`, ""},
		{"缺省 version 与 mode", `{}`, ""},
		{"authorized 空 allow 允许", `{"version":1,"mode":"authorized"}`, ""},
		{"未知顶层字段", `{"version":1,"mode":"off","prompt":"x"}`, "unknown field"},
		{"规则内未知字段", `{"version":1,"mode":"lab","allow":[{"type":"ip","value":"127.0.0.1","color":"red"}]}`, "unknown field"},
		{"尾随内容", `{"version":1}{"version":2}`, "多余内容"},
		{"尾随非法内容", `{"version":1} garbage`, "非法内容"},
		{"空内容", `   `, "为空"},
		{"null 内容", `null`, "不是策略对象"},
		{"非法 JSON", `{`, "解析策略 JSON"},
		{"非法规则", `{"version":1,"mode":"lab","allow":[{"type":"domainx","value":"x"}]}`, "allow[0]"},
		{"allow 含 port 规则", `{"version":1,"mode":"authorized","allow":[{"type":"port","value":"80"}]}`, "allow[0].type"},
		// B-2 的 matcher 层校验（未知通配形态）必须在 Load/Parse 路径同样生效，
		// 否则手工编辑的策略能绕过"编译期校验"、deny 会静默失效。
		{"allow 未知通配域名", `{"version":1,"mode":"lab","allow":[{"type":"domain","value":"*.lab.internal*"}]}`, "allow[0]"},
		{"deny 未知通配域名", `{"version":1,"mode":"authorized","deny":[{"type":"domain","value":"*.*.lab.internal"}]}`, "deny[0]"},
		{"窗口顺序错误", `{"version":1,"mode":"lab","window":{"start":"2026-11-03T00:00:00Z","end":"2026-11-02T00:00:00Z"}}`, "window:"},
		{"显式 version 为 0 非法", `{"version":0,"mode":"off"}`, "version:"},
		{"显式 version 为负非法", `{"version":-1,"mode":"off"}`, "version:"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParsePolicy([]byte(tc.data))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ParsePolicy 期望成功，实际报错: %v", err)
				}
				if p == nil {
					t.Fatal("ParsePolicy 成功但返回 nil 策略")
				}
				return
			}
			if err == nil {
				t.Fatalf("ParsePolicy 期望报错（含 %q），实际成功", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("错误信息 %q 未包含 %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestParsePolicyDefaults(t *testing.T) {
	p, err := ParsePolicy([]byte(`{}`))
	if err != nil {
		t.Fatalf("ParsePolicy 失败: %v", err)
	}
	if p.Version != 1 {
		t.Fatalf("version=%d，期望回填为 1", p.Version)
	}
	if p.Mode != ModeOff {
		t.Fatalf("mode=%q，期望回填为 off", p.Mode)
	}
	// 回填要能"序列化写回"：重新落盘时缺省字段不能再缺失。
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("序列化策略: %v", err)
	}
	for _, want := range []string{`"version":1`, `"mode":"off"`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("序列化结果 %s 缺少 %s", data, want)
		}
	}
}

func TestParsePolicyNormalizes(t *testing.T) {
	p, err := ParsePolicy([]byte(`{"mode":" LAB ","allow":[{"type":"domain","value":" VULNLAB "}]}`))
	if err != nil {
		t.Fatalf("ParsePolicy 失败: %v", err)
	}
	if p.Mode != ModeLab {
		t.Fatalf("mode=%q，期望 lab", p.Mode)
	}
	if len(p.Allow) != 1 || p.Allow[0].Value != "vulnlab" {
		t.Fatalf("allow=%+v，期望域名归一为 vulnlab", p.Allow)
	}
}

// TestParsePolicyNormalizesRuleType 确认 Normalize 把 Rule.Type 归一为小写枚举：
// 否则 "IP" 与 "ip" 会绕过去重、并让同一语义的策略算出两个 Digest（热更新误判）。
func TestParsePolicyNormalizesRuleType(t *testing.T) {
	p, err := ParsePolicy([]byte(`{"mode":" LAB ","allow":[{"type":"IP","value":" 127.0.0.1 "}]}`))
	if err != nil {
		t.Fatalf("ParsePolicy 失败: %v", err)
	}
	if p.Mode != ModeLab {
		t.Fatalf("mode=%q，期望 lab", p.Mode)
	}
	if len(p.Allow) != 1 {
		t.Fatalf("allow 条数 %d，期望 1", len(p.Allow))
	}
	if got := p.Allow[0]; got.Type != "ip" || got.Value != "127.0.0.1" {
		t.Fatalf("allow[0]=%+v，期望 type=ip value=127.0.0.1", got)
	}

	upper, err := ParsePolicy([]byte(`{"version":1,"mode":"lab","allow":[{"type":"IP","value":"127.0.0.1"}]}`))
	if err != nil {
		t.Fatalf("ParsePolicy（type 大写）失败: %v", err)
	}
	lower, err := ParsePolicy([]byte(`{"version":1,"mode":"lab","allow":[{"type":"ip","value":"127.0.0.1"}]}`))
	if err != nil {
		t.Fatalf("ParsePolicy（type 小写）失败: %v", err)
	}
	if upper.Digest() != lower.Digest() {
		t.Fatalf("仅 type 大小写不同的策略 digest 不同：%q vs %q", upper.Digest(), lower.Digest())
	}
}

// TestParsePolicyEmptyAuthorizedStillDenies 覆盖"空 allow + authorized 合法，
// 但决策默认拒绝"：校验通过不等于放行。
func TestParsePolicyEmptyAuthorizedStillDenies(t *testing.T) {
	p, err := ParsePolicy([]byte(`{"version":1,"mode":"authorized"}`))
	if err != nil {
		t.Fatalf("空 allow 的 authorized 策略应允许加载: %v", err)
	}
	d := p.EvaluateAt(Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "172.18.0.10")}, fixedNow)
	if d.Code != CodeDenyNotInAllowlist || d.Allow {
		t.Fatalf("code=%q allow=%v，期望 deny_not_in_allowlist", d.Code, d.Allow)
	}
}

func TestLoadPolicy(t *testing.T) {
	t.Run("lab 示例", func(t *testing.T) {
		p, err := LoadPolicy("testdata/lab.json")
		if err != nil {
			t.Fatalf("加载 lab.json: %v", err)
		}
		if p.Mode != ModeLab {
			t.Fatalf("mode=%q，期望 lab", p.Mode)
		}
		if len(p.Allow) != 4 {
			t.Fatalf("allow 条数 %d，期望 4", len(p.Allow))
		}
		if len(p.Deny) != 1 {
			t.Fatalf("deny 条数 %d，期望 1", len(p.Deny))
		}
		if p.Budget.MaxRequestsPerTarget != 500 || p.Budget.MaxConcurrentPerTarget != 2 || p.Budget.MaxDurationSeconds != 600 {
			t.Fatalf("budget=%+v，期望 500/2/600", p.Budget)
		}
	})

	t.Run("authorized 示例", func(t *testing.T) {
		p, err := LoadPolicy("testdata/authorized.json")
		if err != nil {
			t.Fatalf("加载 authorized.json: %v", err)
		}
		if p.Mode != ModeAuthorized {
			t.Fatalf("mode=%q，期望 authorized", p.Mode)
		}
		if len(p.Allow) != 3 || len(p.Deny) != 1 {
			t.Fatalf("allow=%d deny=%d，期望 3/1", len(p.Allow), len(p.Deny))
		}
	})

	t.Run("文件不存在", func(t *testing.T) {
		_, err := LoadPolicy(filepath.Join(t.TempDir(), "nope.json"))
		if err == nil {
			t.Fatal("期望文件不存在报错")
		}
		if !strings.Contains(err.Error(), "读取策略文件") || !strings.Contains(err.Error(), "nope.json") {
			t.Fatalf("错误信息 %q 缺少路径上下文", err.Error())
		}
	})

	t.Run("内容非法时带路径", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bad.json")
		if err := os.WriteFile(path, []byte(`{"version":1,"mode":"prod"}`), 0o600); err != nil {
			t.Fatalf("写临时策略: %v", err)
		}
		_, err := LoadPolicy(path)
		if err == nil {
			t.Fatal("期望非法 mode 报错")
		}
		if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "mode:") {
			t.Fatalf("错误信息 %q 缺少路径或字段定位", err.Error())
		}
	})
}

// TestLoadExamplesConsistent 保证 deploy/lab 的示例与包内 testdata 是同一份语义：
// 两边各写各的会让"部署用的策略"和"测试验证的策略"悄悄分叉。
func TestLoadExamplesConsistent(t *testing.T) {
	lab, err := LoadPolicy("testdata/lab.json")
	if err != nil {
		t.Fatalf("加载 testdata/lab.json: %v", err)
	}
	deploy, err := LoadPolicy("../deploy/lab/lab-policy.example.json")
	if err != nil {
		t.Fatalf("加载 deploy/lab/lab-policy.example.json: %v", err)
	}
	if lab.Digest() != deploy.Digest() {
		t.Fatalf("两份示例策略 digest 不一致：lab=%s deploy=%s", lab.Digest(), deploy.Digest())
	}
}

// TestExampleDecisions 用示例策略跑几条真实判定，确认配置与决策语义对得上。
func TestExampleDecisions(t *testing.T) {
	lab, err := LoadPolicy("testdata/lab.json")
	if err != nil {
		t.Fatalf("加载 lab.json: %v", err)
	}

	t.Run("容器名命中 domain 规则", func(t *testing.T) {
		// allow 里有 domain "vulnlab"：命中 allow 规则，不需要 DNS。
		d := lab.EvaluateAt(Target{Host: "vulnlab", Port: 3000}, fixedNow)
		if d.Code != CodeAllowRule {
			t.Fatalf("code=%q，期望 allow_rule（reason=%q）", d.Code, d.Reason)
		}
	})

	t.Run("私网 IP 走 lab 默认", func(t *testing.T) {
		// 10.0.0.5 是私网但不在示例的 allow 网段里，走 lab 默认分支；
		// 172.18.0.10 会先命中 allow 的 172.16.0.0/12，code 是 allow_rule。
		d := lab.EvaluateAt(Target{Host: "app.local", Port: 8080, IPs: mustAddrs(t, "10.0.0.5")}, fixedNow)
		if d.Code != CodeAllowLabDefault {
			t.Fatalf("code=%q，期望 allow_lab_default（reason=%q）", d.Code, d.Reason)
		}
		d2 := lab.EvaluateAt(Target{Host: "app.local", Port: 8080, IPs: mustAddrs(t, "172.18.0.10")}, fixedNow)
		if d2.Code != CodeAllowRule {
			t.Fatalf("code=%q，期望 allow_rule（reason=%q）", d2.Code, d2.Reason)
		}
	})

	t.Run("公网 IP 被拒", func(t *testing.T) {
		d := lab.EvaluateAt(Target{Host: "app.example", Port: 80, IPs: mustAddrs(t, "198.51.100.7")}, fixedNow)
		if d.Code != CodeDenyPublicEgress {
			t.Fatalf("code=%q，期望 deny_public_egress（reason=%q）", d.Code, d.Reason)
		}
	})

	t.Run("元数据地址被拒", func(t *testing.T) {
		// 示例策略里有显式 deny 169.254.169.254/32：命中 deny 规则优先，
		// code 是 deny_rule 而不是内置兜底的 deny_metadata。
		d := lab.EvaluateAt(Target{Host: "169.254.169.254", Port: 80, IPs: mustAddrs(t, "169.254.169.254")}, fixedNow)
		if d.Code != CodeDenyRule {
			t.Fatalf("code=%q，期望 deny_rule（reason=%q）", d.Code, d.Reason)
		}
		// 未回填 IPs 时 deny 的 cidr 规则匹配不到，由内置元数据表兜底。
		d2 := lab.EvaluateAt(Target{Host: "169.254.169.254", Port: 80}, fixedNow)
		if d2.Code != CodeDenyMetadata {
			t.Fatalf("code=%q，期望 deny_metadata（reason=%q）", d2.Code, d2.Reason)
		}
	})
}

func TestValidate(t *testing.T) {
	validWindow := &Window{Start: "2026-11-02T00:00:00Z", End: "2026-11-03T00:00:00Z"}
	tests := []struct {
		name    string
		policy  *Policy
		wantErr string // 空串表示期望通过
	}{
		{"合法 off", &Policy{Version: 1, Mode: ModeOff}, ""},
		{"合法 lab", &Policy{Version: 1, Mode: ModeLab}, ""},
		{"合法 authorized（空 allow）", &Policy{Version: 1, Mode: ModeAuthorized}, ""},
		{"合法窗口", &Policy{Version: 1, Mode: ModeLab, Window: validWindow}, ""},
		{"未知 mode", &Policy{Version: 1, Mode: "prod"}, "mode:"},
		{"version 为 0", &Policy{Version: 0, Mode: ModeOff}, "version:"},
		{"version 为负", &Policy{Version: -1, Mode: ModeOff}, "version:"},
		{"allow 超上限", &Policy{Version: 1, Mode: ModeLab, Allow: manyRules(257)}, "allow: 规则数 257"},
		{"deny 超上限", &Policy{Version: 1, Mode: ModeLab, Deny: manyRules(257)}, "deny: 规则数 257"},
		{"allow 含 port", &Policy{Version: 1, Mode: ModeAuthorized, Allow: []Rule{{Type: "port", Value: "80"}}}, "allow[0].type"},
		{"allow 非法 CIDR", &Policy{Version: 1, Mode: ModeLab, Allow: []Rule{{Type: "cidr", Value: "10.0.0.0/33"}}}, "allow[0]"},
		{"deny 非法 IP", &Policy{Version: 1, Mode: ModeLab, Deny: []Rule{{Type: "ip", Value: "1.2.3"}}}, "deny[0]"},
		{"窗口 start 格式错误", &Policy{Version: 1, Mode: ModeLab, Window: &Window{Start: "2026-13-01T00:00:00Z", End: validWindow.End}}, "window.start"},
		{"窗口 end 格式错误", &Policy{Version: 1, Mode: ModeLab, Window: &Window{Start: validWindow.Start, End: "not-a-time"}}, "window.end"},
		{"窗口 start 等于 end", &Policy{Version: 1, Mode: ModeLab, Window: &Window{Start: validWindow.Start, End: validWindow.Start}}, "window:"},
		{"窗口 start 晚于 end", &Policy{Version: 1, Mode: ModeLab, Window: &Window{Start: validWindow.End, End: validWindow.Start}}, "window:"},
		{"budget 请求数负数", &Policy{Version: 1, Mode: ModeLab, Budget: Budget{MaxRequestsPerTarget: -1}}, "budget.max_requests_per_target"},
		{"budget 并发数负数", &Policy{Version: 1, Mode: ModeLab, Budget: Budget{MaxConcurrentPerTarget: -1}}, "budget.max_concurrent_per_target"},
		{"budget 时长负数", &Policy{Version: 1, Mode: ModeLab, Budget: Budget{MaxDurationSeconds: -1}}, "budget.max_duration_seconds"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.policy.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate 期望通过，实际报错: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate 期望报错（含 %q），实际通过", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("错误信息 %q 未包含 %q", err.Error(), tc.wantErr)
			}
		})
	}

	t.Run("nil 策略", func(t *testing.T) {
		var p *Policy
		if err := p.Validate(); err == nil {
			t.Fatal("nil 策略校验应报错")
		}
	})
}

func TestNormalize(t *testing.T) {
	t.Run("回填缺省", func(t *testing.T) {
		p := &Policy{}
		if !p.Normalize() {
			t.Fatal("空策略应报告发生了变化")
		}
		if p.Version != 1 || p.Mode != ModeOff {
			t.Fatalf("version=%d mode=%q，期望 1/off", p.Version, p.Mode)
		}
	})

	t.Run("mode 归一", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: " LAB "}
		if !p.Normalize() {
			t.Fatal("mode 归一应报告变化")
		}
		if p.Mode != ModeLab {
			t.Fatalf("mode=%q，期望 lab", p.Mode)
		}
	})

	t.Run("value 去空格", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeLab, Allow: []Rule{{Type: "cidr", Value: " 127.0.0.0/8 "}}}
		if !p.Normalize() {
			t.Fatal("value 去空格应报告变化")
		}
		if got := p.Allow[0].Value; got != "127.0.0.0/8" {
			t.Fatalf("value=%q，期望去空格", got)
		}
	})

	t.Run("type 归一为小写", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeLab, Allow: []Rule{{Type: " IP ", Value: "127.0.0.1"}}}
		if !p.Normalize() {
			t.Fatal("type 去空格变小写应报告变化")
		}
		if got := p.Allow[0].Type; got != "ip" {
			t.Fatalf("type=%q，期望 ip", got)
		}
		if p.Normalize() {
			t.Fatal("已归一策略再次 Normalize 不应报告变化")
		}
	})

	t.Run("type 大小写不同视为重复", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeLab, Allow: []Rule{
			{Type: "IP", Value: "127.0.0.1", Note: "第一条"},
			{Type: "ip", Value: " 127.0.0.1 ", Note: "第二条"},
		}}
		if !p.Normalize() {
			t.Fatal("type 归一后去重应报告变化")
		}
		if len(p.Allow) != 1 || p.Allow[0].Type != "ip" || p.Allow[0].Note != "第一条" {
			t.Fatalf("allow=%+v，期望只留第一条且 type 归一为 ip", p.Allow)
		}
	})

	t.Run("domain 小写", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeLab, Allow: []Rule{{Type: "domain", Value: "API.Vulnlab."}}}
		p.Normalize()
		if got := p.Allow[0].Value; got != "api.vulnlab." {
			t.Fatalf("value=%q，期望小写（末尾点由 matcher 归一）", got)
		}
	})

	t.Run("去重保留第一条", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeLab, Allow: []Rule{
			{Type: "ip", Value: "127.0.0.1", Note: "第一条"},
			{Type: "ip", Value: " 127.0.0.1 ", Note: "第二条"},
		}}
		if !p.Normalize() {
			t.Fatal("去重应报告变化")
		}
		if len(p.Allow) != 1 || p.Allow[0].Note != "第一条" {
			t.Fatalf("allow=%+v，期望只留第一条", p.Allow)
		}
	})

	t.Run("去重不跨列表", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeLab,
			Allow: []Rule{{Type: "ip", Value: "127.0.0.1"}},
			Deny:  []Rule{{Type: "ip", Value: "127.0.0.1"}},
		}
		p.Normalize()
		if len(p.Allow) != 1 || len(p.Deny) != 1 {
			t.Fatalf("allow=%d deny=%d，期望各自保留一条", len(p.Allow), len(p.Deny))
		}
	})

	t.Run("type 不同不去重", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeLab, Allow: []Rule{
			{Type: "ip", Value: "127.0.0.1"},
			{Type: "domain", Value: "127.0.0.1"},
		}}
		p.Normalize()
		if len(p.Allow) != 2 {
			t.Fatalf("allow=%d，期望 2（type 不同）", len(p.Allow))
		}
	})

	t.Run("幂等", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeLab, Allow: []Rule{{Type: "domain", Value: "vulnlab"}}}
		if p.Normalize() {
			t.Fatal("已归一策略不应报告变化")
		}
		if p.Normalize() {
			t.Fatal("再次归一仍不应报告变化")
		}
	})

	t.Run("nil 策略", func(t *testing.T) {
		var p *Policy
		if p.Normalize() {
			t.Fatal("nil 策略不应报告变化")
		}
	})

	t.Run("归一后可通过校验", func(t *testing.T) {
		p := &Policy{Version: 0, Mode: "", Allow: []Rule{{Type: "ip", Value: " 127.0.0.1 "}}}
		if !p.Normalize() {
			t.Fatal("应报告变化")
		}
		if err := p.Validate(); err != nil {
			t.Fatalf("归一后校验失败: %v", err)
		}
	})
}
