package scope

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// fixedNow 是窗口测试的固定时钟，避免依赖系统时间。
var fixedNow = time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)

// testPolicy 构造测试用策略；mode 之外一切为空。
func testPolicy(mode Mode, allow, deny []Rule) *Policy {
	return &Policy{Version: 1, Mode: mode, Allow: allow, Deny: deny}
}

func assertReasonContains(t *testing.T, d Decision, wants []string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(d.Reason, want) {
			t.Fatalf("Reason %q 未包含 %q", d.Reason, want)
		}
	}
}

// TestEvaluateCodes 覆盖每个"本包会产生"的错误码：每种 code 至少一条，
// 同时检查 Reason 里带上了模式与解析到的 IP（审计可复述）。
func TestEvaluateCodes(t *testing.T) {
	window := &Window{Start: "2026-11-02T00:00:00Z", End: "2026-11-02T23:59:59Z"}
	tests := []struct {
		name       string
		policy     *Policy
		target     Target
		now        time.Time
		wantCode   string
		wantAllow  bool
		wantReason []string
	}{
		{
			name:       "off 模式默认放行",
			policy:     testPolicy(ModeOff, nil, nil),
			target:     Target{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "172.18.0.10")},
			now:        fixedNow,
			wantCode:   CodeAllowRule,
			wantAllow:  true,
			wantReason: []string{"mode=off", "已关闭"},
		},
		{
			name:       "命中 allow 规则",
			policy:     testPolicy(ModeLab, []Rule{{Type: "cidr", Value: "10.0.0.0/8"}}, nil),
			target:     Target{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "10.1.2.3")},
			now:        fixedNow,
			wantCode:   CodeAllowRule,
			wantAllow:  true,
			wantReason: []string{"mode=lab", "命中 allow 规则", "cidr", "10.1.2.3"},
		},
		{
			name:       "lab 默认放行私网",
			policy:     testPolicy(ModeLab, nil, nil),
			target:     Target{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "172.18.0.10")},
			now:        fixedNow,
			wantCode:   CodeAllowLabDefault,
			wantAllow:  true,
			wantReason: []string{"mode=lab", "私网", "172.18.0.10"},
		},
		{
			name:       "命中 deny 规则",
			policy:     testPolicy(ModeLab, []Rule{{Type: "cidr", Value: "10.0.0.0/8"}}, []Rule{{Type: "ip", Value: "10.1.2.3"}}),
			target:     Target{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "10.1.2.3")},
			now:        fixedNow,
			wantCode:   CodeDenyRule,
			wantAllow:  false,
			wantReason: []string{"mode=lab", "命中 deny 规则", "10.1.2.3"},
		},
		{
			name:       "元数据地址（lab）",
			policy:     testPolicy(ModeLab, nil, nil),
			target:     Target{Host: "169.254.169.254", Port: 80, IPs: mustAddrs(t, "169.254.169.254")},
			now:        fixedNow,
			wantCode:   CodeDenyMetadata,
			wantAllow:  false,
			wantReason: []string{"mode=lab", "云元数据地址", "169.254.169.254"},
		},
		{
			name:       "不在时间窗口内",
			policy:     &Policy{Version: 1, Mode: ModeLab, Window: window},
			target:     Target{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "172.18.0.10")},
			now:        time.Date(2026, 11, 1, 23, 59, 59, 0, time.UTC),
			wantCode:   CodeDenyTimeWindow,
			wantAllow:  false,
			wantReason: []string{"mode=lab", "不在授权窗口", "2026-11-01T23:59:59Z"},
		},
		{
			name:       "目标非法",
			policy:     testPolicy(ModeLab, nil, nil),
			target:     Target{Host: "", Port: 80},
			now:        fixedNow,
			wantCode:   CodeDenyInvalidTarget,
			wantAllow:  false,
			wantReason: []string{"mode=lab", "目标非法", "Host 为空"},
		},
		{
			name:       "端口越界",
			policy:     testPolicy(ModeLab, nil, nil),
			target:     Target{Host: "vulnlab", Port: 70000},
			now:        fixedNow,
			wantCode:   CodeDenyInvalidTarget,
			wantAllow:  false,
			wantReason: []string{"mode=lab", "目标非法", "Port 70000"},
		},
		{
			name:       "scheme 不支持",
			policy:     testPolicy(ModeLab, nil, nil),
			target:     Target{Scheme: "ftp", Host: "vulnlab", Port: 21, IPs: mustAddrs(t, "172.18.0.10")},
			now:        fixedNow,
			wantCode:   CodeDenyInvalidTarget,
			wantAllow:  false,
			wantReason: []string{"mode=lab", "目标非法", "scheme"},
		},
		{
			name:       "lab 拒绝公网",
			policy:     testPolicy(ModeLab, nil, nil),
			target:     Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "192.0.2.10")},
			now:        fixedNow,
			wantCode:   CodeDenyPublicEgress,
			wantAllow:  false,
			wantReason: []string{"mode=lab", "公网地址", "192.0.2.10"},
		},
		{
			name:       "lab 未解析无法确认落点",
			policy:     testPolicy(ModeLab, nil, nil),
			target:     Target{Host: "vulnlab", Port: 80},
			now:        fixedNow,
			wantCode:   CodeDenyIPMismatch,
			wantAllow:  false,
			wantReason: []string{"mode=lab", "无法确认落点"},
		},
		{
			name:       "authorized 默认拒绝",
			policy:     testPolicy(ModeAuthorized, nil, nil),
			target:     Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "172.18.0.10")},
			now:        fixedNow,
			wantCode:   CodeDenyNotInAllowlist,
			wantAllow:  false,
			wantReason: []string{"mode=authorized", "默认拒绝"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := tc.policy.EvaluateAt(tc.target, tc.now)
			if d.Code != tc.wantCode {
				t.Fatalf("code=%q，期望 %q（reason=%q）", d.Code, tc.wantCode, d.Reason)
			}
			if d.Allow != tc.wantAllow {
				t.Fatalf("allow=%v，期望 %v（reason=%q）", d.Allow, tc.wantAllow, d.Reason)
			}
			assertReasonContains(t, d, tc.wantReason)
		})
	}
}

// TestEvaluatePriority 固定 §4 的优先级：
// 策略非法（未知 mode、规则编译失败）> 目标非法 > 时间窗 > deny > allow > 元数据 > 模式默认。
func TestEvaluatePriority(t *testing.T) {
	window := &Window{Start: "2026-11-02T00:00:00Z", End: "2026-11-02T23:59:59Z"}
	private := Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "172.18.0.10")}
	public := Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "192.0.2.10")}
	metadata := Target{Host: "169.254.169.254", Port: 80, IPs: mustAddrs(t, "169.254.169.254")}
	metaRule := Rule{Type: "ip", Value: "169.254.169.254"}

	t.Run("deny 高于 allow", func(t *testing.T) {
		p := testPolicy(ModeLab, []Rule{{Type: "cidr", Value: "10.0.0.0/8"}}, []Rule{{Type: "ip", Value: "10.1.2.3"}})
		d := p.EvaluateAt(Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "10.1.2.3")}, fixedNow)
		if d.Code != CodeDenyRule {
			t.Fatalf("code=%q，期望 deny_rule", d.Code)
		}
	})

	t.Run("allow 高于 lab 默认拒绝", func(t *testing.T) {
		p := testPolicy(ModeLab, []Rule{{Type: "ip", Value: "192.0.2.10"}}, nil)
		d := p.EvaluateAt(public, fixedNow)
		if d.Code != CodeAllowRule {
			t.Fatalf("code=%q，期望 allow_rule", d.Code)
		}
	})

	t.Run("显式 allow 放行元数据", func(t *testing.T) {
		p := testPolicy(ModeAuthorized, []Rule{metaRule}, nil)
		d := p.EvaluateAt(metadata, fixedNow)
		if d.Code != CodeAllowRule {
			t.Fatalf("code=%q，期望 allow_rule（显式 allow 覆盖元数据默认拒绝）", d.Code)
		}
	})

	// 文档 §4 已注明：allow 只按 ips 匹配，字面量 Host 需调用方先回填 ips；
	// 接入层 guard 会回填，生产路径不受影响。
	t.Run("元数据字面量未回填 IPs 时 allow 无法覆盖", func(t *testing.T) {
		p := testPolicy(ModeAuthorized, []Rule{metaRule}, nil)
		d := p.EvaluateAt(Target{Host: "169.254.169.254", Port: 80}, fixedNow)
		if d.Code != CodeDenyMetadata {
			t.Fatalf("code=%q，期望 deny_metadata", d.Code)
		}
	})

	t.Run("deny 高于元数据显式 allow", func(t *testing.T) {
		p := testPolicy(ModeAuthorized, []Rule{metaRule}, []Rule{metaRule})
		d := p.EvaluateAt(metadata, fixedNow)
		if d.Code != CodeDenyRule {
			t.Fatalf("code=%q，期望 deny_rule", d.Code)
		}
	})

	t.Run("元数据高于 lab 默认", func(t *testing.T) {
		p := testPolicy(ModeLab, nil, nil)
		d := p.EvaluateAt(metadata, fixedNow)
		if d.Code != CodeDenyMetadata {
			t.Fatalf("code=%q，期望 deny_metadata（不是 deny_public_egress）", d.Code)
		}
	})

	t.Run("时间窗口高于 allow", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeLab, Allow: []Rule{{Type: "cidr", Value: "10.0.0.0/8"}}, Window: window}
		d := p.EvaluateAt(Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "10.1.2.3")}, time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC))
		if d.Code != CodeDenyTimeWindow {
			t.Fatalf("code=%q，期望 deny_time_window", d.Code)
		}
	})

	t.Run("目标非法高于 deny 规则", func(t *testing.T) {
		p := testPolicy(ModeLab, nil, []Rule{{Type: "cidr", Value: "10.0.0.0/8"}})
		d := p.EvaluateAt(Target{Host: "", Port: 80, IPs: mustAddrs(t, "10.1.2.3")}, fixedNow)
		if d.Code != CodeDenyInvalidTarget {
			t.Fatalf("code=%q，期望 deny_invalid_target", d.Code)
		}
	})

	t.Run("off 模式跳过窗口与 deny", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeOff, Deny: []Rule{{Type: "cidr", Value: "10.0.0.0/8"}}, Window: window}
		d := p.EvaluateAt(Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "10.1.2.3")}, time.Date(2026, 11, 3, 1, 0, 0, 0, time.UTC))
		if d.Code != CodeAllowRule {
			t.Fatalf("code=%q，期望 allow_rule（off 不拦）", d.Code)
		}
	})

	t.Run("off 模式元数据仍拒绝", func(t *testing.T) {
		p := testPolicy(ModeOff, nil, nil)
		d := p.EvaluateAt(metadata, fixedNow)
		if d.Code != CodeDenyMetadata {
			t.Fatalf("code=%q，期望 deny_metadata", d.Code)
		}
	})

	t.Run("off 模式显式 allow 仍可放行元数据", func(t *testing.T) {
		p := testPolicy(ModeOff, []Rule{metaRule}, nil)
		d := p.EvaluateAt(metadata, fixedNow)
		if d.Code != CodeAllowRule {
			t.Fatalf("code=%q，期望 allow_rule", d.Code)
		}
	})

	t.Run("off 模式坏规则 fail-closed", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeOff, Allow: []Rule{{Type: "bogus", Value: "x"}}}
		d := p.EvaluateAt(private, fixedNow)
		if d.Code != CodeDenyNotInAllowlist || d.Allow {
			t.Fatalf("code=%q allow=%v，期望 fail-closed 拒绝（off 不跳过策略有效性校验）", d.Code, d.Allow)
		}
		assertReasonContains(t, d, []string{"规则非法", "fail-closed"})
	})

	// 策略非法必须排在目标校验之前：否则策略故障会被误报成"调用方传错目标"。
	t.Run("未知 mode 优先于目标非法", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: Mode("prod")}
		d := p.EvaluateAt(Target{Host: "", Port: 0}, fixedNow)
		if d.Code != CodeDenyNotInAllowlist || d.Allow {
			t.Fatalf("code=%q allow=%v，期望 deny_not_in_allowlist（策略非法优先）", d.Code, d.Allow)
		}
		assertReasonContains(t, d, []string{"不是 off/lab/authorized", "fail-closed"})
	})

	t.Run("lab 坏规则优先于目标非法", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeLab, Allow: []Rule{{Type: "bogus", Value: "x"}}}
		d := p.EvaluateAt(Target{Host: "", Port: 0}, fixedNow)
		if d.Code != CodeDenyNotInAllowlist || d.Allow {
			t.Fatalf("code=%q allow=%v，期望 deny_not_in_allowlist（策略非法优先）", d.Code, d.Allow)
		}
		assertReasonContains(t, d, []string{"规则非法", "fail-closed"})
	})

	// M-4 契约：规则只匹配 Target.IPs；私网字面量 Host 未回填 IPs 时 cidr 规则不生效，
	// 走 lab 默认放行。调用方必须先回填 IPs（文档 §4 已注明 allow 只按 ips 匹配）。
	t.Run("私网字面量未回填 IPs 时规则不生效", func(t *testing.T) {
		p := testPolicy(ModeLab,
			[]Rule{{Type: "cidr", Value: "172.16.0.0/12"}},
			[]Rule{{Type: "cidr", Value: "172.17.0.0/16"}})
		literal := Target{Host: "172.17.0.5", Port: 80}
		d := p.EvaluateAt(literal, fixedNow)
		if d.Code != CodeAllowLabDefault || !d.Allow {
			t.Fatalf("code=%q allow=%v，期望 allow_lab_default（字面量未回填 IPs 时 cidr 不生效；reason=%q）", d.Code, d.Allow, d.Reason)
		}
		withIPs := literal
		withIPs.IPs = mustAddrs(t, "172.17.0.5")
		d2 := p.EvaluateAt(withIPs, fixedNow)
		if d2.Code != CodeDenyRule || d2.Allow {
			t.Fatalf("code=%q allow=%v，期望 deny_rule（回填 IPs 后 deny cidr 生效；reason=%q）", d2.Code, d2.Allow, d2.Reason)
		}
	})
}

// TestEvaluateModes 是 §5 的三模式行为表：同一目标在三种模式下的默认分支。
func TestEvaluateModes(t *testing.T) {
	scenarios := []struct {
		name   string
		target Target
		want   map[Mode]string
	}{
		{
			name:   "私网 IP",
			target: Target{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "172.18.0.10")},
			want:   map[Mode]string{ModeOff: CodeAllowRule, ModeLab: CodeAllowLabDefault, ModeAuthorized: CodeDenyNotInAllowlist},
		},
		{
			name:   "回环 IP",
			target: Target{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "127.0.0.1")},
			want:   map[Mode]string{ModeOff: CodeAllowRule, ModeLab: CodeAllowLabDefault, ModeAuthorized: CodeDenyNotInAllowlist},
		},
		{
			name:   "链路本地非元数据",
			target: Target{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "169.254.1.1")},
			want:   map[Mode]string{ModeOff: CodeAllowRule, ModeLab: CodeAllowLabDefault, ModeAuthorized: CodeDenyNotInAllowlist},
		},
		{
			name:   "IPv6 私网",
			target: Target{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "fd00::1")},
			want:   map[Mode]string{ModeOff: CodeAllowRule, ModeLab: CodeAllowLabDefault, ModeAuthorized: CodeDenyNotInAllowlist},
		},
		{
			name:   "IPv4-mapped 私网",
			target: Target{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "::ffff:172.18.0.10")},
			want:   map[Mode]string{ModeOff: CodeAllowRule, ModeLab: CodeAllowLabDefault, ModeAuthorized: CodeDenyNotInAllowlist},
		},
		{
			name:   "公网 IP",
			target: Target{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "192.0.2.10")},
			want:   map[Mode]string{ModeOff: CodeAllowRule, ModeLab: CodeDenyPublicEgress, ModeAuthorized: CodeDenyNotInAllowlist},
		},
		{
			name:   "私网加公网混合",
			target: Target{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "172.18.0.10", "192.0.2.10")},
			want:   map[Mode]string{ModeOff: CodeAllowRule, ModeLab: CodeDenyPublicEgress, ModeAuthorized: CodeDenyNotInAllowlist},
		},
		{
			name:   "未解析域名",
			target: Target{Host: "vulnlab", Port: 3000},
			want:   map[Mode]string{ModeOff: CodeAllowRule, ModeLab: CodeDenyIPMismatch, ModeAuthorized: CodeDenyNotInAllowlist},
		},
		{
			name:   "私网 IP 字面量且未解析",
			target: Target{Host: "127.0.0.1", Port: 3000},
			want:   map[Mode]string{ModeOff: CodeAllowRule, ModeLab: CodeAllowLabDefault, ModeAuthorized: CodeDenyNotInAllowlist},
		},
		{
			name:   "公网 IP 字面量且未解析",
			target: Target{Host: "192.0.2.10", Port: 3000},
			want:   map[Mode]string{ModeOff: CodeAllowRule, ModeLab: CodeDenyPublicEgress, ModeAuthorized: CodeDenyNotInAllowlist},
		},
		{
			name:   "元数据地址",
			target: Target{Host: "169.254.169.254", Port: 80, IPs: mustAddrs(t, "169.254.169.254")},
			want:   map[Mode]string{ModeOff: CodeDenyMetadata, ModeLab: CodeDenyMetadata, ModeAuthorized: CodeDenyMetadata},
		},
		{
			name:   "IPv6 元数据地址",
			target: Target{Host: "fd00:ec2::254", Port: 80},
			want:   map[Mode]string{ModeOff: CodeDenyMetadata, ModeLab: CodeDenyMetadata, ModeAuthorized: CodeDenyMetadata},
		},
	}

	for _, mode := range []Mode{ModeOff, ModeLab, ModeAuthorized} {
		t.Run(string(mode), func(t *testing.T) {
			p := testPolicy(mode, nil, nil)
			for _, sc := range scenarios {
				t.Run(sc.name, func(t *testing.T) {
					d := p.EvaluateAt(sc.target, fixedNow)
					if want := sc.want[mode]; d.Code != want {
						t.Fatalf("code=%q，期望 %q（reason=%q）", d.Code, want, d.Reason)
					}
				})
			}
		})
	}
}

// TestEvaluatePublicLiteralWithPrivateIPs 对照 docs/scope-design.md §5 最后一段：
// lab 模式下 Host 是公网字面量时直接拒绝——即使调用方回填了私网 IPs，也不信任
// 这种自相矛盾的输入；但显式 allow 规则命中 IPs 时仍按 §4 优先级放行，锁定
// "显式 allow 优先于模式默认"。
func TestEvaluatePublicLiteralWithPrivateIPs(t *testing.T) {
	target := Target{Host: "192.0.2.10", Port: 80, IPs: mustAddrs(t, "172.18.0.10")}

	t.Run("公网字面量加私网 IPs 仍拒绝", func(t *testing.T) {
		p := testPolicy(ModeLab, nil, nil)
		d := p.EvaluateAt(target, fixedNow)
		if d.Code != CodeDenyPublicEgress || d.Allow {
			t.Fatalf("code=%q allow=%v，期望 deny_public_egress（reason=%q）", d.Code, d.Allow, d.Reason)
		}
		assertReasonContains(t, d, []string{"Host 字面量", "公网地址"})
	})

	t.Run("显式 allow 优先于模式默认", func(t *testing.T) {
		p := testPolicy(ModeLab, []Rule{{Type: "cidr", Value: "172.16.0.0/12"}}, nil)
		d := p.EvaluateAt(target, fixedNow)
		if d.Code != CodeAllowRule || !d.Allow {
			t.Fatalf("code=%q allow=%v，期望 allow_rule（reason=%q）", d.Code, d.Allow, d.Reason)
		}
		assertReasonContains(t, d, []string{"命中 allow 规则", "172.16.0.0/12"})
	})
}

// TestEvaluateTimeWindow 固定窗口边界的闭区间语义：now == Start/End 都算窗口内。
func TestEvaluateTimeWindow(t *testing.T) {
	window := &Window{Start: "2026-11-02T00:00:00Z", End: "2026-11-02T23:59:59Z"}
	target := Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "172.18.0.10")}
	p := &Policy{Version: 1, Mode: ModeLab, Window: window}

	tests := []struct {
		name     string
		now      time.Time
		wantCode string
	}{
		{"窗口前", time.Date(2026, 11, 1, 23, 59, 59, 0, time.UTC), CodeDenyTimeWindow},
		{"等于 Start", time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC), CodeAllowLabDefault},
		{"窗口内", fixedNow, CodeAllowLabDefault},
		{"等于 End", time.Date(2026, 11, 2, 23, 59, 59, 0, time.UTC), CodeAllowLabDefault},
		{"End 之后一纳秒", time.Date(2026, 11, 2, 23, 59, 59, 0, time.UTC).Add(time.Nanosecond), CodeDenyTimeWindow},
		{"窗口后", time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC), CodeDenyTimeWindow},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if d := p.EvaluateAt(target, tc.now); d.Code != tc.wantCode {
				t.Fatalf("now=%s code=%q，期望 %q（reason=%q）", tc.now, d.Code, tc.wantCode, d.Reason)
			}
		})
	}

	t.Run("窗口格式非法 fail-closed", func(t *testing.T) {
		broken := &Policy{Version: 1, Mode: ModeLab, Window: &Window{Start: "2026-11-02", End: "2026-11-03"}}
		d := broken.EvaluateAt(target, fixedNow)
		if d.Code != CodeDenyTimeWindow {
			t.Fatalf("code=%q，期望 deny_time_window", d.Code)
		}
		assertReasonContains(t, d, []string{"格式非法", "fail-closed"})
	})

	t.Run("off 模式忽略窗口", func(t *testing.T) {
		off := &Policy{Version: 1, Mode: ModeOff, Window: window}
		d := off.EvaluateAt(target, time.Date(2026, 11, 3, 1, 0, 0, 0, time.UTC))
		if d.Code != CodeAllowRule {
			t.Fatalf("code=%q，期望 allow_rule", d.Code)
		}
	})
}

func TestEvaluateNilPolicy(t *testing.T) {
	var p *Policy
	t.Run("按 off 放行", func(t *testing.T) {
		d := p.EvaluateAt(Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "172.18.0.10")}, fixedNow)
		if d.Code != CodeAllowRule || !d.Allow {
			t.Fatalf("code=%q allow=%v，期望 allow_rule/true", d.Code, d.Allow)
		}
	})
	t.Run("元数据仍拒绝", func(t *testing.T) {
		d := p.EvaluateAt(Target{Host: "169.254.169.254", Port: 80}, fixedNow)
		if d.Code != CodeDenyMetadata {
			t.Fatalf("code=%q，期望 deny_metadata", d.Code)
		}
	})
}

func TestEvaluateUnknownMode(t *testing.T) {
	p := &Policy{Version: 1, Mode: Mode("prod")}
	d := p.EvaluateAt(Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "172.18.0.10")}, fixedNow)
	if d.Code != CodeDenyNotInAllowlist || d.Allow {
		t.Fatalf("code=%q allow=%v，期望 fail-closed 拒绝", d.Code, d.Allow)
	}
	assertReasonContains(t, d, []string{"不是 off/lab/authorized", "fail-closed"})
}

func TestEvaluateInvalidRules(t *testing.T) {
	t.Run("lab 坏规则 fail-closed", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeLab, Allow: []Rule{{Type: "bogus", Value: "x"}}}
		d := p.EvaluateAt(Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "172.18.0.10")}, fixedNow)
		if d.Code != CodeDenyNotInAllowlist || d.Allow {
			t.Fatalf("code=%q allow=%v，期望 fail-closed 拒绝", d.Code, d.Allow)
		}
		assertReasonContains(t, d, []string{"规则非法", "fail-closed"})
	})

	t.Run("deny 坏规则 fail-closed", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeLab, Deny: []Rule{{Type: "port", Value: "0"}}}
		d := p.EvaluateAt(Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "172.18.0.10")}, fixedNow)
		if d.Code != CodeDenyNotInAllowlist || d.Allow {
			t.Fatalf("code=%q allow=%v，期望 fail-closed 拒绝", d.Code, d.Allow)
		}
		assertReasonContains(t, d, []string{"deny", "规则非法", "fail-closed"})
	})

	// off 只跳过窗口与 deny 求值，不跳过策略有效性校验：坏规则不能因为"scope 已关闭"
	// 被当成"没规则"而放行（那会把配置错误变成静默放行）。
	t.Run("off 坏规则 fail-closed", func(t *testing.T) {
		p := &Policy{Version: 1, Mode: ModeOff, Allow: []Rule{{Type: "bogus", Value: "x"}}}
		d := p.EvaluateAt(Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "172.18.0.10")}, fixedNow)
		if d.Code != CodeDenyNotInAllowlist || d.Allow {
			t.Fatalf("code=%q allow=%v，期望 fail-closed 拒绝（off 不跳过策略有效性校验）", d.Code, d.Allow)
		}
		assertReasonContains(t, d, []string{"规则非法", "fail-closed"})
	})
}

// TestEvaluateMetadataTable 覆盖内置元数据地址表：4 个地址 × off/lab/authorized
// 全部默认拒绝，且 IPv4-mapped IPv6 写法经 Unmap 后同样命中。
func TestEvaluateMetadataTable(t *testing.T) {
	metadataAddrs := []string{
		"169.254.169.254", // AWS EC2 / GCP / Azure / OpenStack 通用
		"169.254.170.2",   // AWS ECS
		"100.100.100.200", // 阿里云
		"fd00:ec2::254",   // AWS IPv6 IMDS
	}
	for _, mode := range []Mode{ModeOff, ModeLab, ModeAuthorized} {
		for _, raw := range metadataAddrs {
			t.Run(string(mode)+"/"+raw, func(t *testing.T) {
				p := testPolicy(mode, nil, nil)
				d := p.EvaluateAt(Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, raw)}, fixedNow)
				if d.Code != CodeDenyMetadata || d.Allow {
					t.Fatalf("code=%q allow=%v，期望 deny_metadata（reason=%q）", d.Code, d.Allow, d.Reason)
				}
				assertReasonContains(t, d, []string{"mode=" + string(mode), "云元数据地址", raw})
			})
		}
	}

	// Unmap：::ffff:169.254.169.254 与 169.254.169.254 必须同一结论，
	// 否则换个 IPv6 写法就能绕过内置兜底表。
	t.Run("IPv4-mapped IPv6 写法经 Unmap 命中", func(t *testing.T) {
		p := testPolicy(ModeLab, nil, nil)
		d := p.EvaluateAt(Target{Host: "::ffff:169.254.169.254", Port: 80}, fixedNow)
		if d.Code != CodeDenyMetadata {
			t.Fatalf("Host 字面量 code=%q，期望 deny_metadata（reason=%q）", d.Code, d.Reason)
		}
		d2 := p.EvaluateAt(Target{Host: "vulnlab", Port: 80, IPs: mustAddrs(t, "::ffff:169.254.169.254")}, fixedNow)
		if d2.Code != CodeDenyMetadata {
			t.Fatalf("IPs code=%q，期望 deny_metadata（reason=%q）", d2.Code, d2.Reason)
		}
	})
}

// TestEvaluateNeverReturnsReservedCodes 确认本包永远不产生保留给执行层的 code。
func TestEvaluateNeverReturnsReservedCodes(t *testing.T) {
	window := &Window{Start: "2026-11-02T00:00:00Z", End: "2026-11-02T23:59:59Z"}
	policies := []*Policy{
		testPolicy(ModeOff, nil, nil),
		testPolicy(ModeLab, []Rule{{Type: "cidr", Value: "172.16.0.0/12"}}, []Rule{{Type: "port", Value: "8000-8100"}}),
		testPolicy(ModeAuthorized, []Rule{{Type: "domain", Value: "vulnlab"}}, nil),
		{Version: 1, Mode: ModeLab, Window: window},
	}
	targets := []Target{
		{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "172.18.0.10")},
		{Host: "vulnlab", Port: 8080, IPs: mustAddrs(t, "192.0.2.10")},
		{Host: "169.254.169.254", Port: 80, IPs: mustAddrs(t, "169.254.169.254")},
		{Host: "", Port: 0},
	}
	for i, p := range policies {
		for j, target := range targets {
			d := p.EvaluateAt(target, fixedNow)
			if d.Code == CodeDenyPort || d.Code == CodeDenyBudget {
				t.Fatalf("policy[%d] target[%d] 返回了保留 code %q", i, j, d.Code)
			}
			if d.Code == "" {
				t.Fatalf("policy[%d] target[%d] 返回了空 code", i, j)
			}
		}
	}
}

// TestEvaluateNoPanic 覆盖畸形输入：零值 IP、空目标、非法策略都不能 panic。
func TestEvaluateNoPanic(t *testing.T) {
	zeroIP := netip.Addr{}
	policies := []*Policy{
		nil,
		{},
		testPolicy(ModeLab, []Rule{{Type: "ip", Value: "::1"}}, []Rule{{Type: "port", Value: "1"}}),
		{Version: 1, Mode: ModeLab, Window: &Window{}},
	}
	targets := []Target{
		{},
		{Host: "vulnlab", Port: 0},
		{Host: "vulnlab", Port: 70000, IPs: []netip.Addr{zeroIP}},
		{Host: "::1", Port: 80, IPs: []netip.Addr{zeroIP}},
	}
	for _, p := range policies {
		for _, target := range targets {
			_ = p.EvaluateAt(target, fixedNow)
			_ = p.Evaluate(target)
		}
	}
}

func TestDigest(t *testing.T) {
	lab := &Policy{
		Version: 1,
		Mode:    ModeLab,
		Allow:   []Rule{{Type: "cidr", Value: "172.16.0.0/12", Note: "Docker 网段"}},
		Deny:    []Rule{{Type: "ip", Value: "169.254.169.254"}},
		Budget:  Budget{MaxRequestsPerTarget: 500, MaxConcurrentPerTarget: 2, MaxDurationSeconds: 600},
	}

	t.Run("稳定性", func(t *testing.T) {
		first, second := lab.Digest(), lab.Digest()
		if first != second {
			t.Fatalf("同一策略两次 digest 不同：%q vs %q", first, second)
		}
		if len(first) != 16 {
			t.Fatalf("digest 长度 %d，期望 16", len(first))
		}
		for _, r := range first {
			if !strings.ContainsRune("0123456789abcdef", r) {
				t.Fatalf("digest %q 含非十六进制字符 %q", first, r)
			}
		}
		t.Logf("lab 示例策略 digest = %s", first)
	})

	t.Run("nil 与空切片等价", func(t *testing.T) {
		a := (&Policy{Version: 1, Mode: ModeOff}).Digest()
		b := (&Policy{Version: 1, Mode: ModeOff, Allow: []Rule{}, Deny: []Rule{}}).Digest()
		if a != b {
			t.Fatalf("nil 与空切片 digest 不同：%q vs %q", a, b)
		}
	})

	t.Run("模式变化改变 digest", func(t *testing.T) {
		off := &Policy{Version: 1, Mode: ModeOff}
		authorized := &Policy{Version: 1, Mode: ModeAuthorized}
		if off.Digest() == authorized.Digest() {
			t.Fatal("不同 mode 的 digest 不应相同")
		}
	})

	t.Run("规则顺序改变 digest", func(t *testing.T) {
		a := &Policy{Version: 1, Mode: ModeAuthorized, Allow: []Rule{
			{Type: "ip", Value: "127.0.0.1"},
			{Type: "domain", Value: "vulnlab"},
		}}
		b := &Policy{Version: 1, Mode: ModeAuthorized, Allow: []Rule{
			{Type: "domain", Value: "vulnlab"},
			{Type: "ip", Value: "127.0.0.1"},
		}}
		if a.Digest() == b.Digest() {
			t.Fatal("规则顺序是匹配与解释顺序，digest 应随顺序变化")
		}
	})

	t.Run("JSON 字段顺序不影响", func(t *testing.T) {
		first := `{"version":1,"mode":"lab","allow":[{"type":"cidr","value":"10.0.0.0/8"}],"deny":[],"budget":{"max_requests_per_target":5}}`
		second := `{"deny":[],"allow":[{"value":"10.0.0.0/8","type":"cidr"}],"mode":"lab","version":1,"budget":{"max_requests_per_target":5}}`
		var a, b Policy
		if err := json.Unmarshal([]byte(first), &a); err != nil {
			t.Fatalf("反序列化第一份策略: %v", err)
		}
		if err := json.Unmarshal([]byte(second), &b); err != nil {
			t.Fatalf("反序列化第二份策略: %v", err)
		}
		if a.Digest() != b.Digest() {
			t.Fatalf("字段顺序不同的同义策略 digest 不一致：%q vs %q", a.Digest(), b.Digest())
		}
	})

	t.Run("nil 策略返回空串", func(t *testing.T) {
		var p *Policy
		if got := p.Digest(); got != "" {
			t.Fatalf("nil 策略 digest=%q，期望空串", got)
		}
	})
}
