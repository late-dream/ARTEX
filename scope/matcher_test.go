package scope

import (
	"net/netip"
	"strings"
	"testing"
)

// mustMatcher 编译测试用规则，失败直接终止：规则写错属于测试数据问题。
func mustMatcher(t *testing.T, rules ...Rule) matcher {
	t.Helper()
	m, err := newMatcher(rules)
	if err != nil {
		t.Fatalf("newMatcher 失败: %v", err)
	}
	return m
}

// mustAddrs 把字符串 IP 转成 []netip.Addr；空参数返回 nil（表示"未解析"）。
func mustAddrs(t *testing.T, raw ...string) []netip.Addr {
	t.Helper()
	if len(raw) == 0 {
		return nil
	}
	addrs := make([]netip.Addr, 0, len(raw))
	for _, s := range raw {
		a, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("测试数据 %q 不是合法 IP: %v", s, err)
		}
		addrs = append(addrs, a)
	}
	return addrs
}

func TestNewMatcherErrors(t *testing.T) {
	tests := []struct {
		name  string
		rules []Rule
		want  string
	}{
		{"未知规则类型", []Rule{{Type: "domainx", Value: "vulnlab"}}, `未知规则类型 "domainx"`},
		{"空规则值", []Rule{{Type: "ip", Value: "   "}}, "规则值为空"},
		{"非法 CIDR", []Rule{{Type: "cidr", Value: "10.0.0.0/33"}}, "非法 CIDR"},
		{"非法 IP", []Rule{{Type: "ip", Value: "1.2.3"}}, "非法 IP"},
		{"通配符在中间", []Rule{{Type: "domain", Value: "a.*.lab.internal"}}, "未知的通配域名"},
		{"双星号前缀", []Rule{{Type: "domain", Value: "**.lab.internal"}}, "未知的通配域名"},
		{"通配后缀含星号", []Rule{{Type: "domain", Value: "*.lab.internal*"}}, "未知的通配域名"},
		{"通配后缀多段星号", []Rule{{Type: "domain", Value: "*.*.lab.internal"}}, "未知的通配域名"},
		{"通配缺少域名", []Rule{{Type: "domain", Value: "*."}}, "非法通配域名"},
		{"仅星号", []Rule{{Type: "domain", Value: "*"}}, "未知的通配域名"},
		{"空域名", []Rule{{Type: "domain", Value: "."}}, "非法域名"},
		{"域名含空标签", []Rule{{Type: "domain", Value: "a..lab"}}, "非法域名"},
		{"域名含空白", []Rule{{Type: "domain", Value: "a b.lab"}}, "非法域名"},
		{"非法端口", []Rule{{Type: "port", Value: "abc"}}, "非法端口"},
		{"端口越界", []Rule{{Type: "port", Value: "70000"}}, "超出范围"},
		{"端口下界为零", []Rule{{Type: "port", Value: "0"}}, "超出范围"},
		{"端口区间反向", []Rule{{Type: "port", Value: "8100-8000"}}, "大于上界"},
		{"端口区间越界", []Rule{{Type: "port", Value: "65000-66000"}}, "超出范围"},
		{"端口区间多段", []Rule{{Type: "port", Value: "80-90-100"}}, "非法端口"},
		{"第二条规则非法", []Rule{{Type: "ip", Value: "127.0.0.1"}, {Type: "port", Value: "x"}}, "rule[1]"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newMatcher(tc.rules)
			if err == nil {
				t.Fatalf("newMatcher(%+v) 期望报错，实际成功", tc.rules)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误信息 %q 未包含 %q", err.Error(), tc.want)
			}
			if !strings.Contains(err.Error(), "rule[") {
				t.Fatalf("错误信息 %q 缺少规则下标", err.Error())
			}
		})
	}
}

func TestMatcherCIDR(t *testing.T) {
	tests := []struct {
		name string
		rule string
		ips  []string
		want bool
	}{
		{"网段首地址", "172.16.0.0/12", []string{"172.16.0.0"}, true},
		{"网段末地址", "172.16.0.0/12", []string{"172.31.255.255"}, true},
		{"网段前一个", "172.16.0.0/12", []string{"172.15.255.255"}, false},
		{"网段后一个", "172.16.0.0/12", []string{"172.32.0.0"}, false},
		{"公网文档网段不命中", "172.16.0.0/12", []string{"192.0.2.10"}, false},
		{"多个 IP 命中其一", "172.16.0.0/12", []string{"10.0.0.1", "172.18.0.10"}, true},
		{"空 IP 不命中", "172.16.0.0/12", nil, false},
		{"空 IP 不命中 /8", "10.0.0.0/8", nil, false},
		{"IPv4 /32 命中", "127.0.0.1/32", []string{"127.0.0.1"}, true},
		{"IPv4 /32 不命中", "127.0.0.1/32", []string{"127.0.0.2"}, false},
		{"IPv6 /128 命中", "::1/128", []string{"::1"}, true},
		{"IPv6 /128 不命中", "::1/128", []string{"::2"}, false},
		{"IPv6 /32 命中", "2001:db8::/32", []string{"2001:db8::1"}, true},
		{"IPv6 /32 不命中", "2001:db8::/32", []string{"2001:db9::1"}, false},
		{"非规范前缀按掩码比较", "172.16.1.1/12", []string{"172.20.0.1"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := mustMatcher(t, Rule{Type: "cidr", Value: tc.rule})
			_, got := m.match(Target{IPs: mustAddrs(t, tc.ips...)})
			if got != tc.want {
				t.Fatalf("规则 %s 对 IPs %v 的结果为 %v，期望 %v", tc.rule, tc.ips, got, tc.want)
			}
		})
	}
}

func TestMatcherIP(t *testing.T) {
	tests := []struct {
		name string
		rule string
		ips  []string
		want bool
	}{
		{"精确命中", "127.0.0.1", []string{"127.0.0.1"}, true},
		{"不同 IP 不命中", "127.0.0.1", []string{"127.0.0.2"}, false},
		{"IPv4-mapped 归一后命中", "127.0.0.1", []string{"::ffff:127.0.0.1"}, true},
		{"多个 IP 命中其一", "127.0.0.1", []string{"10.0.0.1", "127.0.0.1"}, true},
		{"空 IP 不命中", "127.0.0.1", nil, false},
		{"IPv6 命中", "::1", []string{"::1"}, true},
		{"IPv6 不命中", "::1", []string{"::2"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := mustMatcher(t, Rule{Type: "ip", Value: tc.rule})
			_, got := m.match(Target{IPs: mustAddrs(t, tc.ips...)})
			if got != tc.want {
				t.Fatalf("规则 %s 对 IPs %v 的结果为 %v，期望 %v", tc.rule, tc.ips, got, tc.want)
			}
		})
	}
}

func TestMatcherDomain(t *testing.T) {
	t.Run("精确域名", func(t *testing.T) {
		tests := []struct {
			name string
			host string
			want bool
		}{
			{"精确命中", "api.vulnlab", true},
			{"大小写与末尾点归一", "API.VULNLAB.", true},
			{"apex 不命中精确规则", "vulnlab", false},
			{"子域不命中精确规则", "x.api.vulnlab", false},
			{"IP 字面量不适用 domain 规则", "127.0.0.1", false},
			{"空 Host 不命中", "", false},
		}
		m := mustMatcher(t, Rule{Type: "domain", Value: "api.vulnlab"})
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if _, got := m.match(Target{Host: tc.host}); got != tc.want {
					t.Fatalf("host %q 的结果为 %v，期望 %v", tc.host, got, tc.want)
				}
			})
		}
	})

	t.Run("通配域名", func(t *testing.T) {
		tests := []struct {
			name string
			host string
			want bool
		}{
			{"多级子域命中", "a.b.lab.internal", true},
			{"单级子域命中", "x.lab.internal", true},
			{"更深子域命中", "a.b.c.d.lab.internal", true},
			{"apex 不命中通配", "lab.internal", false},
			{"后缀相似但不命中", "xlab.internal", false},
			{"末尾点归一后命中", "x.lab.internal.", true},
			{"IP 字面量不适用通配", "10.0.0.1", false},
		}
		m := mustMatcher(t, Rule{Type: "domain", Value: "*.lab.internal"})
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if _, got := m.match(Target{Host: tc.host}); got != tc.want {
					t.Fatalf("host %q 的结果为 %v，期望 %v", tc.host, got, tc.want)
				}
			})
		}
	})
}

func TestMatcherPort(t *testing.T) {
	t.Run("单端口", func(t *testing.T) {
		tests := []struct {
			name string
			port int
			want bool
		}{
			{"命中", 8080, true},
			{"不同端口不命中", 8081, false},
			{"零端口不命中", 0, false},
		}
		m := mustMatcher(t, Rule{Type: "port", Value: "8080"})
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if _, got := m.match(Target{Port: tc.port}); got != tc.want {
					t.Fatalf("端口 %d 的结果为 %v，期望 %v", tc.port, got, tc.want)
				}
			})
		}
	})

	t.Run("端口区间", func(t *testing.T) {
		tests := []struct {
			name string
			port int
			want bool
		}{
			{"下界命中", 8000, true},
			{"区间内命中", 8080, true},
			{"上界命中", 8100, true},
			{"下界外不命中", 7999, false},
			{"上界外不命中", 8101, false},
		}
		m := mustMatcher(t, Rule{Type: "port", Value: "8000-8100"})
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if _, got := m.match(Target{Port: tc.port}); got != tc.want {
					t.Fatalf("端口 %d 的结果为 %v，期望 %v", tc.port, got, tc.want)
				}
			})
		}
	})
}

func TestMatcherFirstMatchWins(t *testing.T) {
	m := mustMatcher(t,
		Rule{Type: "cidr", Value: "10.0.0.0/8", Note: "先出现的规则"},
		Rule{Type: "ip", Value: "10.1.2.3", Note: "后出现的规则"},
	)
	rule, ok := m.match(Target{IPs: mustAddrs(t, "10.1.2.3")})
	if !ok {
		t.Fatal("两条规则都应命中，实际未命中")
	}
	if rule.Note != "先出现的规则" {
		t.Fatalf("返回的规则为 %q，期望按输入顺序返回第一条", rule.Note)
	}
}

func TestMatcherEmptyRules(t *testing.T) {
	m := mustMatcher(t)
	target := Target{Host: "vulnlab", Port: 3000, IPs: mustAddrs(t, "172.18.0.10")}
	if _, ok := m.match(target); ok {
		t.Fatal("空规则列表不应命中任何目标")
	}
}
