package scope

import (
	"net/netip"
	"testing"
)

// BenchmarkEvaluate 测"策略已构造好、目标已解析"时的单次判定成本。
// 目标 1–2µs（实测约 1.3–1.7µs，随机器/负载变化；以 docs/scope-design.md §8 为准）：
// 工具调用路径本身被网络与 LLM 主导，判定只应是微秒级开销。
func BenchmarkEvaluate(b *testing.B) {
	p := &Policy{
		Version: 1,
		Mode:    ModeLab,
		Allow: []Rule{
			{Type: "cidr", Value: "127.0.0.0/8"},
			{Type: "cidr", Value: "172.16.0.0/12"},
			{Type: "cidr", Value: "192.168.0.0/16"},
			{Type: "domain", Value: "vulnlab"},
		},
		Deny: []Rule{{Type: "cidr", Value: "169.254.169.254/32"}},
	}
	target := Target{
		Host: "vulnlab",
		Port: 3000,
		IPs:  []netip.Addr{netip.MustParseAddr("172.18.0.10")},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if d := p.EvaluateAt(target, fixedNow); !d.Allow {
			b.Fatalf("基准目标应放行，实际 code=%q（%s）", d.Code, d.Reason)
		}
	}
}

// BenchmarkEvaluateDeny 测"拒绝路径"的成本（含 Reason 组装与规则命中）。
func BenchmarkEvaluateDeny(b *testing.B) {
	p := &Policy{
		Version: 1,
		Mode:    ModeLab,
		Deny:    []Rule{{Type: "cidr", Value: "192.0.2.0/24"}},
	}
	target := Target{
		Host: "vulnlab",
		Port: 8080,
		IPs:  []netip.Addr{netip.MustParseAddr("192.0.2.10")},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if d := p.EvaluateAt(target, fixedNow); d.Allow || d.Code != CodeDenyRule {
			b.Fatalf("基准目标应被 deny_rule 拒绝，实际 code=%q", d.Code)
		}
	}
}
