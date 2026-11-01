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

// BenchmarkRuntimeEvaluate 测接入层真正使用的入口：Runtime.Evaluate 返回
// (Decision, digest)。digest 必须与结论取自同一次策略快照（docs §7），所以每次
// 调用都要序列化 + 哈希策略；本基准量化它相对 EvaluateAt 的额外成本（R1）。
// 与 BenchmarkEvaluate 用同一份 5 条规则策略，可直接对比。
//
// 实测参考（2026-10-30, Windows/amd64）：EvaluateAt 约 1.2–1.9µs，
// Runtime.Evaluate 约 4.0–4.3µs（digest 约 2.5µs）。工具调用路径被网络与 LLM
// 主导，该开销可接受，因此不为它改 Runtime 结构；若将来出现高频判定热点，
// 再考虑把 digest 与策略打包成一次原子快照。
func BenchmarkRuntimeEvaluate(b *testing.B) {
	rt := NewRuntime(testBenchPolicy(), nil)
	target := Target{
		Host: "vulnlab",
		Port: 3000,
		IPs:  []netip.Addr{netip.MustParseAddr("172.18.0.10")},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d, digest := rt.Evaluate(target, fixedNow)
		if !d.Allow || digest == "" {
			b.Fatalf("基准目标应放行且返回 digest，实际 allow=%v code=%q digest=%q", d.Allow, d.Code, digest)
		}
	}
}

// testBenchPolicy 是 5 条规则的典型策略，供 Runtime 基准复用。
func testBenchPolicy() *Policy {
	return &Policy{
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
}
