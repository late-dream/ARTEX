package scope

import (
	"net/netip"
	"strings"
	"testing"
)

// FuzzEvaluate 的核心断言是"任何输入都不 panic"：
// ParsePolicy 成功时用随机目标跑 EvaluateAt/Evaluate/Digest；
// 解析失败（空串、坏 JSON、未知字段、非法规则）也必须安全返回。
//
// 只放 seed corpus，不在 CI 跑长时间 fuzz；本地跑法：
//
//	go test ./scope/ -run=^$ -fuzz=FuzzEvaluate -fuzztime=30s
func FuzzEvaluate(f *testing.F) {
	seeds := []struct {
		policy string
		host   string
		port   int
		ips    string
	}{
		// 合法策略 + 各种目标：私网、公网、元数据、未解析、IPv6
		{`{"version":1,"mode":"lab"}`, "vulnlab", 3000, ""},
		{`{"version":1,"mode":"lab"}`, "vulnlab", 3000, "172.18.0.10"},
		{`{"version":1,"mode":"lab"}`, "169.254.169.254", 80, "169.254.169.254"},
		{`{"version":1,"mode":"lab"}`, "vulnlab", 3000, "192.0.2.10,172.18.0.10"},
		{`{"version":1,"mode":"lab"}`, "::1", 8080, "::1"},
		{
			`{"version":1,"mode":"authorized","allow":[{"type":"domain","value":"vulnlab"},{"type":"cidr","value":"192.0.2.0/24"}]}`,
			"vulnlab", 443, "192.0.2.10",
		},
		{`{"version":1,"mode":"off","deny":[{"type":"port","value":"8000-8100"}]}`, "vulnlab", 8080, ""},
		{
			`{"version":1,"mode":"lab","window":{"start":"2026-11-02T00:00:00Z","end":"2026-11-02T23:59:59Z"}}`,
			"vulnlab", 3000, "10.0.0.5",
		},
		{
			`{"version":1,"mode":"lab","allow":[{"type":"ip","value":"::1"},{"type":"domain","value":"*.lab.internal"}]}`,
			"x.lab.internal", 8080, "::1",
		},
		// 非法/边界策略：解析阶段就要拒绝，fuzz 函数直接返回
		{``, "vulnlab", 3000, ""},
		{`{`, "vulnlab", 3000, ""},
		{`null`, "vulnlab", 3000, ""},
		{`[]`, "vulnlab", 3000, ""},
		{`{"version":1,"mode":"prod"}`, "vulnlab", 3000, ""},
		{`{"version":1,"mode":"lab","allow":[{"type":"port","value":"80"}]}`, "vulnlab", 80, ""},
		{`{"version":1,"mode":"lab","window":{"start":"x","end":"y"}}`, "vulnlab", 3000, "172.18.0.10"},
		{`{"version":1,"mode":"lab","allow":[{"type":"cidr","value":"10.0.0.0/8","extra":1}],"unknown":true}`, "vulnlab", 3000, ""},
	}
	for _, s := range seeds {
		f.Add(s.policy, s.host, s.port, s.ips)
	}

	f.Fuzz(func(t *testing.T, policyJSON, host string, port int, ipsCSV string) {
		target := Target{Host: host, Port: port}
		for _, token := range strings.Split(ipsCSV, ",") {
			token = strings.TrimSpace(token)
			if token == "" {
				continue
			}
			if addr, err := netip.ParseAddr(token); err == nil {
				target.IPs = append(target.IPs, addr)
			}
		}

		p, err := ParsePolicy([]byte(policyJSON))
		if err != nil {
			return
		}
		_ = p.EvaluateAt(target, fixedNow)
		_ = p.Evaluate(target)
		_ = p.Digest()
	})
}
