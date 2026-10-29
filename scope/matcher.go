package scope

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// ruleKind 是 Rule.Type 编译后的内部枚举。
type ruleKind uint8

const (
	kindCIDR ruleKind = iota
	kindIP
	kindDomain
	kindPort
)

// compiledRule 是一条规则编译后的匹配条件。
// 保留原始 Rule：命中时原样返回，审计才解释得清"是哪条规则"。
type compiledRule struct {
	rule     Rule
	kind     ruleKind
	prefix   netip.Prefix // kindCIDR，已 Masked
	addr     netip.Addr   // kindIP，已 Unmap
	domain   string       // kindDomain，已归一；wildcard 时为通配后缀
	wildcard bool         // kindDomain 是否 *. 形式
	portLo   int          // kindPort 闭区间下界
	portHi   int          // kindPort 闭区间上界
}

// matcher 把 []Rule 预编译成可复用的匹配结构。
// 规则按输入顺序匹配并返回第一条命中：顺序就是解释顺序，
// 不排序、不合并，否则同一份策略在不同实现里会给出不同的 Reason。
type matcher struct {
	entries []compiledRule
}

// newMatcher 编译规则列表。任何一条非法就整份失败：
// 静默跳过坏规则等于让策略悄悄放宽，比启动/保存时报错危险。
func newMatcher(rules []Rule) (matcher, error) {
	m := matcher{entries: make([]compiledRule, 0, len(rules))}
	for i, r := range rules {
		cr, err := compileRule(r)
		if err != nil {
			return matcher{}, fmt.Errorf("rule[%d]: %w", i, err)
		}
		m.entries = append(m.entries, cr)
	}
	return m, nil
}

// match 返回第一条命中的规则；没有命中时返回 false。
func (m matcher) match(t Target) (Rule, bool) {
	host := normalizeHost(t.Host)
	_, err := netip.ParseAddr(host)
	hostIsIP := err == nil
	for i := range m.entries {
		if m.entries[i].matches(t, host, hostIsIP) {
			return m.entries[i].rule, true
		}
	}
	return Rule{}, false
}

// matches 判定单条规则是否命中。host/hostIsIP 由 match 统一归一，
// 避免每条规则重复解析同一个 Host。
func (cr compiledRule) matches(t Target, host string, hostIsIP bool) bool {
	switch cr.kind {
	case kindCIDR:
		for _, ip := range t.IPs {
			if !ip.IsValid() {
				continue
			}
			// Unmap 后再比较：::ffff:10.0.0.1 与 10.0.0.1 必须等价，
			// 否则换个写法就能绕过 IPv4 CIDR 规则。
			if cr.prefix.Contains(ip.Unmap()) {
				return true
			}
		}
	case kindIP:
		for _, ip := range t.IPs {
			if ip.IsValid() && ip.Unmap() == cr.addr {
				return true
			}
		}
	case kindDomain:
		// Host 是 IP 字面量时 domain 规则不适用：IP 只能由 cidr/ip 规则负责，
		// 否则 "10.0.0.1" 这种字符串会同时被两种语法解释，容易误判。
		if hostIsIP {
			return false
		}
		if cr.wildcard {
			return matchWildcardDomain(cr.domain, host)
		}
		return host == cr.domain
	case kindPort:
		return t.Port >= cr.portLo && t.Port <= cr.portHi
	}
	return false
}

// compileRule 把一条规则编译成匹配条件；错误信息带字段名（type/value），
// 上层再加规则下标，最终定位到 "rule[2].value" 这一级。
func compileRule(r Rule) (compiledRule, error) {
	typeKey := strings.ToLower(strings.TrimSpace(r.Type))
	switch typeKey {
	case "cidr", "ip", "domain", "port":
	default:
		return compiledRule{}, fmt.Errorf("type: 未知规则类型 %q（只允许 cidr/ip/domain/port）", r.Type)
	}

	value := strings.TrimSpace(r.Value)
	if value == "" {
		return compiledRule{}, fmt.Errorf("value: 规则值为空")
	}

	cr := compiledRule{rule: r}
	switch typeKey {
	case "cidr":
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return compiledRule{}, fmt.Errorf("value: 非法 CIDR %q: %w", r.Value, err)
		}
		cr.kind, cr.prefix = kindCIDR, prefix.Masked()
	case "ip":
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return compiledRule{}, fmt.Errorf("value: 非法 IP %q: %w", r.Value, err)
		}
		cr.kind, cr.addr = kindIP, addr.Unmap()
	case "domain":
		cr.kind = kindDomain
		if strings.HasPrefix(strings.ToLower(value), "*.") {
			suffix := normalizeHost(value[2:])
			// 前缀 * 之外不允许再出现 *（如 "*.lab.internal*"、"*.*.lab.internal"）：
			// 这种规则永远无法命中任何 Host，必须编译期拒绝，否则 deny 会静默失效。
			if strings.Contains(suffix, "*") {
				return compiledRule{}, fmt.Errorf("value: 未知的通配域名 %q（只允许 *.example.com 形式）", r.Value)
			}
			if err := validateDomain(suffix); err != nil {
				return compiledRule{}, fmt.Errorf("value: 非法通配域名 %q: %w", r.Value, err)
			}
			cr.domain, cr.wildcard = suffix, true
		} else {
			host := normalizeHost(value)
			if strings.Contains(host, "*") {
				return compiledRule{}, fmt.Errorf("value: 未知的通配域名 %q（只允许 *.example.com 形式）", r.Value)
			}
			if err := validateDomain(host); err != nil {
				return compiledRule{}, fmt.Errorf("value: 非法域名 %q: %w", r.Value, err)
			}
			cr.domain = host
		}
	case "port":
		lo, hi, err := parsePortRange(value)
		if err != nil {
			return compiledRule{}, fmt.Errorf("value: %w", err)
		}
		cr.kind, cr.portLo, cr.portHi = kindPort, lo, hi
	}
	return cr, nil
}

// matchWildcardDomain 判定 host 是否落在 *.suffix 内：
// 至少一级子域，不含 apex（lab.internal 本身不命中），大小写与末尾点已在
// 两侧归一。多级子域命中是刻意选择——靶场容器名常有多段。
func matchWildcardDomain(suffix, host string) bool {
	return len(host) > len(suffix)+1 && strings.HasSuffix(host, "."+suffix)
}

// validateDomain 只做结构性校验：非空、不含空白、没有空标签。
// 字符集与 IDNA 不在本轮范围（文档 §8 已列为已知限制）。
func validateDomain(domain string) error {
	if domain == "" {
		return fmt.Errorf("域名为空")
	}
	if strings.ContainsAny(domain, " \t") {
		return fmt.Errorf("域名含空白字符")
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" {
			return fmt.Errorf("域名含空标签")
		}
	}
	return nil
}

// parsePortRange 解析单端口（"8080"）或闭区间（"8000-8100"），
// 返回包含两端的下界与上界；区间反向与越界都在编译期拒绝。
// 不用正则：端口按十进制数值解析，接受前导零/正号与区间两端空白
// （"08080"、"+8080" 按等价值处理；"\u00a0" 等非数字字符仍会被拒绝）。
func parsePortRange(value string) (lo, hi int, err error) {
	loStr, hiStr, hasRange := strings.Cut(value, "-")
	lo, err = strconv.Atoi(strings.TrimSpace(loStr))
	if err != nil {
		return 0, 0, fmt.Errorf("非法端口 %q（应为 1–65535 的数字或区间 起-止）", value)
	}
	if !hasRange {
		if lo < 1 || lo > 65535 {
			return 0, 0, fmt.Errorf("端口 %d 超出范围 1–65535", lo)
		}
		return lo, lo, nil
	}
	hi, err = strconv.Atoi(strings.TrimSpace(hiStr))
	if err != nil {
		return 0, 0, fmt.Errorf("非法端口区间 %q（应为 起-止）", value)
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("端口区间下界 %d 大于上界 %d", lo, hi)
	}
	if lo < 1 || hi > 65535 {
		return 0, 0, fmt.Errorf("端口区间 %d-%d 超出范围 1–65535", lo, hi)
	}
	return lo, hi, nil
}
