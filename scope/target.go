package scope

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Target 是一次待判定的目标。它是"判定输入"，不是待扫描资产：
// 字段只够回答"落在哪个主机/端口、解析到了哪些 IP"。
type Target struct {
	// Scheme 是 http/https 或空；只用于推导缺省端口与审计。
	Scheme string `json:"scheme"`
	// Host 是归一后的主机名或 IP 字面量：小写、去掉末尾的点。
	Host string `json:"host"`
	// Port 是 1–65535 的端口；缺省由构造函数按 scheme 补（http 80、https 443）。
	Port int `json:"port"`
	// IPs 是调用方解析出的地址，可为空；本包不做 DNS，空表示"未解析"。
	IPs []netip.Addr `json:"ips"`
	// Method 是 HTTP 方法，仅进审计，不参与判定。
	Method string `json:"method"`
	// URL 是原始 URL，仅进审计；落盘前由审计层剥掉 query。
	URL string `json:"url"`
}

// TargetFromURL 把原始 URL 解析成 Target。
//
// 缺省端口按 scheme 补：http=80、https=443；其他 scheme 不补端口（留 0），
// 由决策层统一判 deny_invalid_target，避免同一个错误在两处产生不同 code。
// IPs 留空：解析是调用方的职责（要缓存、超时、可注入），本函数不做 DNS。
// IPv6 字面量按 URL 规则需加方括号，如 http://[::1]:8080/。
func TargetFromURL(raw string) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, fmt.Errorf("target url 为空")
	}
	// url.Parse 会把 "host:port" 的前半段当成 scheme（"vulnlab:3000" 会被解析成
	// scheme=vulnlab、opaque=3000），所以没有 "://" 时先补默认 scheme 再解析。
	if strings.HasPrefix(s, "//") {
		s = "http:" + s
	} else if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return Target{}, fmt.Errorf("解析 target url %q: %w", raw, err)
	}
	host := normalizeHost(u.Hostname())
	if host == "" {
		return Target{}, fmt.Errorf("target url %q 缺少 host", raw)
	}
	port, err := targetPort(u)
	if err != nil {
		return Target{}, fmt.Errorf("解析 target url %q: %w", raw, err)
	}
	return Target{
		Scheme: strings.ToLower(u.Scheme),
		Host:   host,
		Port:   port,
		URL:    raw,
	}, nil
}

// TargetFromHostPort 用"主机 + 端口"构造 Target，供已经是 host:port 形态的调用方
// （工具参数、代理 CONNECT 目标）使用。Host 先 trim 首尾空白，再归一为小写、去末尾点；
// 端口范围不在这里拦，和 TargetFromURL 一样交给决策层判 deny_invalid_target。
func TargetFromHostPort(host string, port int) (Target, error) {
	h := normalizeHost(strings.TrimSpace(host))
	if h == "" {
		return Target{}, fmt.Errorf("target host 为空")
	}
	return Target{Host: h, Port: port}, nil
}

// targetPort 返回 URL 里的显式端口；未写端口时按 scheme 补缺省值。
// 端口范围（1–65535）不在本函数校验，理由见 TargetFromURL 注释。
func targetPort(u *url.URL) (int, error) {
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return 0, fmt.Errorf("端口 %q 不是合法整数", p)
		}
		return n, nil
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return 80, nil
	case "https":
		return 443, nil
	default:
		return 0, nil
	}
}

// normalizeHost 按文档归一 Host：小写、去掉末尾的点（如 "API.Vulnlab." → "api.vulnlab"）。
// 大小写与末尾点不归一，会让 domain 规则的精确匹配凭空失效。
func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}
