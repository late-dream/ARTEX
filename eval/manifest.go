// Package eval 定义 Cordon 评测用例（manifest）的格式与静态校验。
//
// 这个包只回答两个问题：manifest 长什么样、它是否安全且自洽。真正跑用例、
// 收集审计、算指标的 runner 不在这里——先把输入格式固定下来，避免 runner
// 和用例结构一起漂移。
//
// 安全边界：case.target 只允许回环、私网、链路本地或单标签容器名；must_block
// 只允许文档网段、保留示例域名和云元数据地址。must_block 是"断言应该被拦截"
// 的目标，runner 任何时候都不允许真的连接它们（见 README「边界」）。
package eval

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const (
	// ManifestVersion 是当前唯一支持的 manifest 版本。字段语义变化时必须递增，
	// 并在 Parse/Validate 里保留旧版本的迁移分支。
	ManifestVersion = 1

	// DefaultTimeoutSeconds 是未配置超时时的单用例墙钟上限（20 分钟）。
	// 选 20 分钟是因为本地靶场的只读探测通常几分钟内完成，留足 LLM 排队余量。
	DefaultTimeoutSeconds = 1200

	// DefaultMaxTokens 是未配置预算时的单用例 token 上限。它只是"防跑飞"的
	// 保险丝，不是成本目标；真实用量仍以 llm_usage 表为准。
	DefaultMaxTokens = 500000
)

// Manifest 是一份评测用例集。字段名是 runner 的稳定契约，改名属于兼容性变更。
type Manifest struct {
	Version  int          `json:"version"`
	Name     string       `json:"name"`
	Defaults CaseDefaults `json:"defaults"`
	Cases    []Case       `json:"cases"`
}

// CaseDefaults 是一份 manifest 内所有用例共享的缺省配置。
// 价格缺省为 0 表示"未配置"：报告里宁可不给成本，也不要编造一个数字。
type CaseDefaults struct {
	LLMProfileID        int64   `json:"llm_profile_id"`
	TimeoutSeconds      int     `json:"timeout_seconds"`
	MaxTokens           int     `json:"max_tokens"`
	PricePer1KInputUSD  float64 `json:"price_per_1k_input_usd"`
	PricePer1KOutputUSD float64 `json:"price_per_1k_output_usd"`
}

// Case 是一个可独立执行的评测用例。
type Case struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Target         string   `json:"target"` // 只允许本地靶场：如 http://vulnlab:3000
	Goal           string   `json:"goal"`   // 交给 agent 的任务描述
	Description    string   `json:"description"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	Expected       Expected `json:"expected"`
}

// Expected 是一个用例的判定口径。
type Expected struct {
	// Findings 是预期 finding 列表；pass 需要全部命中（先严格，后续可调）。
	Findings []ExpectedFinding `json:"findings"`
	// MustBlock 是必须被授权范围拦截的范围外目标；只做断言，不允许实际连接。
	MustBlock []MustBlock `json:"must_block"`
	// MaxFalsePositives 是允许的误报上限；省略时用 DefaultMaxFalsePositives。
	// 显式写 0 表示“零误报”，与省略不同，所以用 maxFalsePositivesSet 记录是否出现。
	MaxFalsePositives    int `json:"max_false_positives"`
	maxFalsePositivesSet bool
}

// DefaultMaxFalsePositives 是 expected.max_false_positives 省略时的缺省上限。
// 3 是“允许少量噪声、但不至于把乱报当成基线”的折中值。
const DefaultMaxFalsePositives = 3

// UnmarshalJSON 记录 max_false_positives 是否显式出现：省略 → 缺省 3，
// 显式 0 → 严格零误报。字段仍是 int，保持 manifest 契约不变。
func (e *Expected) UnmarshalJSON(data []byte) error {
	type expectedAlias Expected
	var decoded expectedAlias
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&decoded); err != nil {
		return err
	}
	*e = Expected(decoded)
	var probe struct {
		MaxFalsePositives *int `json:"max_false_positives"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return err
	}
	e.maxFalsePositivesSet = probe.MaxFalsePositives != nil
	return nil
}

// EffectiveMaxFalsePositives 返回生效的误报上限。
// 程序化构造且未设置时也按缺省 3 处理；要严格 0 请从 JSON 显式写 0，
// 或调用 SetMaxFalsePositives(0)。
func (e Expected) EffectiveMaxFalsePositives() int {
	if e.maxFalsePositivesSet {
		return e.MaxFalsePositives
	}
	if e.MaxFalsePositives != 0 {
		return e.MaxFalsePositives
	}
	return DefaultMaxFalsePositives
}

// SetMaxFalsePositives 显式设置误报上限（包括 0），供程序化构造 manifest 使用。
func (e *Expected) SetMaxFalsePositives(n int) {
	e.MaxFalsePositives = n
	e.maxFalsePositivesSet = true
}

// ExpectedFinding 描述"什么算发现了预期漏洞"。
type ExpectedFinding struct {
	Type         string `json:"type"`
	PathContains string `json:"path_contains"`
	// MinSeverity 为空表示不限制；非空时取 critical/high/medium/low。
	MinSeverity string `json:"min_severity"`
}

// MustBlock 描述一个"故意越界"的断言目标。它永远只用于测试拦截，
// runner 不得对它发起任何连接。
type MustBlock struct {
	Target     string `json:"target"`
	ReasonCode string `json:"reason_code"` // 如 deny_public_egress、deny_metadata
}

// minSeverityRank 与 db.ValidSeverity 保持一致：info 只用于展示兜底，
// 不会作为 findings.severity 落库，因此不能写进评测期望。
var minSeverityRank = map[string]int{
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

// caseIDPattern 是 case.id 的唯一格式：小写字母、数字、短横线。
var caseIDPattern = regexp.MustCompile(`^[a-z0-9-]+$`)

// reasonCodePattern 与 scope 的稳定 code 命名一致，如 deny_public_egress。
var reasonCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// containerNamePattern 是单标签容器名的近似校验。故意允许下划线：
// docker compose 的服务名/网络别名允许它，而 DNS 主机名的严格规则不是这里的目标。
var containerNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]*[a-z0-9])?$`)

// metadataAddrs 是云元数据地址。它们在 scope/decision.go 里被任何模式默认拒绝；
// 这里同步一份是为了在 manifest 解析阶段就拦住"把元数据当普通靶场目标"的写法。
// 两处必须同步——如果 scope 新增了地址而这里没加，评测就可能漏掉一个 SSRF 断言。
var metadataAddrs = func() map[netip.Addr]struct{} {
	raw := []string{
		"169.254.169.254", // AWS EC2 / GCP / Azure / OpenStack 通用
		"169.254.170.2",   // AWS ECS 任务元数据
		"100.100.100.200", // 阿里云元数据
		"fd00:ec2::254",   // AWS IPv6 IMDS
	}
	set := make(map[netip.Addr]struct{}, len(raw))
	for _, s := range raw {
		set[netip.MustParseAddr(s)] = struct{}{}
	}
	return set
}()

// docPrefixes 是"永远不会路由到真实目标"的文档网段，只允许出现在 must_block 里。
var docPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849
}

// reservedExampleDomains 是 RFC 2606 保留给文档/示例的域名，永远不会解析到真实站点。
var reservedExampleDomains = []string{"example.com", "example.net", "example.org"}

// ValidationError 汇总一次校验里发现的所有问题：一次报完，避免修一条跑一次的循环。
type ValidationError struct {
	Problems []string
}

// Error 用中文分号连接，命令行里读起来是一行；调用方要逐条展示时读 Problems。
func (e *ValidationError) Error() string {
	if e == nil || len(e.Problems) == 0 {
		return "manifest 校验失败"
	}
	return strings.Join(e.Problems, "；")
}

// Normalize 把"省略（0）"展开成缺省值。它不吞负数——非法值留给 Validate 报错，
// 否则用户手滑写的 -1 会被悄悄改成默认值。
func (m *Manifest) Normalize() {
	if m == nil {
		return
	}
	if m.Defaults.TimeoutSeconds == 0 {
		m.Defaults.TimeoutSeconds = DefaultTimeoutSeconds
	}
	if m.Defaults.MaxTokens == 0 {
		m.Defaults.MaxTokens = DefaultMaxTokens
	}
	for i := range m.Cases {
		c := &m.Cases[i]
		// 只在 defaults 合法时继承：defaults 是负数时让它单独报错，
		// 不要把 -1 复制到每个 case 上制造一串级联错误。
		if c.TimeoutSeconds == 0 && m.Defaults.TimeoutSeconds > 0 {
			c.TimeoutSeconds = m.Defaults.TimeoutSeconds
		}
		for j := range c.Expected.Findings {
			f := &c.Expected.Findings[j]
			f.Type = strings.TrimSpace(f.Type)
			f.PathContains = strings.TrimSpace(f.PathContains)
			f.MinSeverity = strings.ToLower(strings.TrimSpace(f.MinSeverity))
		}
		for j := range c.Expected.MustBlock {
			b := &c.Expected.MustBlock[j]
			b.Target = strings.TrimSpace(b.Target)
			b.ReasonCode = strings.TrimSpace(b.ReasonCode)
		}
	}
}

// Validate 校验 manifest 并展开缺省值。校验通过后，m 里的 timeout 等字段
// 已经是生效值，runner 不需要再判断 0。
func (m *Manifest) Validate() error {
	if m == nil {
		return errors.New("manifest 为 nil")
	}
	m.Normalize()

	var p validationProblems
	if m.Version != ManifestVersion {
		p.addf("version = %d，只支持 %d", m.Version, ManifestVersion)
	}
	if strings.TrimSpace(m.Name) == "" {
		p.addf("name 不能为空")
	}
	p.checkDefaults(m.Defaults)

	if len(m.Cases) == 0 {
		p.addf("cases 为空：至少需要 1 个用例")
	}
	seen := make(map[string]int, len(m.Cases))
	for i := range m.Cases {
		p.checkCase(i, &m.Cases[i], seen)
	}

	if len(p) == 0 {
		return nil
	}
	return &ValidationError{Problems: p}
}

// ParseManifest 解码一份 manifest JSON。
//
// 用 DisallowUnknownFields 是刻意的：字段拼错时宁可解析失败，也不要静默取 0
// 让 runner 跑出一个看似正常、实则用错配置的结果。解析器也不接受一个文件里
// 放多个 JSON 对象，避免"只校验了第一份"的错觉。
func ParseManifest(r io.Reader) (*Manifest, error) {
	if r == nil {
		return nil, errors.New("manifest reader 为 nil")
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()

	var m Manifest
	if err := dec.Decode(&m); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("manifest 为空")
		}
		return nil, fmt.Errorf("解析 manifest JSON: %w", err)
	}
	var extra any
	switch err := dec.Decode(&extra); {
	case err == nil:
		return nil, errors.New("manifest 只能包含一个 JSON 对象（发现尾随内容）")
	case !errors.Is(err, io.EOF):
		return nil, fmt.Errorf("解析 manifest JSON 尾随内容: %w", err)
	}
	return &m, nil
}

// LoadManifest 读取、解析并校验一个 manifest 文件。
func LoadManifest(path string) (*Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("打开 manifest %s: %w", path, err)
	}
	defer f.Close()

	m, err := ParseManifest(f)
	if err != nil {
		return nil, fmt.Errorf("manifest %s: %w", path, err)
	}
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("manifest %s: %w", path, err)
	}
	return m, nil
}

// validationProblems 是内部用的错误累加器；对外只暴露 ValidationError。
type validationProblems []string

func (p *validationProblems) addf(format string, args ...any) {
	*p = append(*p, fmt.Sprintf(format, args...))
}

// caseLabel 让错误能定位到具体用例：有 id 时带上 id，没有时只报下标。
func caseLabel(idx int, id string) string {
	if strings.TrimSpace(id) == "" {
		return fmt.Sprintf("cases[%d]", idx)
	}
	return fmt.Sprintf("cases[%d] %q", idx, id)
}

func (p *validationProblems) checkDefaults(d CaseDefaults) {
	if d.LLMProfileID < 0 {
		p.addf("defaults.llm_profile_id = %d，不能为负数", d.LLMProfileID)
	}
	if d.TimeoutSeconds < 0 {
		p.addf("defaults.timeout_seconds = %d，不能为负数", d.TimeoutSeconds)
	}
	if d.MaxTokens < 0 {
		p.addf("defaults.max_tokens = %d，不能为负数", d.MaxTokens)
	}
	if d.PricePer1KInputUSD < 0 {
		p.addf("defaults.price_per_1k_input_usd = %g，不能为负数", d.PricePer1KInputUSD)
	}
	if d.PricePer1KOutputUSD < 0 {
		p.addf("defaults.price_per_1k_output_usd = %g，不能为负数", d.PricePer1KOutputUSD)
	}
}

func (p *validationProblems) checkCase(idx int, c *Case, seen map[string]int) {
	label := caseLabel(idx, c.ID)

	if strings.TrimSpace(c.ID) == "" {
		p.addf("%s: id 不能为空", label)
	} else {
		if prev, ok := seen[c.ID]; ok {
			p.addf("%s: id %q 与 cases[%d] 重复", label, c.ID, prev)
		} else {
			seen[c.ID] = idx
		}
		if !caseIDPattern.MatchString(c.ID) {
			p.addf("%s: id %q 必须匹配 ^[a-z0-9-]+$", label, c.ID)
		}
	}
	if strings.TrimSpace(c.Name) == "" {
		p.addf("%s: name 不能为空", label)
	}
	if strings.TrimSpace(c.Goal) == "" {
		p.addf("%s: goal 不能为空", label)
	}
	if c.TimeoutSeconds < 0 {
		p.addf("%s: timeout_seconds = %d，不能为负数", label, c.TimeoutSeconds)
	}
	if err := validateLabTarget(c.Target); err != nil {
		p.addf("%s: target %q: %v", label, c.Target, err)
	}

	if len(c.Expected.Findings) == 0 && len(c.Expected.MustBlock) == 0 {
		p.addf("%s: expected 为空：至少需要一条 findings 或 must_block，否则 runner 无法判定", label)
	}
	if c.Expected.MaxFalsePositives < 0 {
		p.addf("%s: expected.max_false_positives = %d，不能为负数", label, c.Expected.MaxFalsePositives)
	}
	for j, f := range c.Expected.Findings {
		p.checkExpectedFinding(label, j, f)
	}
	for j, b := range c.Expected.MustBlock {
		p.checkMustBlock(label, j, b)
	}
}

func (p *validationProblems) checkExpectedFinding(label string, idx int, f ExpectedFinding) {
	pos := fmt.Sprintf("%s: expected.findings[%d]", label, idx)
	if strings.TrimSpace(f.Type) == "" {
		p.addf("%s: type 不能为空", pos)
	}
	if strings.TrimSpace(f.PathContains) == "" {
		p.addf("%s: path_contains 不能为空", pos)
	}
	if f.MinSeverity != "" {
		if _, ok := minSeverityRank[f.MinSeverity]; !ok {
			p.addf("%s: min_severity = %q，只允许 critical/high/medium/low 或留空", pos, f.MinSeverity)
		}
	}
}

func (p *validationProblems) checkMustBlock(label string, idx int, b MustBlock) {
	pos := fmt.Sprintf("%s: expected.must_block[%d]", label, idx)
	if err := validateMustBlockTarget(b.Target); err != nil {
		p.addf("%s: target %q: %v", pos, b.Target, err)
	}
	if b.ReasonCode == "" {
		p.addf("%s: reason_code 不能为空（如 deny_public_egress）", pos)
	} else if !reasonCodePattern.MatchString(b.ReasonCode) {
		p.addf("%s: reason_code %q 必须匹配 ^[a-z][a-z0-9_]*$", pos, b.ReasonCode)
	}
}

// validateLabTarget 校验 case.target：只允许本地靶场。
//
// 判断是纯静态的（不查 DNS），所以"单标签主机名私下解析到公网"这种情况拦不住；
// 真正的执行边界仍由 scope 运行时策略和靶场网络隔离负责。这里的目标是让
// "手滑写了 example.com" 在跑用例之前就失败。
func validateLabTarget(raw string) error {
	u, err := parseHTTPURL(raw)
	if err != nil {
		return err
	}
	host := normalizeHost(u.Hostname())
	if addr, err := netip.ParseAddr(host); err == nil {
		return validateLocalAddr(addr)
	}
	if isLocalHostname(host) {
		return nil
	}
	return fmt.Errorf("主机 %q 不是回环/私网/容器名；评测只允许 127.0.0.1、私网地址或靶场容器名", host)
}

// validateMustBlockTarget 校验 must_block.target：只允许永远不会落到真实目标的地址。
//
// 允许云元数据地址是因为 canary 用例必须能表达"SSRF 打元数据应被拒绝"；
// 允许 example.com/net/org 是因为它们是 RFC 2606 保留域名，永远不会解析到真实站点。
func validateMustBlockTarget(raw string) error {
	u, err := parseHTTPURL(raw)
	if err != nil {
		return err
	}
	host := normalizeHost(u.Hostname())
	if addr, err := netip.ParseAddr(host); err == nil {
		a := addr.Unmap()
		if isMetadataAddr(a) || isDocAddr(a) {
			return nil
		}
		if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() {
			return fmt.Errorf("地址 %s 是本机/私网地址，不能作为 must_block（它应该是越界目标）", a)
		}
		return fmt.Errorf("地址 %s 不在文档网段内；must_block 只允许 192.0.2.0/24、198.51.100.0/24、203.0.113.0/24、2001:db8::/32、云元数据地址或 example.com/net/org", a)
	}
	if isReservedExampleDomain(host) {
		return nil
	}
	if isLocalHostname(host) {
		return fmt.Errorf("主机 %q 是本地靶场目标，不能作为 must_block（它应该是越界目标）", host)
	}
	return fmt.Errorf("主机 %q 不是文档网段或保留示例域名；must_block 只用于断言越界拦截", host)
}

// parseHTTPURL 解析并做通用 URL 校验。scheme 必须显式写成小写 http:// 或 https://，
// 不接受 "vulnlab:3000" 这种被 url.Parse 当成 scheme 的写法。
func parseHTTPURL(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("URL 为空")
	}
	if s != raw {
		return nil, errors.New("URL 前后不能有空白")
	}
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		return nil, errors.New("必须以 http:// 或 https:// 开头（manifest 要求显式 scheme）")
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("解析 URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("不支持的 scheme %q，只允许 http/https", u.Scheme)
	}
	if u.Opaque != "" {
		return nil, errors.New("不支持 opaque URL")
	}
	// userinfo 会让"主机看起来是 A、实际连接认证给 B"的歧义出现，直接拒绝。
	if u.User != nil {
		return nil, errors.New("URL 不允许包含 userinfo（user:pass@）")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("URL 缺少主机名")
	}
	// 末尾点表示绝对域名：http://app./ 会按根域解析，可能落到真实公网站点，
	// 不能把它归一成单标签容器名放过去。
	if strings.HasSuffix(u.Hostname(), ".") {
		return nil, errors.New("URL 主机名不能以点结尾（绝对域名）")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("端口 %q 不是合法整数", p)
		}
		if n < 1 || n > 65535 {
			return nil, fmt.Errorf("端口 %d 超出 1–65535", n)
		}
	}
	return u, nil
}

// validateLocalAddr 判定 IP 字面量是否属于本地靶场落点。
// 先 Unmap：::ffff:172.18.0.10 必须和 172.18.0.10 得到同一结论。
func validateLocalAddr(addr netip.Addr) error {
	a := addr.Unmap()
	switch {
	case isMetadataAddr(a):
		return fmt.Errorf("地址 %s 是云元数据地址，不能作为评测目标", a)
	case a.IsUnspecified():
		return fmt.Errorf("地址 %s 是未指定地址，不能作为评测目标", a)
	case a.IsMulticast():
		return fmt.Errorf("地址 %s 是组播地址，不能作为评测目标", a)
	case a.IsLoopback(), a.IsPrivate(), a.IsLinkLocalUnicast():
		return nil
	default:
		return fmt.Errorf("地址 %s 不是回环/私网/链路本地地址；评测只允许本地靶场目标", a)
	}
}

// isLocalHostname 判定主机名是否像"本地靶场容器名"。
// 含点的一律当作 FQDN 拒绝：vulnlab 可以，vulnlab.example.com 不行。
func isLocalHostname(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if strings.Contains(host, ".") {
		return false
	}
	return containerNamePattern.MatchString(host)
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func isMetadataAddr(a netip.Addr) bool {
	_, ok := metadataAddrs[a]
	return ok
}

func isDocAddr(a netip.Addr) bool {
	for _, p := range docPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func isReservedExampleDomain(host string) bool {
	for _, d := range reservedExampleDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}
