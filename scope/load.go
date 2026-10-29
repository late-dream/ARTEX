package scope

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// maxRulesPerList 是 allow/deny 各自的规则条数上限（文档 §2：各 ≤256）。
// 设上限的理由：匹配是线性扫描，规则堆到几百条说明范围本身切得太碎，
// 应该改用更粗的 CIDR 或根域名，而不是继续堆单条规则。
const maxRulesPerList = 256

// ParsePolicy 解析一份策略 JSON，并完成归一与校验。
//
// 解码开启 DisallowUnknownFields：字段拼错会让策略静默失效，而"加载时直接
// 报错"是唯一能让人立刻发现的办法。归一在校验之前执行，因此手写的大小写
// 与首尾空格不会变成校验错误，缺省的 version/mode 也会被回填——调用方之后
// 序列化写回的就是归一后的值。
func ParsePolicy(data []byte) (*Policy, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("策略 JSON 为空")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var p *Policy
	if err := dec.Decode(&p); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("策略 JSON 为空")
		}
		return nil, fmt.Errorf("解析策略 JSON: %w", err)
	}
	if p == nil {
		// 直接 Decode 成 *Policy 才能区分 JSON null：null 会得到 nil，
		// 否则会被当成一份"全缺省"的空策略静默接受。
		return nil, fmt.Errorf("解析策略 JSON: 内容为 null，不是策略对象")
	}

	// 只允许一个 JSON 值。文件被拼接或写到一半时，后面的垃圾不能被忽略。
	// 区分"后面还有一个合法 JSON 值"与"尾随非法内容"：前者多半是拼接了多份
	// 策略，后者多半是写入被截断/写坏——错误信息不同，排障才能一眼定位。
	var extra json.RawMessage
	switch err := dec.Decode(&extra); {
	case err == io.EOF:
		// 正常：整个文件只有一个 JSON 值，已读完。
	case err == nil:
		return nil, fmt.Errorf("解析策略 JSON: 第一个 JSON 值之后还有多余内容")
	default:
		return nil, fmt.Errorf("解析策略 JSON: 第一个 JSON 值之后还有非法内容: %w", err)
	}

	// 显式写 version:0 与"没写 version"在解码后都是 0。缺省要回填 1，
	// 但显式 0 违反"version 必须 >= 1"，所以额外做一次存在性检测，
	// 避免把写错的版本号静默当成缺省。
	var presence struct {
		Version *int `json:"version"`
	}
	if err := json.Unmarshal(data, &presence); err == nil && presence.Version != nil && *presence.Version < 1 {
		return nil, fmt.Errorf("校验策略: version: 必须 >= 1（当前 %d，显式写 0 或负数不会被当作缺省回填）", *presence.Version)
	}

	p.Normalize()
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("校验策略: %w", err)
	}
	return p, nil
}

// LoadPolicy 从文件读取并解析策略。所有错误都带路径：
// 否则调用方只能看到"策略非法"，还得自己猜是哪个文件。
func LoadPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取策略文件 %s: %w", path, err)
	}
	p, err := ParsePolicy(data)
	if err != nil {
		return nil, fmt.Errorf("加载策略文件 %s: %w", path, err)
	}
	return p, nil
}

// Validate 校验策略的结构与语义。错误信息带字段定位（如 allow[2].type），
// 因为策略由人手写，报错必须能直接指到出错的字段。
//
// 校验不修改策略：缺省值回填由 Normalize 负责，Validate 只看"当前值是否合法"。
func (p *Policy) Validate() error {
	if p == nil {
		return fmt.Errorf("策略为空")
	}
	if _, ok := normalizeMode(p.Mode); !ok {
		return fmt.Errorf("mode: 未知模式 %q（只允许 off/lab/authorized）", string(p.Mode))
	}
	if p.Version < 1 {
		return fmt.Errorf("version: 必须 >= 1（当前 %d）；缺省策略可在解析时自动回填为 1", p.Version)
	}
	if len(p.Allow) > maxRulesPerList {
		return fmt.Errorf("allow: 规则数 %d 超过上限 %d", len(p.Allow), maxRulesPerList)
	}
	if len(p.Deny) > maxRulesPerList {
		return fmt.Errorf("deny: 规则数 %d 超过上限 %d", len(p.Deny), maxRulesPerList)
	}

	for i, r := range p.Allow {
		// allow 里的 port 规则等于"放行任意主机的该端口"（规则是扁平 OR），
		// 与"缩小范围"的直觉相反，所以直接拒绝，让作者把它放进 deny。
		if strings.EqualFold(strings.TrimSpace(r.Type), "port") {
			return fmt.Errorf("allow[%d].type: allow 不允许 port 规则（扁平 OR 下等于放行任意主机的该端口），请把它放进 deny", i)
		}
		if _, err := compileRule(r); err != nil {
			return fmt.Errorf("allow[%d]: %w", i, err)
		}
	}
	for i, r := range p.Deny {
		if _, err := compileRule(r); err != nil {
			return fmt.Errorf("deny[%d]: %w", i, err)
		}
	}

	if p.Window != nil {
		start, err := time.Parse(time.RFC3339, strings.TrimSpace(p.Window.Start))
		if err != nil {
			return fmt.Errorf("window.start: 不是合法的 RFC3339 时间 %q: %w", p.Window.Start, err)
		}
		end, err := time.Parse(time.RFC3339, strings.TrimSpace(p.Window.End))
		if err != nil {
			return fmt.Errorf("window.end: 不是合法的 RFC3339 时间 %q: %w", p.Window.End, err)
		}
		if !start.Before(end) {
			return fmt.Errorf("window: start 必须早于 end（start=%s end=%s）", p.Window.Start, p.Window.End)
		}
	}

	if p.Budget.MaxRequestsPerTarget < 0 {
		return fmt.Errorf("budget.max_requests_per_target: 不能为负（当前 %d）", p.Budget.MaxRequestsPerTarget)
	}
	if p.Budget.MaxConcurrentPerTarget < 0 {
		return fmt.Errorf("budget.max_concurrent_per_target: 不能为负（当前 %d）", p.Budget.MaxConcurrentPerTarget)
	}
	if p.Budget.MaxDurationSeconds < 0 {
		return fmt.Errorf("budget.max_duration_seconds: 不能为负（当前 %d）", p.Budget.MaxDurationSeconds)
	}
	return nil
}

// Normalize 把策略归一成可比较、可序列化的形态，并返回是否发生了修改
// （热更新靠这个布尔值与 Digest 判断"要不要推送新策略"）。
//
// 只做无损归一：
//   - version 缺省（0）回填为 1、mode 缺省回填为 off（文档 §2 的缺省值）；
//   - mode 去首尾空格并转小写；
//   - 规则 type 去首尾空格并转小写（type 是枚举，大小写不构成语义差异）；
//   - 规则 value 去首尾空格；domain 规则转小写（小写是域名语义的一部分）；
//   - 同一列表内相同（归一后）type+value 的规则只保留第一条。
//
// 不做有损或猜测性修改：不解析域名、不展开 CIDR、不排序规则——
// 顺序就是匹配与解释顺序，排序会让审计里"命中哪条规则"发生变化。
func (p *Policy) Normalize() bool {
	if p == nil {
		return false
	}
	changed := false

	if p.Version == 0 {
		p.Version = 1
		changed = true
	}

	mode := strings.ToLower(strings.TrimSpace(string(p.Mode)))
	if mode == "" {
		mode = string(ModeOff)
	}
	if string(p.Mode) != mode {
		p.Mode = Mode(mode)
		changed = true
	}

	p.Allow, changed = normalizeRules(p.Allow, changed)
	p.Deny, changed = normalizeRules(p.Deny, changed)
	return changed
}

// normalizeRules 归一一个规则列表并去重；changed 在入参基础上累积。
//
// type 与 value 都是"归一后才可比较"的字段：type 小写、value 去空格（domain 再
// 小写），去重 key 用归一后的 (type, value)。若不先归一 type，"IP" 与 "ip"
// 会被当成两条不同规则，Validate 之后还会得到两个不同 Digest——同一份语义的
// 策略在热更新时被误判为发生变化。
func normalizeRules(rules []Rule, changed bool) ([]Rule, bool) {
	if len(rules) == 0 {
		return rules, changed
	}
	seen := make(map[string]struct{}, len(rules))
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		typeKey := strings.ToLower(strings.TrimSpace(r.Type))
		value := strings.TrimSpace(r.Value)
		if typeKey == "domain" {
			value = strings.ToLower(value)
		}
		key := typeKey + "\x00" + value
		if _, dup := seen[key]; dup {
			// 去重保留第一条：作者写的顺序就是优先级，后面的重复项没有新信息。
			changed = true
			continue
		}
		seen[key] = struct{}{}
		normalized := Rule{Type: typeKey, Value: value, Note: r.Note}
		if normalized != r {
			changed = true
		}
		out = append(out, normalized)
	}
	return out, changed
}
