package scope

// Mode 是策略的生效模式，决定"没有规则命中时"的默认行为。
// 取值只允许 ModeOff、ModeLab、ModeAuthorized；缺省是 ModeOff，
// 这样漏写 mode 的策略文件不会意外开启拦截。
type Mode string

const (
	// ModeOff 关闭判定：除云元数据地址之外一律放行。
	ModeOff Mode = "off"
	// ModeLab 只放行解析到私网/回环/链路本地地址的目标；
	// 公网目标与未解析目标默认拒绝。
	ModeLab Mode = "lab"
	// ModeAuthorized 默认拒绝，只有显式 allow 规则命中的目标才放行。
	ModeAuthorized Mode = "authorized"
)

// Rule 是一条范围规则。Type 决定 Value 的解析方式，不做自动猜测：
// 同一个 192.0.2.1 写成 ip 还是 domain，由策略作者明确指定。
type Rule struct {
	// Type 是规则类型，只允许 "cidr"、"ip"、"domain"、"port"。
	// port 只允许出现在 deny：规则之间是扁平 OR，
	// allow 里一条 port 等于放行任意主机的该端口。
	Type string `json:"type"`
	// Value 是规则值，语法由 Type 决定：CIDR、单个 IP、
	// 域名（精确或 *. 通配）、单端口或闭区间端口。
	Value string `json:"value"`
	// Note 是给人看的备注，原样进审计，不参与匹配。
	// 注释混进 Value 会让规则静默失效，所以单独留字段。
	Note string `json:"note"`
}

// Budget 承载执行层的限流参数。本包只保存字段、不做计数：
// 计数一旦放在这里，同一策略在重启或多实例下就会给出不同答案。
type Budget struct {
	// MaxRequestsPerTarget 是单个目标允许的最大请求数，单位：次；0 表示不限制。
	MaxRequestsPerTarget int `json:"max_requests_per_target"`
	// MaxConcurrentPerTarget 是单个目标允许的最大并发数，单位：个；0 表示不限制。
	MaxConcurrentPerTarget int `json:"max_concurrent_per_target"`
	// MaxDurationSeconds 是单个目标允许的最长执行时间，单位：秒；0 表示不限制。
	MaxDurationSeconds int `json:"max_duration_seconds"`
}

// Window 是策略的生效时间窗口，闭区间 [Start, End]，两端都包含。
// 用 RFC3339 字符串而不是 time.Time，是为了策略文件可直接手改、序列化稳定。
type Window struct {
	// Start 是窗口起点，RFC3339 字符串。
	Start string `json:"start"`
	// End 是窗口终点，RFC3339 字符串，必须晚于 Start。
	End string `json:"end"`
}

// Policy 是一份完整的授权范围策略。加载与校验见 ParsePolicy/LoadPolicy/Validate，
// 本文件只定义字段与语义，不含任何判定逻辑。
type Policy struct {
	// Version 是策略格式版本，最小为 1；缺省视为 1，由加载器回填。
	Version int `json:"version"`
	// Mode 是生效模式；缺省视为 ModeOff。
	Mode Mode `json:"mode"`
	// Allow 是放行规则，最多 256 条；任一命中即放行。
	Allow []Rule `json:"allow"`
	// Deny 是拒绝规则，最多 256 条；优先级高于 Allow。
	Deny []Rule `json:"deny"`
	// Budget 只承载限流参数，本包不消费。
	Budget Budget `json:"budget"`
	// Window 为 nil 表示不限制生效时间。
	Window *Window `json:"window"`
}
