package scope

import (
	"sync/atomic"
	"time"
)

// offPolicy 是"没有策略"时的兜底快照。它必须是不可变的、进程内共享的：
// 每次 NewRuntime(nil)/SetPolicy(nil) 都换到同一个指针，digest 才会稳定，
// 也不会因为某个调用方改了返回值而污染其他任务。
//
// Version 写 1：空策略也应是一份合法策略（Validate 要求 version>=1），
// 这样 Policy() 的返回值可以直接交给未来的 API/UI 校验，不会被当成坏策略。
// EvaluateAt 不读 Version，因此 off 的判定行为与基线的 nil Policy 完全一致。
var offPolicy = &Policy{Version: 1, Mode: ModeOff}

// Runtime 把"当前策略版本"与"审计出口"配对持有，供 guard / traffic / HTTP
// 等接入层共享同一个实例（见 docs/scope-design.md §9）。
//
// 为什么是共享指针而不是每个任务各持一份：策略是全局热更新的。任务创建与
// "遍历已有任务"之间没有同步，遍历推送快照必然漏掉遍历期间新建的任务，
// 那些任务会永久持有旧策略。共享一个 Runtime 后，热更新只是 SetPolicy
// 原子换指针，所有持有者下一次 Evaluate 自动看到新版本，不需要遍历、不需要推送。
//
// 本层的能力边界（docs/scope-design.md §1 非目标）：不做 DNS 解析、不发请求、
// 不跟重定向、不计数、不访问数据库。Target.IPs 由接入层解析后填入，各层自己
// 负责解析的超时与缓存——把解析放进这里会让单测必须联网，也会让"判定时解析、
// 连接时再解析"的不一致无法解释。
//
// 语义红线：接入层短路判定只看 runtime == nil（未接入），写审计只看
// Recorder() == nil（未注入）。**绝不能写成"mode == off 就跳过判定"**：
// off 仍会拒绝云元数据地址与非法目标（§2/§4），跳过等于把这条保护关掉。
// 单次判定约 1–2µs（§8），工具调用路径不需要 mode 快捷路径。
type Runtime struct {
	// p 是当前策略快照；它的内部指针永不为 nil（nil 一律落成 offPolicy）。
	// 用 atomic.Pointer 而不是 mutex：请求路径只读，热更新只写，读侧不加锁。
	p atomic.Pointer[Policy]
	// rec 是共享审计出口；允许为 nil（骨架阶段或只做判定不做审计的场景）。
	// nil 只影响"要不要写审计"，不影响"要不要判定"。
	rec *Recorder
}

// NewRuntime 创建运行时容器。p 为 nil 时用 off 策略兜底（未配置策略的兼容
// 语义，§2）；内部指针永不为 nil，接入层因此可以放心地直接判而不必每处判空。
// rec 允许为 nil，表示这个 Runtime 暂不落审计。
func NewRuntime(p *Policy, rec *Recorder) *Runtime {
	rt := &Runtime{rec: rec}
	rt.p.Store(policyOrOff(p))
	return rt
}

// Policy 返回当前策略快照。返回值只读：调用方不得修改它（含 Allow/Deny 切片），
// 否则会与热更新、其他任务共享的同一份策略互相踩踏。
//
// 需要"结论"和"当时是哪一版策略"时不要用本方法分别取两次，改用 Evaluate：
// 两次读取之间可能发生热更新，审计会记错版本（§7）。
func (r *Runtime) Policy() *Policy {
	return r.policySnapshot()
}

// SetPolicy 原子替换当前策略。nil 入参同样兜底成 off，不会把 nil 存进指针
// （否则接入层每次读取都要判空，且"策略缺失"与"策略为 off"会被混为一谈）。
//
// 调用方在 SetPolicy 之后不得再修改 p 及其切片：Runtime 持有的是同一个指针，
// 想改策略就构造新对象再 SetPolicy 一次。热更新不需要遍历任务、不需要推送。
func (r *Runtime) SetPolicy(p *Policy) {
	if r == nil {
		return
	}
	r.p.Store(policyOrOff(p))
}

// Evaluate 用 now 判定目标，返回 (结论, 本次快照的 digest)。
//
// 返回 digest 是调用契约的一部分，不是便利方法：调用方写审计时必须用**同一个**
// digest（Entry.PolicyDigest）。禁止 Evaluate 之后另调 Policy().Digest()——
// 两次读取之间可能插入一次热更新，审计就会把一次拒绝记成另一版策略下的结论。
//
// 本方法不写审计（写不写、写在哪一层由接入层决定）、不做 DNS、不做计数。
// 关于 mode == off：这里仍然完整走判定（off 只跳过时间窗口与 deny 规则求值），
// 接入层不得在调用前按 off 短路。
func (r *Runtime) Evaluate(t Target, now time.Time) (Decision, string) {
	p := r.policySnapshot()
	digest := p.Digest()
	return p.EvaluateAt(t, now), digest
}

// Recorder 返回共享审计出口，可能为 nil。nil 只表示"不写审计"，不表示"不判定"。
func (r *Runtime) Recorder() *Recorder {
	if r == nil {
		return nil
	}
	return r.rec
}

// Digest 返回当前策略快照的 digest（热更新判重与审计用）。
// 需要与某次判定配对时请用 Evaluate 的第二个返回值，而不是本方法。
func (r *Runtime) Digest() string {
	return r.policySnapshot().Digest()
}

// policySnapshot 取一次原子快照并保证非 nil。nil Runtime（未接入）与
// 零值 Runtime（指针尚未 Store）都按 off 处理，避免调用方 panic。
func (r *Runtime) policySnapshot() *Policy {
	if r == nil {
		return offPolicy
	}
	return policyOrOff(r.p.Load())
}

// policyOrOff 把 nil 策略统一落成共享的 off 快照。
func policyOrOff(p *Policy) *Policy {
	if p == nil {
		return offPolicy
	}
	return p
}
