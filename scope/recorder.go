package scope

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// 审计分层：一次决策发生在哪一层。写进 Entry.Layer，
// 用来定位"看似被拦、其实请求已经发出去了"的漏检路径。
const (
	// LayerGuard 是工具审批层（PreToolUse 等钩子）。
	LayerGuard = "guard"
	// LayerProxy 是记录型 MITM 代理层。
	LayerProxy = "proxy"
	// LayerHTTP 是 HTTP 工具直连（拨号前/拨号时校验）。
	LayerHTTP = "http"
	// LayerPreflight 是只做预检、不实际发请求的调用。
	LayerPreflight = "preflight"
)

// 审计记录里 decision 字段的取值。用常量而不是裸字符串，
// 避免调用方把 "deny" 写成 "blocked"，让 Stats 与指标静默失真。
const (
	DecisionAllow = "allow"
	DecisionDeny  = "deny"
)

// defaultRecorderCapacity 是环形缓冲的默认容量（文档 §7：默认 2000）。
const defaultRecorderCapacity = 2000

// Entry 是一条决策审计记录（docs/scope-design.md §7）。
// 这些字段合起来足以复原一次判定：何时、谁、在哪层、对什么、
// 依据哪条、当时按哪一版策略判的。
type Entry struct {
	// TS 是判定时刻；Append 时零值补 time.Now()，非零统一转成 UTC。
	TS time.Time `json:"ts"`
	// TaskID 是任务 ID；非任务上下文（如预检）留空。
	TaskID string `json:"task_id"`
	// Agent 是发起调用的 agent 名；取不到时留空。
	Agent string `json:"agent"`
	// Layer 是判定发生的层，取值见 Layer* 常量。
	Layer string `json:"layer"`
	// Tool 是工具名（如 Bash、WebFetch）。
	Tool string `json:"tool"`
	// Method 是 HTTP 方法；非 HTTP 场景留空。
	Method string `json:"method"`
	// Target 是被判定的目标（原始 URL 或 host:port）。
	// Append 落盘/入环前会剥掉 http(s) URL 的 userinfo、query 与 fragment，
	// 避免把凭据写进审计。
	Target string `json:"target"`
	// Decision 是结论，取值 DecisionAllow / DecisionDeny。
	Decision string `json:"decision"`
	// Code 是 scope 错误码（§6），机器可读。
	Code string `json:"code"`
	// Reason 是中文理由，含模式、命中分支与解析到的 IP。
	Reason string `json:"reason"`
	// PolicyDigest 是判定时策略的 Digest，回答"当时按哪一版判的"。
	PolicyDigest string `json:"policy_digest"`
}

// Recorder 是并发安全的审计记录器：内存环形缓冲 + 可选 JSONL 落盘。
//
// 性能约定：Append 持锁做一次 JSON 序列化与一次 Write，**不做 fsync、不重试**，
// 正常路径微秒级；极端慢 I/O 下会短暂阻塞调用方，审计可用性优先。
// 写盘失败只记录 LastError，不丢弃内存里的记录。
//
// 落盘是"尽力而为"：进程崩溃可能丢最后几行未刷盘的页缓存；需要强持久化
// 时由运维侧定期读文件/做快照，而不是让每次工具调用都等磁盘。
type Recorder struct {
	mu       sync.Mutex
	capacity int
	buf      []Entry // 未满时按时间顺序；到达容量后 pos 指向最旧的一条
	pos      int
	allow    int
	deny     int
	file     *os.File
	path     string
	lastErr  error
	closed   bool
}

// NewRecorder 创建记录器。jsonlPath 为空时只保留内存；
// 否则会创建父目录（0755）并以追加模式打开文件（0600：审计可能含目标信息，
// 只给属主读写）。capacity <= 0 时使用默认容量 2000。
func NewRecorder(jsonlPath string, capacity int) (*Recorder, error) {
	if capacity <= 0 {
		capacity = defaultRecorderCapacity
	}
	r := &Recorder{capacity: capacity}
	if jsonlPath == "" {
		return r, nil
	}
	dir := filepath.Dir(jsonlPath)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("创建审计目录 %s: %w", dir, err)
		}
	}
	file, err := os.OpenFile(jsonlPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("打开审计文件 %s: %w", jsonlPath, err)
	}
	r.file, r.path = file, jsonlPath
	return r, nil
}

// Append 追加一条审计。TS 为零值时补当前时间并统一转 UTC；
// http(s) 目标的 userinfo/query/fragment 会在落盘/入环前剥掉。
//
// Close 之后再 Append 是**静默丢弃**（不 panic、不改 LastError）：
// 关停流程里迟到的调用不应把进程搞崩，也不该让审计看起来"还在写"。
func (r *Recorder) Append(e Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}

	if e.TS.IsZero() {
		e.TS = time.Now()
	}
	e.TS = e.TS.UTC()
	e.Target = sanitizeTarget(e.Target)

	if r.file != nil {
		line, err := json.Marshal(e)
		if err != nil {
			// Entry 只含可序列化字段，正常不可达；仍然记录而不是 panic。
			r.lastErr = fmt.Errorf("序列化审计记录: %w", err)
		} else {
			line = append(line, '\n')
			if _, err := r.file.Write(line); err != nil {
				r.lastErr = fmt.Errorf("写入审计文件 %s: %w", r.path, err)
			}
		}
	}

	r.pushLocked(e)
	switch e.Decision {
	case DecisionAllow:
		r.allow++
	case DecisionDeny:
		r.deny++
	}
}

// pushLocked 把记录放进环形缓冲；调用方必须持有 r.mu。
func (r *Recorder) pushLocked(e Entry) {
	if len(r.buf) < r.capacity {
		r.buf = append(r.buf, e)
		return
	}
	r.buf[r.pos] = e
	r.pos++
	if r.pos == r.capacity {
		r.pos = 0
	}
}

// Recent 返回最近 n 条记录，最新在前；n <= 0 或超过已有条数时返回全部。
// 返回的是副本，调用方改它不会影响记录器。
func (r *Recorder) Recent(n int) []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()

	size := len(r.buf)
	if n <= 0 || n > size {
		n = size
	}
	out := make([]Entry, 0, n)

	if len(r.buf) < r.capacity {
		// 还没绕回：缓冲本身就是时间顺序，倒着取即可。
		for i := size - 1; i >= 0 && len(out) < n; i-- {
			out = append(out, r.buf[i])
		}
		return out
	}
	// 已绕回：pos 指向最旧，pos-1 才是最新。
	for i := 0; i < n; i++ {
		idx := r.pos - 1 - i
		if idx < 0 {
			idx += r.capacity
		}
		out = append(out, r.buf[idx])
	}
	return out
}

// Stats 返回累计的 allow/deny 条数。计数是累计值，不随环形缓冲覆盖而减少。
func (r *Recorder) Stats() (allow, deny int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.allow, r.deny
}

// LastError 返回最近一次写盘/序列化失败；没有失败时为 nil。
// 写盘失败不会让 Append 报错，这个方法是唯一能发现"审计没落盘"的入口。
func (r *Recorder) LastError() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastErr
}

// Close 刷新并关闭审计文件，可重复调用。Close 之后 Append 静默丢弃、
// Recent/Stats 仍可读（内存缓冲保留），便于关停后导出最近记录。
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	if r.file == nil {
		return nil
	}
	syncErr := r.file.Sync()
	closeErr := r.file.Close()
	r.file = nil
	if err := errors.Join(syncErr, closeErr); err != nil {
		r.lastErr = fmt.Errorf("关闭审计文件 %s: %w", r.path, err)
		return err
	}
	return nil
}

// sanitizeTarget 清洗要进审计的 target：http(s) URL 剥掉 userinfo、query 与
// fragment（避免凭据进审计）；scheme 大小写不敏感（RFC 3986 规定 scheme 不区分
// 大小写，不能只认小写前缀）。host:port 等非 http(s) 字符串里的 "?" 不属于
// query 分隔符，原样返回。
//
// 解析失败或缺少 Host 时退回"按首个 '?' 或 '#'（取更早者）截断"的尽力而为做法：
// 只保证 query/fragment 不落盘（正常 URL 才完整剥离 userinfo），宁可误伤路径，
// 也不让 query/fragment 里的凭据原样落盘。
func sanitizeTarget(target string) string {
	lower := strings.ToLower(target)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return target
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		cut := len(target)
		if idx := strings.IndexByte(target, '?'); idx >= 0 && idx < cut {
			cut = idx
		}
		if idx := strings.IndexByte(target, '#'); idx >= 0 && idx < cut {
			cut = idx
		}
		return target[:cut]
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}
