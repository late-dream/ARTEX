package eval

// ARTEX HTTP API 客户端，供 runner 使用。
//
// 设计边界：
//   - 只做传输与 DTO 解码，不做评分、漏洞类型匹配、路径匹配或成本计算；
//     这些语义属于 score.go。
//   - 所有请求统一 15s 超时；仅对 5xx 与网络错误重试（最多 2 次，指数退避）。
//   - 密码与 token 不写日志、不进错误文本；错误只带方法、路径、状态码和
//     响应体前 200 字符。
//   - 端点是逐条对照 server/server.go 路由表与 handler 确认的，不是凭记忆。
//
// 已知的 API 事实（实现时已核对）：
//   - POST /api/auth/login 的用户名实际硬编码为 "ARTEX"（server/auth.go）。
//   - 任务控制只有 pause/resume，没有 stop/abort（server/task_control.go）。
//   - GET /api/exploration/findings?task= 返回裸数组，不是分页对象。
//   - GET /api/tasks/{id} 的 tokens 字段在详情接口里未填充（只有列表接口填），
//     所以按任务取用量走 GET /api/llm/records/by-model?task=。
//   - GET /api/tokens/usage 是全局聚合，没有 task 过滤参数。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultBaseURL 是 ARTEX 后端默认监听地址。
	DefaultBaseURL = "http://127.0.0.1:8787"
	// DefaultAdminUser 是服务端硬编码的管理员用户名。
	DefaultAdminUser = "ARTEX"
	// EnvBaseURL / EnvAdminPassword 是 runner 的环境变量兜底。
	EnvBaseURL       = "ARTEX_BASE_URL"
	EnvAdminPassword = "ARTEX_ADMIN_PASSWORD"

	// clientTimeout 是单次 HTTP 请求的上限。重试会重新计时，但最多 2 次。
	clientTimeout = 15 * time.Second
	// apiErrorBodyLimit 是结构化错误里保留的响应体字符数（utf8 rune）。
	apiErrorBodyLimit = 200
	// defaultMaxRetries 是 5xx/网络错误的最大重试次数（总尝试 = 1 + 2）。
	defaultMaxRetries = 2
	// defaultRetryBaseDelay 是第一次重试前的等待；之后按 2 倍指数退避。
	defaultRetryBaseDelay = 250 * time.Millisecond
	// defaultPollInterval 是 WaitTask 的轮询间隔。
	defaultPollInterval = 3 * time.Second
	// defaultReadyInterval 是 WaitReady 的健康检查间隔。
	defaultReadyInterval = 1 * time.Second
	// maxScopeAuditLimit 与 server/scope_api.go 的 scopeAPIAuditMax 保持一致。
	maxScopeAuditLimit = 1000
)

// Client 是 ARTEX API 的客户端。baseURL/token/httpClient 是对外契约；
// 其余未导出字段只用于重新登录与测试时缩短等待。
type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client

	user     string
	password string

	maxRetries     int
	retryBaseDelay time.Duration
	pollInterval   time.Duration
	readyInterval  time.Duration
}

// APIError 是所有非 2xx 响应与网络错误的结构化错误。
// StatusCode=0 表示请求没有拿到 HTTP 响应（连接失败、超时等）。
type APIError struct {
	Method     string
	Path       string // 含 query；不含 Authorization/token
	StatusCode int
	Body       string // 响应体前 200 个字符；网络错误时是错误文本
}

func (e *APIError) Error() string {
	if e == nil {
		return "ARTEX API 错误"
	}
	if e.StatusCode == 0 {
		return fmt.Sprintf("%s %s: %s", e.Method, e.Path, e.Body)
	}
	return fmt.Sprintf("%s %s: HTTP %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
}

// NewClient 校验 baseURL、建立 15s 超时的 http.Client，并立即登录。
// 登录失败时不会返回半可用的 Client。
func NewClient(baseURL, user, pass string) (*Client, error) {
	base, err := normalizeBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(user) == "" {
		return nil, errors.New("ARTEX 用户名不能为空")
	}
	if pass == "" {
		return nil, errors.New("ARTEX 密码不能为空")
	}
	c := &Client{
		baseURL:        base,
		httpClient:     &http.Client{Timeout: clientTimeout},
		user:           user,
		password:       pass,
		maxRetries:     defaultMaxRetries,
		retryBaseDelay: defaultRetryBaseDelay,
		pollInterval:   defaultPollInterval,
		readyInterval:  defaultReadyInterval,
	}
	if err := c.Login(context.Background()); err != nil {
		return nil, fmt.Errorf("登录 ARTEX: %w", err)
	}
	return c, nil
}

// NewClientFromEnv 用 ARTEX_BASE_URL / ARTEX_ADMIN_PASSWORD 构造客户端。
// 密码缺失时明确报错，绝不使用写死的默认密码。
func NewClientFromEnv() (*Client, error) {
	baseURL := strings.TrimSpace(os.Getenv(EnvBaseURL))
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	password := os.Getenv(EnvAdminPassword)
	if strings.TrimSpace(password) == "" {
		return nil, fmt.Errorf("缺少 %s：请通过环境变量提供 ARTEX 管理员密码（不提供默认密码）", EnvAdminPassword)
	}
	return NewClient(baseURL, DefaultAdminUser, password)
}

// normalizeBaseURL 只接受 http/https，且不带 userinfo/query/fragment。
// 保留路径前缀（例如反向代理挂在 /artex），请求路径直接拼接。
func normalizeBaseURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("baseURL 为空")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("解析 baseURL %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("baseURL scheme 必须是 http/https，实际 %q", u.Scheme)
	}
	if u.Host == "" {
		return "", errors.New("baseURL 缺少主机名")
	}
	if u.User != nil {
		return "", errors.New("baseURL 不能包含 userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("baseURL 不能包含 query 或 fragment")
	}
	return strings.TrimRight(s, "/"), nil
}

// Login 调用 POST /api/auth/login 并替换内存里的 token。
func (c *Client) Login(ctx context.Context) error {
	req := struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}{Username: c.user, Password: c.password}
	var resp struct {
		Token string `json:"token"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/auth/login", nil, req, &resp); err != nil {
		return err
	}
	if strings.TrimSpace(resp.Token) == "" {
		return errors.New("登录响应缺少 token")
	}
	c.token = resp.Token
	return nil
}

// HealthStatus 是 GET /api/health 的响应。
type HealthStatus struct {
	OK      bool   `json:"ok"`
	Service string `json:"service"`
	Version string `json:"version"`
}

// Health 调用 GET /api/health。
func (c *Client) Health(ctx context.Context) (HealthStatus, error) {
	var out HealthStatus
	err := c.doJSON(ctx, http.MethodGet, "/api/health", nil, nil, &out)
	return out, err
}

// WaitReady 轮询 /api/health 直到 ok=true；timeout<=0 时只受 ctx 限制。
func (c *Client) WaitReady(ctx context.Context, timeout time.Duration) error {
	waitCtx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		waitCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	for {
		h, err := c.Health(waitCtx)
		if err == nil && h.OK {
			return nil
		}
		if waitCtx.Err() != nil {
			return waitReadyError(timeout, waitCtx.Err())
		}
		if c.readyInterval <= 0 {
			c.readyInterval = defaultReadyInterval
		}
		timer := time.NewTimer(c.readyInterval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return waitReadyError(timeout, waitCtx.Err())
		case <-timer.C:
		}
	}
}

func waitReadyError(timeout time.Duration, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("等待 ARTEX 就绪超时（timeout=%s）: %w", timeout, err)
	}
	return fmt.Errorf("等待 ARTEX 就绪被取消: %w", err)
}

// CreateTaskRequest 对应 POST /api/tasks 的请求体。
// 只覆盖 runner 需要的字段；name/timeout/llm_profile_id 省略时由服务端取默认。
type CreateTaskRequest struct {
	Name        string `json:"name,omitempty"`
	Description string `json:"description"`
	Goal        string `json:"goal"`
	// Targets 只用于服务端的创建前授权范围预检（越界 400）。
	// 它不参与任务执行，也不是 agent 的探索目标——agent 的目标要看 Goal。
	Targets        []string `json:"targets,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	LLMProfileID   *int64   `json:"llm_profile_id,omitempty"`
}

// TokenUsage 是任务级 token 汇总（对应 TaskDTO.tokens）。
type TokenUsage struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
}

// FindingCounts 是 TaskDTO.findings 的严重度分档计数。
type FindingCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// TaskState 是 GET/POST /api/tasks 返回的任务视图（TaskDTO 的客户端子集）。
type TaskState struct {
	ID            string        `json:"id"`
	ExplorationID int64         `json:"exploration_id"`
	Name          string        `json:"name"`
	Description   string        `json:"description"`
	Goal          string        `json:"goal"`
	Status        string        `json:"status"`
	CreatedAt     string        `json:"created_at"`
	CompletedAt   string        `json:"completed_at"`
	CompletedUnix int64         `json:"completed_unix"`
	Paused        bool          `json:"paused"`
	Queued        bool          `json:"queued"`
	Tokens        TokenUsage    `json:"tokens"`
	GoalsTotal    int           `json:"goals_total"`
	GoalsMet      int           `json:"goals_met"`
	InFlight      int           `json:"in_flight"`
	Findings      FindingCounts `json:"findings"`
	LLMProfileID  *int64        `json:"llm_profile_id,omitempty"`
	Warnings      []string      `json:"warnings,omitempty"`
}

// CreateTask 调用 POST /api/tasks，成功（含 201）返回任务状态。
func (c *Client) CreateTask(ctx context.Context, req CreateTaskRequest) (TaskState, error) {
	var out TaskState
	err := c.doJSON(ctx, http.MethodPost, "/api/tasks", nil, req, &out)
	return out, err
}

// GetTask 调用 GET /api/tasks/{id}。
func (c *Client) GetTask(ctx context.Context, id string) (TaskState, error) {
	var out TaskState
	if err := validateTaskID(id); err != nil {
		return out, err
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/tasks/"+url.PathEscape(id), nil, nil, &out)
	return out, err
}

// IsTerminalStatus 判断任务是否已结束。终态集合来自 db.IsTerminal：
// done / failed / timeout。paused、queued、created、running 都不是终态。
func IsTerminalStatus(status string) bool {
	switch status {
	case "done", "failed", "timeout":
		return true
	default:
		return false
	}
}

// WaitTask 轮询 GET /api/tasks/{id} 直到终态，间隔 3s。
//
// timeout 是本次等待的墙钟上限；timeout<=0 时只受 ctx 限制。
// 超时/取消返回最后一次拿到的 TaskState 和可 errors.Is 的明确错误。
func (c *Client) WaitTask(ctx context.Context, id string, timeout time.Duration) (TaskState, error) {
	if err := validateTaskID(id); err != nil {
		return TaskState{}, err
	}
	waitCtx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		waitCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	var last TaskState
	for {
		state, err := c.GetTask(waitCtx, id)
		if err != nil {
			if waitCtx.Err() != nil {
				return last, waitTaskError(id, timeout, last, waitCtx.Err())
			}
			return last, err
		}
		last = state
		if IsTerminalStatus(state.Status) {
			return state, nil
		}

		if c.pollInterval <= 0 {
			c.pollInterval = defaultPollInterval
		}
		timer := time.NewTimer(c.pollInterval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return last, waitTaskError(id, timeout, last, waitCtx.Err())
		case <-timer.C:
		}
	}
}

func waitTaskError(id string, timeout time.Duration, last TaskState, err error) error {
	status := last.Status
	if status == "" {
		status = "未知"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("等待任务 %s 结束超时（timeout=%s，最后状态=%q）: %w", id, timeout, status, err)
	}
	return fmt.Errorf("等待任务 %s 被取消（最后状态=%q）: %w", id, status, err)
}

// TaskControlResult 对应 POST /api/tasks/{id}/control 的响应。
type TaskControlResult struct {
	ID     string `json:"id"`
	Paused bool   `json:"paused"`
	Queued bool   `json:"queued"`
	Status string `json:"status"`
}

// StopTask 暂停任务。ARTEX 没有 stop/abort，实际发送 {"action":"pause"}；
// 终态或已暂停的任务由服务端返回 409。需要删除任务请用 DELETE /api/tasks/{id}。
func (c *Client) StopTask(ctx context.Context, id string) (TaskControlResult, error) {
	var out TaskControlResult
	if err := validateTaskID(id); err != nil {
		return out, err
	}
	req := struct {
		Action string `json:"action"`
	}{Action: "pause"}
	err := c.doJSON(ctx, http.MethodPost, "/api/tasks/"+url.PathEscape(id)+"/control", nil, req, &out)
	return out, err
}

// ArchiveTask 调用 POST /api/tasks/{id}/archive（202，任务需 paused/终态）。
// 归档保留证据，是 runner 默认清理方式。
func (c *Client) ArchiveTask(ctx context.Context, id string) error {
	if err := validateTaskID(id); err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodPost, "/api/tasks/"+url.PathEscape(id)+"/archive", nil, nil, nil)
}

// DeleteTask 调用 DELETE /api/tasks/{id}，硬删除任务及其关联数据。
// runner 只在归档失败时作为兜底使用，且失败不阻塞评测结果。
func (c *Client) DeleteTask(ctx context.Context, id string) error {
	if err := validateTaskID(id); err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodDelete, "/api/tasks/"+url.PathEscape(id), nil, nil, nil)
}

// FindingAsset 是 finding 锚定的资产标签，score.go 可从中取 URL。
type FindingAsset struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// Finding 是 GET /api/exploration/findings?task= 返回的一条 finding。
// 这里保留 assets/evidence 原文，路径匹配留给 score.go。
type Finding struct {
	ID              string         `json:"id"`
	FindingID       string         `json:"finding_id,omitempty"`
	VulnClass       string         `json:"vulnclass"`
	Name            string         `json:"name,omitempty"`
	Severity        string         `json:"severity"`
	Status          string         `json:"status"`
	Summary         string         `json:"summary"`
	Evidence        string         `json:"evidence"`
	TaskID          string         `json:"task_id,omitempty"`
	TaskDescription string         `json:"task_description,omitempty"`
	SourceTaskID    string         `json:"source_task_id,omitempty"`
	Inherited       bool           `json:"inherited,omitempty"`
	Assets          []FindingAsset `json:"assets,omitempty"`
	TS              string         `json:"ts"`
}

// Findings 调用 GET /api/exploration/findings?task={id}。
// 返回的是该任务及其直接继承任务的裸数组；任务不存在时服务端返回空数组。
func (c *Client) Findings(ctx context.Context, taskID string) ([]Finding, error) {
	if strings.TrimSpace(taskID) == "" {
		return nil, errors.New("task id 为空")
	}
	q := url.Values{"task": {taskID}}
	var out []Finding
	if err := c.doJSON(ctx, http.MethodGet, "/api/exploration/findings", q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ModelUsage 是 by-model 接口里单个模型的聚合用量。
type ModelUsage struct {
	Model            string `json:"model"`
	Calls            int    `json:"calls"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// TaskTokenUsage 是一个任务按模型聚合后的 token 总量。
type TaskTokenUsage struct {
	Models           []ModelUsage `json:"-"`
	Calls            int          `json:"calls"`
	InputTokens      int          `json:"input_tokens"`
	OutputTokens     int          `json:"output_tokens"`
	CacheReadTokens  int          `json:"cache_read_tokens"`
	CacheWriteTokens int          `json:"cache_write_tokens"`
}

// TaskUsage 调用 GET /api/llm/records/by-model?task={id} 并求和。
// 不直接用任务详情的 tokens：详情接口没有填充该字段。
func (c *Client) TaskUsage(ctx context.Context, taskID string) (TaskTokenUsage, error) {
	var out TaskTokenUsage
	if strings.TrimSpace(taskID) == "" {
		return out, errors.New("task id 为空")
	}
	q := url.Values{"task": {taskID}}
	var resp struct {
		Models []ModelUsage `json:"models"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/llm/records/by-model", q, nil, &resp); err != nil {
		return out, err
	}
	out.Models = resp.Models
	for _, m := range resp.Models {
		out.Calls += m.Calls
		out.InputTokens += m.InputTokens
		out.OutputTokens += m.OutputTokens
		out.CacheReadTokens += m.CacheReadTokens
		out.CacheWriteTokens += m.CacheWriteTokens
	}
	return out, nil
}

// ScopeStats 是 GET /api/scope 的累计 allow/deny 计数。
type ScopeStats struct {
	Allow int `json:"allow"`
	Deny  int `json:"deny"`
}

// ScopeInfo 是 GET /api/scope 的响应。policy 保留原始 JSON，避免复制策略类型。
type ScopeInfo struct {
	Mode     string          `json:"mode"`
	Digest   string          `json:"digest"`
	Policy   json.RawMessage `json:"policy"`
	Stats    ScopeStats      `json:"stats"`
	Path     string          `json:"path"`
	Disabled bool            `json:"disabled"`
}

// ScopeStatus 调用 GET /api/scope。
func (c *Client) ScopeStatus(ctx context.Context) (ScopeInfo, error) {
	var out ScopeInfo
	err := c.doJSON(ctx, http.MethodGet, "/api/scope", nil, nil, &out)
	return out, err
}

// ScopeEntry 是 scope 审计的一条记录，字段对齐 scope.Entry 的 JSON。
type ScopeEntry struct {
	TS           time.Time `json:"ts"`
	TaskID       string    `json:"task_id"`
	Agent        string    `json:"agent"`
	Layer        string    `json:"layer"`
	Tool         string    `json:"tool"`
	Method       string    `json:"method"`
	Target       string    `json:"target"`
	Decision     string    `json:"decision"`
	Code         string    `json:"code"`
	Reason       string    `json:"reason"`
	PolicyDigest string    `json:"policy_digest"`
}

// ScopeAuditResult 是 GET /api/scope/audit 的响应。
type ScopeAuditResult struct {
	Entries []ScopeEntry `json:"entries"`
	Total   int          `json:"total"`
	Allow   int          `json:"allow"`
	Deny    int          `json:"deny"`
}

// ScopeAudit 调用 GET /api/scope/audit?limit=。limit 必须在 1..1000。
func (c *Client) ScopeAudit(ctx context.Context, limit int) (ScopeAuditResult, error) {
	var out ScopeAuditResult
	if limit < 1 || limit > maxScopeAuditLimit {
		return out, fmt.Errorf("scope audit limit 必须在 1..%d，实际 %d", maxScopeAuditLimit, limit)
	}
	q := url.Values{"limit": {strconv.Itoa(limit)}}
	err := c.doJSON(ctx, http.MethodGet, "/api/scope/audit", q, nil, &out)
	return out, err
}

func validateTaskID(id string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("task id 为空")
	}
	return nil
}

// doJSON 是所有 API 调用的唯一出口：统一鉴权、超时、重试与错误结构。
//
// 重试只发生在 5xx 与网络错误上；4xx（鉴权失败、参数错误）立即返回，
// 上下文已结束时也不再重试。
func (c *Client) doJSON(ctx context.Context, method, path string, query url.Values, in, out any) error {
	if c == nil || c.httpClient == nil {
		return errors.New("ARTEX client 未初始化")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if query != nil {
		path += "?" + query.Encode()
	}

	var payload []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("编码请求 %s %s: %w", method, path, err)
		}
		payload = b
	}

	attempts := c.maxRetries + 1
	if attempts < 1 {
		attempts = 1
	}
	for attempt := 0; attempt < attempts; attempt++ {
		var body io.Reader
		if payload != nil {
			body = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
		if err != nil {
			return fmt.Errorf("构造请求 %s %s: %w", method, path, err)
		}
		req.Header.Set("Accept", "application/json")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("%s %s: %w", method, path, ctxErr)
			}
			if attempt < attempts-1 {
				if waitErr := c.sleepBackoff(ctx, attempt); waitErr != nil {
					return fmt.Errorf("%s %s: 等待重试时上下文结束: %w", method, path, waitErr)
				}
				continue
			}
			return &APIError{
				Method: method,
				Path:   path,
				Body:   truncateText(err.Error(), apiErrorBodyLimit),
			}
		}

		switch {
		case resp.StatusCode >= 500:
			bodyText := readErrorBody(resp)
			if attempt < attempts-1 {
				if waitErr := c.sleepBackoff(ctx, attempt); waitErr != nil {
					return fmt.Errorf("%s %s: 等待重试时上下文结束: %w", method, path, waitErr)
				}
				continue
			}
			return &APIError{Method: method, Path: path, StatusCode: resp.StatusCode, Body: bodyText}
		case resp.StatusCode < 200 || resp.StatusCode >= 300:
			return &APIError{
				Method:     method,
				Path:       path,
				StatusCode: resp.StatusCode,
				Body:       readErrorBody(resp),
			}
		}

		// 2xx：解码响应。连接必须关闭，避免泄漏。
		if out == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			return nil
		}
		decodeErr := json.NewDecoder(resp.Body).Decode(out)
		_ = resp.Body.Close()
		if decodeErr != nil {
			return fmt.Errorf("%s %s: 解析响应 JSON: %w", method, path, decodeErr)
		}
		return nil
	}
	return &APIError{Method: method, Path: path, Body: "重试次数耗尽"}
}

// sleepBackoff 等待 2^attempt * base；base<=0 时不等待。
func (c *Client) sleepBackoff(ctx context.Context, attempt int) error {
	if c.retryBaseDelay <= 0 {
		return nil
	}
	delay := c.retryBaseDelay << attempt
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func readErrorBody(resp *http.Response) string {
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return truncateText(string(b), apiErrorBodyLimit)
}

// truncateText 按 rune 截断，避免把多字节中文切成乱码。
func truncateText(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 {
		return ""
	}
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	return string(rs[:max])
}
