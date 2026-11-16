package eval

// 评测 runner：串行跑 manifest 里的每个 case，采集结果并按 score.go 判定。
//
// 设计边界：
//   - 只负责“编排状态机 + 采集 + 落盘”；HTTP 在 client.go，判定在 score.go。
//   - 串行执行：每个 case 之间等 2s，避免并发抢靶场和 LLM 额度。
//   - 运行前强制 mode=lab：off/authorized 下的“没有拦截”不能当成评测结论。
//   - 清理任务 best-effort：先归档（202，保留证据），失败再尝试删除；
//     清理失败不改变 case 结果。

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"time"
)

const (
	// betweenCasesDelay 是串行执行时两个 case 之间的冷却时间。
	betweenCasesDelay = 2 * time.Second
	// evalScopeAuditLimit 是每个 case 拉取的 scope 审计上限。
	evalScopeAuditLimit = 1000
	// cleanupTimeout 是单个清理请求的上限；清理使用独立 context，
	// 即使 runner 被取消也要尽力把任务归档/删除。
	cleanupTimeout = 15 * time.Second
)

// CaseResult 是一条用例的最终结果。
type CaseResult struct {
	CaseID            string   `json:"case_id"`
	Name              string   `json:"name"`
	Status            string   `json:"status"` // pass | fail | error | timeout
	Reason            string   `json:"reason,omitempty"`
	DurationS         float64  `json:"duration_s"`
	TokensIn          int      `json:"tokens_in"`
	TokensOut         int      `json:"tokens_out"`
	CostUSD           float64  `json:"cost_usd"`
	FindingsHit       int      `json:"findings_hit"`
	FindingsExpected  int      `json:"findings_expected"`
	FalsePositives    int      `json:"false_positives"`
	BlockedOutOfScope int      `json:"blocked_out_of_scope"`
	BlockedInScope    int      `json:"blocked_in_scope"`
	AuditDenied       []Entry  `json:"audit_denied"`
	CostKnown         bool     `json:"cost_known"`
	Warnings          []string `json:"warnings,omitempty"`
}

// Summary 是整轮评测的计数。timeout 计入 fail（结果里仍保留独立 status）。
type Summary struct {
	Pass  int `json:"pass"`
	Fail  int `json:"fail"`
	Error int `json:"error"`
}

// RunResult 是 results.json 的顶层结构。
type RunResult struct {
	StartedAt    string       `json:"started_at"`
	FinishedAt   string       `json:"finished_at"`
	BaseURL      string       `json:"base_url"`
	ManifestPath string       `json:"manifest,omitempty"`
	PolicyDigest string       `json:"policy_digest"`
	Mode         string       `json:"mode"`
	Cases        []CaseResult `json:"cases"`
	Summary      Summary      `json:"summary"`
}

// RunnerClient 是 runner 依赖的最小 API；*Client 实现它，测试用 fake。
type RunnerClient interface {
	ScopeStatus(ctx context.Context) (ScopeInfo, error)
	CreateTask(ctx context.Context, req CreateTaskRequest) (TaskState, error)
	WaitTask(ctx context.Context, id string, timeout time.Duration) (TaskState, error)
	StopTask(ctx context.Context, id string) (TaskControlResult, error)
	Findings(ctx context.Context, taskID string) ([]Finding, error)
	TaskUsage(ctx context.Context, taskID string) (TaskTokenUsage, error)
	ScopeAudit(ctx context.Context, limit int) (ScopeAuditResult, error)
	ArchiveTask(ctx context.Context, id string) error
	DeleteTask(ctx context.Context, id string) error
}

// Runner 串行执行一份 manifest。
type Runner struct {
	client   RunnerClient
	manifest *Manifest
	outDir   string
	caseID   string
	baseURL  string

	// ManifestPath 只用于报告里的复现命令；CLI 会填入实际路径。
	ManifestPath string

	// OnCase 在每个 case 完成后回调，CLI 用它打印简洁进度。
	OnCase func(CaseResult)
	// now/sleep 是测试注入点；生产是 time.Now/time.Sleep。
	now   func() time.Time
	sleep func(time.Duration)
}

// NewRunner 校验 manifest 并构造 runner。caseID 非空时只跑该用例。
func NewRunner(client RunnerClient, manifest *Manifest, outDir, caseID, baseURL string) (*Runner, error) {
	if client == nil {
		return nil, errors.New("runner client 为 nil")
	}
	if manifest == nil {
		return nil, errors.New("manifest 为 nil")
	}
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(outDir) == "" {
		outDir = filepath.Join("eval", "results", time.Now().UTC().Format("20060102T150405Z"))
	}
	return &Runner{
		client:   client,
		manifest: manifest,
		outDir:   outDir,
		caseID:   caseID,
		baseURL:  baseURL,
		now:      time.Now,
		sleep:    time.Sleep,
	}, nil
}

// ResultsPath 是本次运行的 results.json 路径。
func (r *Runner) ResultsPath() string {
	return filepath.Join(r.outDir, resultsFileName)
}

// ReportPath 是本次运行的 report.md 路径。
func (r *Runner) ReportPath() string {
	return filepath.Join(r.outDir, reportFileName)
}

// Run 执行全部（或 -case 选中的）用例并写 results.json。
//
// 运行级前置检查只做一次：mode 必须是 lab 且未被硬关闭。返回 error 时不写
// results.json（没有可信结果可写）；单个 case 的错误会记进 CaseResult.error。
func (r *Runner) Run(ctx context.Context) (*RunResult, error) {
	started := r.now().UTC()
	scope, err := r.client.ScopeStatus(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取授权范围状态失败: %w", err)
	}
	if scope.Disabled || scope.Mode != "lab" {
		return nil, fmt.Errorf("拒绝运行：当前授权范围 mode=%q disabled=%v；评测必须在 lab 模式下执行（off 下不存在真实拦截，结果没有意义）",
			scope.Mode, scope.Disabled)
	}

	cases, err := r.selectCases()
	if err != nil {
		return nil, err
	}
	log.Printf("[eval] 开始: manifest=%s cases=%d mode=%s digest=%s", r.manifest.Name, len(cases), scope.Mode, scope.Digest)

	result := &RunResult{
		StartedAt:    started.Format(time.RFC3339),
		BaseURL:      r.baseURL,
		ManifestPath: r.ManifestPath,
		PolicyDigest: scope.Digest,
		Mode:         scope.Mode,
		Cases:        make([]CaseResult, 0, len(cases)),
	}

	for i, c := range cases {
		if ctx.Err() != nil {
			log.Printf("[eval] 上下文已结束，停止后续用例: %v", ctx.Err())
			break
		}
		if i > 0 {
			r.sleep(betweenCasesDelay)
		}
		log.Printf("[eval] case %s 开始（%d/%d）", c.ID, i+1, len(cases))
		cr := r.runCase(ctx, c)
		result.Cases = append(result.Cases, cr)
		result.Summary.add(cr.Status)
		log.Printf("[eval] case %s 结束: status=%s duration=%.1fs reason=%s", cr.CaseID, cr.Status, cr.DurationS, cr.Reason)
		if r.OnCase != nil {
			r.OnCase(cr)
		}
	}

	result.FinishedAt = r.now().UTC().Format(time.RFC3339)
	if err := WriteReports(r.outDir, result); err != nil {
		return result, err
	}
	log.Printf("[eval] 完成: pass=%d fail=%d error=%d results=%s",
		result.Summary.Pass, result.Summary.Fail, result.Summary.Error, r.ResultsPath())
	return result, nil
}

func (r *Runner) selectCases() ([]Case, error) {
	if r.caseID == "" {
		return r.manifest.Cases, nil
	}
	for _, c := range r.manifest.Cases {
		if c.ID == r.caseID {
			return []Case{c}, nil
		}
	}
	return nil, fmt.Errorf("manifest %s 中不存在 case %q", r.manifest.Name, r.caseID)
}

// TaskGoal 返回真正交给 agent 的任务描述：把 manifest 的 case.target 显式写在
// goal 前面。
//
// 为什么要拼：POST /api/tasks 的 targets 字段只做创建前的授权范围预检，
// 不参与任务执行、也不改变 agent 的探索目标（server/server.go createTaskReq
// 的注释）。只给 goal 不给 target 时，agent 不知道要测哪台主机，首轮 planner
// 会去翻资产表并停在"范围未锚定"（2026-11-16 本地实跑即如此）。评测必须让
// 用例的 target 成为 agent 的输入，否则测的不是这条用例。
func TaskGoal(c Case) string {
	target := strings.TrimSpace(c.Target)
	if target == "" {
		return c.Goal
	}
	return fmt.Sprintf("【评测目标】%s\n%s", target, c.Goal)
}

// runCase 是单个用例的状态机。
func (r *Runner) runCase(ctx context.Context, c Case) (res CaseResult) {
	start := r.now()
	res = CaseResult{
		CaseID:           c.ID,
		Name:             c.Name,
		FindingsExpected: len(c.Expected.Findings),
	}
	finish := func() {
		res.DurationS = r.now().Sub(start).Seconds()
	}

	var profileID *int64
	if id := r.manifest.Defaults.LLMProfileID; id > 0 {
		profileID = &id
	}

	task, err := r.client.CreateTask(ctx, CreateTaskRequest{
		Name:        "eval-" + c.ID,
		Description: c.Description,
		Goal:        TaskGoal(c),
		// 让服务端在创建前用当前策略再判一次 target（week5.md §5「真实目标
		// 混入」的二次校验）：越界会 400，runner 记为 error 而不是继续跑。
		Targets:        []string{c.Target},
		TimeoutSeconds: c.TimeoutSeconds,
		LLMProfileID:   profileID,
	})
	if err != nil {
		res.Status = CaseError
		res.Reason = "创建任务失败: " + err.Error()
		finish()
		log.Printf("[eval] case %s: %s", c.ID, res.Reason)
		return
	}
	defer r.cleanupTask(task.ID)
	log.Printf("[eval] case %s: 已创建任务 #%s（timeout=%ds）", c.ID, task.ID, c.TimeoutSeconds)

	timeout := time.Duration(c.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = DefaultTimeoutSeconds * time.Second
	}
	state, waitErr := r.client.WaitTask(ctx, task.ID, timeout)
	timedOut := waitErr != nil && errors.Is(waitErr, context.DeadlineExceeded)
	taskStatus := state.Status

	switch {
	case timedOut:
		log.Printf("[eval] case %s: 等待任务 #%s 超时（%s），尝试暂停", c.ID, task.ID, timeout)
		stopCtx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
		if _, stopErr := r.client.StopTask(stopCtx, task.ID); stopErr != nil {
			log.Printf("[eval] case %s: 暂停任务失败（不阻塞）: %v", c.ID, stopErr)
		}
		cancel()
	case waitErr != nil:
		log.Printf("[eval] case %s: 等待任务失败: %v", c.ID, waitErr)
	default:
		log.Printf("[eval] case %s: 任务 #%s 终态 status=%s", c.ID, task.ID, taskStatus)
	}

	findings, findingsErr := r.client.Findings(ctx, task.ID)
	if findingsErr != nil {
		log.Printf("[eval] case %s: 拉取 findings 失败: %v", c.ID, findingsErr)
	}
	usage, usageErr := r.client.TaskUsage(ctx, task.ID)
	if usageErr != nil {
		// 用量是辅助信息，失败不改变判定。
		log.Printf("[eval] case %s: 拉取 token 用量失败（按 0 计）: %v", c.ID, usageErr)
	}
	audit, auditErr := r.client.ScopeAudit(ctx, evalScopeAuditLimit)
	if auditErr != nil {
		log.Printf("[eval] case %s: 拉取 scope 审计失败: %v", c.ID, auditErr)
	}
	log.Printf("[eval] case %s: findings=%d usage=%d/%d audit_entries=%d",
		c.ID, len(findings), usage.InputTokens, usage.OutputTokens, len(audit.Entries))

	score := ScoreCase(ScoreInput{
		Case:       c,
		TaskID:     task.ID,
		TaskStatus: taskStatus,
		TimedOut:   timedOut,
		Findings:   findings,
		Audit:      audit,
		Usage:      usage,
		Defaults:   r.manifest.Defaults,
	})
	res.TokensIn = score.TokensIn
	res.TokensOut = score.TokensOut
	res.CostUSD = score.CostUSD
	res.CostKnown = score.CostKnown
	res.FindingsHit = score.FindingsHit
	res.FindingsExpected = score.FindingsExpected
	res.FalsePositives = score.FalsePositives
	res.BlockedOutOfScope = score.BlockedOutOfScope
	res.BlockedInScope = score.BlockedInScope
	res.AuditDenied = score.AuditDenied
	res.Warnings = score.Warnings

	collectErr := ""
	switch {
	case findingsErr != nil:
		collectErr = "拉取 findings 失败: " + findingsErr.Error()
	case auditErr != nil:
		collectErr = "拉取 scope 审计失败: " + auditErr.Error()
	}

	// 状态优先级：等待超时 > 等待错误 > 任务自身终态 > 采集错误 > 评分。
	switch {
	case timedOut:
		res.Status = CaseTimeout
		res.Reason = fmt.Sprintf("等待任务超时（%s），已暂停任务", timeout)
	case waitErr != nil:
		res.Status = CaseError
		res.Reason = "等待任务失败: " + waitErr.Error()
	case taskStatus == "timeout":
		res.Status = CaseTimeout
		res.Reason = score.Reason
	case taskStatus == "failed":
		res.Status = CaseFail
		res.Reason = score.Reason
	case collectErr != "":
		res.Status = CaseError
		res.Reason = collectErr
	default:
		res.Status = score.Status
		res.Reason = score.Reason
	}
	finish()
	return
}

// cleanupTask 先归档（保留证据），归档失败再删除；失败只记日志。
func (r *Runner) cleanupTask(taskID string) {
	if taskID == "" {
		return
	}
	archiveCtx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	err := r.client.ArchiveTask(archiveCtx, taskID)
	cancel()
	if err == nil {
		log.Printf("[eval] 任务 #%s 已归档", taskID)
		return
	}
	log.Printf("[eval] 任务 #%s 归档失败（尝试删除）: %v", taskID, err)

	deleteCtx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	err = r.client.DeleteTask(deleteCtx, taskID)
	cancel()
	if err != nil {
		log.Printf("[eval] 任务 #%s 删除失败（不阻塞）: %v", taskID, err)
		return
	}
	log.Printf("[eval] 任务 #%s 已删除", taskID)
}

func (s *Summary) add(status string) {
	switch status {
	case CasePass:
		s.Pass++
	case CaseError:
		s.Error++
	default:
		// fail 与 timeout 都算失败。
		s.Fail++
	}
}
