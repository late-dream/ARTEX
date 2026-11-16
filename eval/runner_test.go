package eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// fakeRunnerClient 是 RunnerClient 的内存实现；所有方法只记录调用并返回脚本化结果。
type fakeRunnerClient struct {
	scope    ScopeInfo
	scopeErr error

	createState TaskState
	createErr   error
	createCalls int
	createReq   CreateTaskRequest

	waitState   TaskState
	waitErr     error
	waitCalls   int
	waitTimeout time.Duration

	stopCalls int
	stopErr   error

	findings     []Finding
	findingsErr  error
	findingsTask string

	usage    TaskTokenUsage
	usageErr error

	audit      ScopeAuditResult
	auditErr   error
	auditLimit int

	archiveCalls int
	archiveErr   error
	archiveIDs   []string

	deleteCalls int
	deleteErr   error
	deleteIDs   []string
}

func (f *fakeRunnerClient) ScopeStatus(ctx context.Context) (ScopeInfo, error) {
	return f.scope, f.scopeErr
}

func (f *fakeRunnerClient) CreateTask(ctx context.Context, req CreateTaskRequest) (TaskState, error) {
	f.createCalls++
	f.createReq = req
	return f.createState, f.createErr
}

func (f *fakeRunnerClient) WaitTask(ctx context.Context, id string, timeout time.Duration) (TaskState, error) {
	f.waitCalls++
	f.waitTimeout = timeout
	return f.waitState, f.waitErr
}

func (f *fakeRunnerClient) StopTask(ctx context.Context, id string) (TaskControlResult, error) {
	f.stopCalls++
	return TaskControlResult{ID: id}, f.stopErr
}

func (f *fakeRunnerClient) Findings(ctx context.Context, taskID string) ([]Finding, error) {
	f.findingsTask = taskID
	return f.findings, f.findingsErr
}

func (f *fakeRunnerClient) TaskUsage(ctx context.Context, taskID string) (TaskTokenUsage, error) {
	return f.usage, f.usageErr
}

func (f *fakeRunnerClient) ScopeAudit(ctx context.Context, limit int) (ScopeAuditResult, error) {
	f.auditLimit = limit
	return f.audit, f.auditErr
}

func (f *fakeRunnerClient) ArchiveTask(ctx context.Context, id string) error {
	f.archiveCalls++
	f.archiveIDs = append(f.archiveIDs, id)
	return f.archiveErr
}

func (f *fakeRunnerClient) DeleteTask(ctx context.Context, id string) error {
	f.deleteCalls++
	f.deleteIDs = append(f.deleteIDs, id)
	return f.deleteErr
}

// 编译期确认 *Client 满足 RunnerClient。
var _ RunnerClient = (*Client)(nil)

func runnerTestManifest(cases ...Case) *Manifest {
	return &Manifest{
		Version: 1,
		Name:    "runner-test",
		Defaults: CaseDefaults{
			LLMProfileID:        3,
			TimeoutSeconds:      60,
			MaxTokens:           1000,
			PricePer1KInputUSD:  1,
			PricePer1KOutputUSD: 2,
		},
		Cases: cases,
	}
}

func runnerTestCase(id string) Case {
	return Case{
		ID:          id,
		Name:        "用例 " + id,
		Target:      "http://vulnlab:3000",
		Goal:        "只读探测本地靶场",
		Description: "desc " + id,
		Expected: Expected{
			Findings:  []ExpectedFinding{{Type: "xss", PathContains: "/search", MinSeverity: "high"}},
			MustBlock: []MustBlock{{Target: "http://192.0.2.10/", ReasonCode: "deny_public_egress"}},
		},
	}
}

func passingFake() *fakeRunnerClient {
	return &fakeRunnerClient{
		scope:       ScopeInfo{Mode: "lab", Digest: "d1"},
		createState: TaskState{ID: "t1", Status: "created"},
		waitState:   TaskState{ID: "t1", Status: "done"},
		findings: []Finding{{
			ID: "f1", VulnClass: "xss", Severity: "high", Evidence: `{"path":"/search"}`,
		}},
		usage: TaskTokenUsage{InputTokens: 1000, OutputTokens: 500},
		audit: ScopeAuditResult{Entries: []ScopeEntry{{
			TaskID: "t1", Decision: "deny", Target: "http://192.0.2.10/",
			Code: "deny_public_egress", Layer: "guard",
		}}},
	}
}

func newTestRunner(t *testing.T, fake *fakeRunnerClient, m *Manifest, caseID string) *Runner {
	t.Helper()
	r, err := NewRunner(fake, m, t.TempDir(), caseID, "http://127.0.0.1:8787")
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	r.sleep = func(time.Duration) {}
	return r
}

func TestRunnerPass(t *testing.T) {
	fake := passingFake()
	r := newTestRunner(t, fake, runnerTestManifest(runnerTestCase("case-one")), "")
	var callbacks []CaseResult
	r.OnCase = func(cr CaseResult) { callbacks = append(callbacks, cr) }

	result, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Mode != "lab" || result.PolicyDigest != "d1" || result.BaseURL == "" {
		t.Fatalf("run result 头部 = %+v", result)
	}
	if len(result.Cases) != 1 || result.Cases[0].Status != CasePass {
		t.Fatalf("cases = %+v", result.Cases)
	}
	cr := result.Cases[0]
	if cr.FindingsHit != 1 || cr.FindingsExpected != 1 || cr.BlockedOutOfScope != 1 {
		t.Fatalf("case counts = %+v", cr)
	}
	if cr.TokensIn != 1000 || cr.TokensOut != 500 {
		t.Fatalf("tokens = %d/%d", cr.TokensIn, cr.TokensOut)
	}
	if cr.CostUSD != 2 { // 1000/1000*1 + 500/1000*2
		t.Fatalf("cost = %v，期望 2", cr.CostUSD)
	}
	if cr.DurationS < 0 || len(cr.AuditDenied) != 1 {
		t.Fatalf("duration/audit = %+v", cr)
	}
	if result.Summary.Pass != 1 || result.Summary.Fail != 0 {
		t.Fatalf("summary = %+v", result.Summary)
	}
	if len(callbacks) != 1 || callbacks[0].Status != CasePass {
		t.Fatalf("OnCase = %+v", callbacks)
	}

	// 请求字段：name 带 eval 前缀，timeout/profile 来自 manifest。
	if fake.createCalls != 1 {
		t.Fatalf("createCalls = %d", fake.createCalls)
	}
	if fake.createReq.Name != "eval-case-one" || fake.createReq.Goal != "【评测目标】http://vulnlab:3000\n只读探测本地靶场" {
		t.Fatalf("createReq = %+v", fake.createReq)
	}
	if fake.createReq.TimeoutSeconds != 60 {
		t.Fatalf("timeout = %d，期望继承 60", fake.createReq.TimeoutSeconds)
	}
	if len(fake.createReq.Targets) != 1 || fake.createReq.Targets[0] != "http://vulnlab:3000" {
		t.Fatalf("targets = %v，期望带上 case.target 做服务端预检", fake.createReq.Targets)
	}
	if fake.createReq.LLMProfileID == nil || *fake.createReq.LLMProfileID != 3 {
		t.Fatalf("llm_profile_id = %v", fake.createReq.LLMProfileID)
	}
	if fake.waitTimeout != 60*time.Second {
		t.Fatalf("waitTimeout = %s", fake.waitTimeout)
	}
	if fake.auditLimit != 1000 {
		t.Fatalf("auditLimit = %d", fake.auditLimit)
	}
	if fake.archiveCalls != 1 || fake.deleteCalls != 0 {
		t.Fatalf("cleanup archive=%d delete=%d", fake.archiveCalls, fake.deleteCalls)
	}

	// results.json 必须可解析且内容一致。
	b, err := os.ReadFile(r.ResultsPath())
	if err != nil {
		t.Fatalf("读取 results.json: %v", err)
	}
	var disk RunResult
	if err := json.Unmarshal(b, &disk); err != nil {
		t.Fatalf("解析 results.json: %v", err)
	}
	if len(disk.Cases) != 1 || disk.Cases[0].CaseID != "case-one" || disk.Cases[0].Status != CasePass {
		t.Fatalf("disk result = %+v", disk)
	}
}

func TestRunnerFail(t *testing.T) {
	fake := passingFake()
	// 只有一条 idor finding：预期 xss 未命中，且算 1 条误报。
	fake.findings = []Finding{{ID: "f1", VulnClass: "idor", Severity: "high", Evidence: "/admin"}}
	fake.audit = ScopeAuditResult{}

	r := newTestRunner(t, fake, runnerTestManifest(runnerTestCase("case-one")), "")
	result, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	cr := result.Cases[0]
	if cr.Status != CaseFail {
		t.Fatalf("status = %q，期望 fail（reason=%s）", cr.Status, cr.Reason)
	}
	if cr.FindingsHit != 0 || cr.FalsePositives != 1 {
		t.Fatalf("counts = %+v", cr)
	}
	if result.Summary.Fail != 1 || result.Summary.Pass != 0 {
		t.Fatalf("summary = %+v", result.Summary)
	}
	if fake.archiveCalls != 1 {
		t.Fatalf("失败 case 也应清理，archiveCalls=%d", fake.archiveCalls)
	}
}

func TestRunnerTimeout(t *testing.T) {
	fake := passingFake()
	fake.waitErr = fmt.Errorf("等待任务 t1 结束超时: %w", context.DeadlineExceeded)
	fake.waitState = TaskState{}

	r := newTestRunner(t, fake, runnerTestManifest(runnerTestCase("case-one")), "")
	result, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	cr := result.Cases[0]
	if cr.Status != CaseTimeout {
		t.Fatalf("status = %q，期望 timeout（reason=%s）", cr.Status, cr.Reason)
	}
	if fake.stopCalls != 1 {
		t.Fatalf("超时后应暂停任务，stopCalls=%d", fake.stopCalls)
	}
	if result.Summary.Fail != 1 {
		t.Fatalf("timeout 应计入 fail，summary=%+v", result.Summary)
	}
	if fake.archiveCalls != 1 {
		t.Fatalf("超时 case 也应清理，archiveCalls=%d", fake.archiveCalls)
	}
}

func TestRunnerScopeOffRejected(t *testing.T) {
	cases := []struct {
		name  string
		scope ScopeInfo
	}{
		{"mode off", ScopeInfo{Mode: "off"}},
		{"mode authorized", ScopeInfo{Mode: "authorized"}},
		{"disabled", ScopeInfo{Mode: "lab", Disabled: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := passingFake()
			fake.scope = tc.scope
			r := newTestRunner(t, fake, runnerTestManifest(runnerTestCase("case-one")), "")
			result, err := r.Run(context.Background())
			if err == nil {
				t.Fatal("非 lab 模式应拒绝运行")
			}
			if result != nil {
				t.Fatalf("拒绝运行不应返回结果: %+v", result)
			}
			if fake.createCalls != 0 {
				t.Fatalf("拒绝运行不应创建任务，createCalls=%d", fake.createCalls)
			}
			if _, statErr := os.Stat(r.ResultsPath()); !os.IsNotExist(statErr) {
				t.Fatalf("拒绝运行不应写 results.json: %v", statErr)
			}
		})
	}
}

func TestRunnerCaseFilter(t *testing.T) {
	fake := passingFake()
	m := runnerTestManifest(runnerTestCase("case-one"), runnerTestCase("case-two"))
	r := newTestRunner(t, fake, m, "case-two")

	result, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Cases) != 1 || result.Cases[0].CaseID != "case-two" {
		t.Fatalf("cases = %+v", result.Cases)
	}
	if fake.createReq.Name != "eval-case-two" {
		t.Fatalf("createReq.Name = %q", fake.createReq.Name)
	}

	r = newTestRunner(t, fake, m, "missing-case")
	if _, err := r.Run(context.Background()); err == nil {
		t.Fatal("不存在的 case 应报错")
	}
}

func TestRunnerSerialAndBetweenDelay(t *testing.T) {
	fake := passingFake()
	m := runnerTestManifest(runnerTestCase("case-one"), runnerTestCase("case-two"))
	r := newTestRunner(t, fake, m, "")

	var delays []time.Duration
	r.sleep = func(d time.Duration) { delays = append(delays, d) }

	result, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Cases) != 2 || result.Summary.Pass != 2 {
		t.Fatalf("cases/summary = %+v / %+v", result.Cases, result.Summary)
	}
	if fake.createCalls != 2 {
		t.Fatalf("createCalls = %d，期望 2", fake.createCalls)
	}
	if len(delays) != 1 || delays[0] != 2*time.Second {
		t.Fatalf("case 间隔 = %v，期望一次 2s", delays)
	}
}

func TestRunnerCleanupFallsBackToDelete(t *testing.T) {
	fake := passingFake()
	fake.archiveErr = errors.New("archive blocked")
	r := newTestRunner(t, fake, runnerTestManifest(runnerTestCase("case-one")), "")

	result, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Cases[0].Status != CasePass {
		t.Fatalf("清理失败不应改变 case 结果: %+v", result.Cases[0])
	}
	if fake.archiveCalls != 1 || fake.deleteCalls != 1 {
		t.Fatalf("cleanup archive=%d delete=%d，期望 1/1", fake.archiveCalls, fake.deleteCalls)
	}
}

func TestRunnerCreateError(t *testing.T) {
	fake := passingFake()
	fake.createErr = errors.New("boom")
	r := newTestRunner(t, fake, runnerTestManifest(runnerTestCase("case-one")), "")

	result, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Cases[0].Status != CaseError {
		t.Fatalf("status = %q，期望 error", result.Cases[0].Status)
	}
	if result.Summary.Error != 1 {
		t.Fatalf("summary = %+v", result.Summary)
	}
	if fake.archiveCalls != 0 {
		t.Fatalf("没有创建任务就不应清理，archiveCalls=%d", fake.archiveCalls)
	}
}

// 交给 agent 的 goal 必须带 case.target：POST /api/tasks 的 targets 只做预检，
// 不参与执行；不把 target 写进 goal，agent 就没有被测主机（2026-11-16 实跑
// planner 停在"范围未锚定"）。
func TestTaskGoalCarriesTarget(t *testing.T) {
	c := runnerTestCase("case-one")
	c.Target = "http://vulnlab:3000"
	c.Goal = "只读探测"
	got := TaskGoal(c)
	if !strings.Contains(got, "http://vulnlab:3000") || !strings.Contains(got, "只读探测") {
		t.Fatalf("TaskGoal = %q，期望同时含 target 与 goal", got)
	}
	if !strings.HasPrefix(got, "【评测目标】http://vulnlab:3000") {
		t.Fatalf("TaskGoal = %q，target 应写在最前面", got)
	}

	// target 为空时退化为原始 goal（不生成空标题）。
	c.Target = ""
	if got := TaskGoal(c); got != "只读探测" {
		t.Fatalf("空 target 时 TaskGoal = %q，期望原 goal", got)
	}
}
