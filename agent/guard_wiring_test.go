package agent

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/scope"
	"github.com/Autumn-27/norma/llm"
)

// guardWiringProvider drives one Bash tool call and records the tool_result text
// seen on the next model turn. Used to prove planner/mainagent tool calls actually
// pass through Guard's PreToolUse hook.
type guardWiringProvider struct {
	mu      sync.Mutex
	turns   int
	blocked string
}

func (p *guardWiringProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.mu.Lock()
		p.turns++
		turn := p.turns
		p.mu.Unlock()

		if turn == 1 {
			for _, ev := range []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "bash-guard-1", ToolName: "Bash"},
				{Type: llm.SEToolInputJSON, Text: `{"command":"curl http://1.1.1.1/"}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			} {
				if !yield(ev, nil) {
					return
				}
			}
			return
		}

		raw, _ := json.Marshal(req.Messages)
		if strings.Contains(string(raw), "Blocked by hook") {
			p.mu.Lock()
			p.blocked = string(raw)
			p.mu.Unlock()
		}
		for _, ev := range []llm.StreamEvent{
			{Type: llm.SETextDelta, Text: "done"},
			{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		} {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *guardWiringProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func (p *guardWiringProvider) blockedText() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.blocked
}

// newLabScopeGuard builds a Guard with a lab policy and no intercept rules: the
// scope decision alone must block the public literal target.
func newLabScopeGuard() *guard.Guard {
	g := guard.New()
	g.SetScope(scope.NewRuntime(&scope.Policy{Version: 1, Mode: scope.ModeLab}, nil))
	return g
}

// testExploration opens a real PG exploration (agent tests are DB-backed); skips
// when no DSN is configured, matching the other integration tests in this package.
func testExploration(t *testing.T) (*db.DB, *db.ExplorationStore, int64) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("guard wiring test", "verify planner/mainagent hook enforcement")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	return d, d.Exploration(expID), expID
}

func assertHookBlockedResult(t *testing.T, raw string) {
	t.Helper()
	for _, want := range []string{"Blocked by hook", "【ARTEX 平台管控·非目标防御】", "deny_public_egress"} {
		if !strings.Contains(raw, want) {
			t.Fatalf("工具结果未包含 %q，说明 Guard 未生效；payload=%s", want, raw)
		}
	}
}

// Planner 的工具调用（Bash）必须经过 Guard：lab 下公网字面量被 scope 拒绝，模型
// 在下一轮看到的是平台管控措辞（而不是真的执行了命令）。
func TestPlannerGuardBlocksScopeDeniedTool(t *testing.T) {
	_, ts, expID := testExploration(t)
	provider := &guardWiringProvider{}
	planner := NewPlanner(provider, "test-model", t.TempDir(), nil, 0, 3)
	planner.SetGuard(newLabScopeGuard())

	met, reason, err := planner.Plan(context.Background(), expID, nil, ts, "guard wiring goal", nil, nil)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if met {
		t.Fatalf("空图不应判目标达成（reason=%q）", reason)
	}
	raw := provider.blockedText()
	if raw == "" {
		t.Fatal("模型第二轮没有收到工具结果，说明第一轮工具调用未被拦截或未执行")
	}
	assertHookBlockedResult(t, raw)
}

// MainAgent 的人机聊天工具调用同样必须经过 Guard。
func TestMainAgentGuardBlocksScopeDeniedTool(t *testing.T) {
	_, ts, expID := testExploration(t)
	provider := &guardWiringProvider{}
	main := NewMainAgent(provider, "test-model", t.TempDir(), nil, 0, 3)
	main.SetGuard(newLabScopeGuard())

	reply, err := main.Chat(context.Background(), expID, 0, nil, ts, "guard wiring goal", "请探测 1.1.1.1", nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if reply == "" {
		t.Fatal("Chat 应返回最终回复")
	}
	raw := provider.blockedText()
	if raw == "" {
		t.Fatal("模型第二轮没有收到工具结果，说明聊天工具调用未被拦截")
	}
	assertHookBlockedResult(t, raw)
}
