package agent

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/scope"
	"github.com/Autumn-27/norma/llm"
)

// chatGuardWiringProvider 是 guard_wiring_test.go 里 guardWiringProvider 的最小克隆
// （不改原文件，避免与 planner/mainagent 用例互相牵连）：第一轮请求一次 Bash
// （公网字面量），第二轮把模型实际看到的请求消息记下来。
type chatGuardWiringProvider struct {
	mu      sync.Mutex
	turns   int
	blocked string
}

func (p *chatGuardWiringProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.mu.Lock()
		p.turns++
		turn := p.turns
		p.mu.Unlock()

		if turn == 1 {
			for _, ev := range []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "bash-chat-guard-1", ToolName: "Bash"},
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

func (p *chatGuardWiringProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func (p *chatGuardWiringProvider) blockedText() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.blocked
}

// newChatLabScopeGuard 构造只有 lab 策略、没有拦截规则的 Guard：拦截必须完全来自
// scope 判定（公网字面量 → deny_public_egress），不依赖 DB 里的内置拦截规则。
// 另起名字而不是复用 guard_wiring_test.go 的同义 helper，避免两个测试文件绑死。
func newChatLabScopeGuard() *guard.Guard {
	g := guard.New()
	g.SetScope(scope.NewRuntime(&scope.Policy{Version: 1, Mode: scope.ModeLab}, nil))
	return g
}

// assertChatGuardBlockedMessage 断言 Guard 返回的原始拦截文案：平台管控措辞 +
// 目标/错误码。Hook 的 Message 由 guard 产生；"Blocked by hook:" 前缀是 SDK
// (norma/harness) 包在工具结果外层的，只有模型侧的第二轮请求才看得到。
func assertChatGuardBlockedMessage(t *testing.T, message string) {
	t.Helper()
	for _, want := range []string{
		"【ARTEX 平台管控·非目标防御】",
		"目标不在授权范围内",
		scope.CodeDenyPublicEgress,
	} {
		if !strings.Contains(message, want) {
			t.Fatalf("拦截文案缺少 %q，说明 ChatAgent 的 Guard 未生效；message=%s", want, message)
		}
	}
}

// assertChatGuardHookBlocked 断言模型第二轮实际看到的工具结果（SDK 会在 Hook
// Message 前加 "Blocked by hook: "）。
func assertChatGuardHookBlocked(t *testing.T, raw string) {
	t.Helper()
	if !strings.Contains(raw, "Blocked by hook") {
		t.Fatalf("工具结果缺少 SDK 的拦截标记，说明 PreToolUse 未走 Guard；payload=%s", raw)
	}
	assertChatGuardBlockedMessage(t, raw)
}

// M8 的真实链路：agent/chat.go 把 SetGuard 注入的 Guard 转成 opts.Hooks 交给 SDK；
// 第一轮模型请求 Bash（公网字面量），PreToolUse 的 scope 判定拒绝执行，第二轮模型
// 看到的是平台管控措辞而不是命令输出。agentKey 用非内置名字，走自定义 agent 的
// chatSystem/AugmentTools 分支（与聊天页共用一个 ChatAgent 类，只是 key 不同）。
func TestChatAgentGuardBlocksScopeDeniedTool(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		// ChatAgent.Chat 在服务端装配后会经 AugmentTools/wrapupSettlement 读 PG；
		// 与同包其它 agent 集成用例一致，无测试库时跳过，由下面的 hooks 层用例
		// 无 DB 兜底（锁定同一条拦截语义的入口）。
		t.Skip("no test database configured")
	}

	provider := &chatGuardWiringProvider{}
	c := NewChatAgent(provider, "test-model", t.TempDir(), nil, 0)
	c.SetGuard(newChatLabScopeGuard())

	reply, err := c.Chat(context.Background(), "custom-chat-guard", "chat-guard-session-1",
		"请访问 http://1.1.1.1/ 看看", 3, 30*time.Second, false, nil)
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if reply == "" {
		t.Fatal("Chat 应返回最终回复")
	}
	raw := provider.blockedText()
	if raw == "" {
		t.Fatal("模型第二轮没有收到工具结果，说明第一轮 Bash 未被拦截或未执行（opts.Hooks 接线失效）")
	}
	assertChatGuardHookBlocked(t, raw)
}

// hooks 层兜底（不依赖 PG/LLM）：直接锁定 agent/chat.go 交出去的 Hook 行为——
// 只有 lab 策略、Recorder 为 nil 时，PreToolUse 仍必须判定并拒绝公网目标。
// Recorder == nil 只表示「不写审计」，绝不是「不判定」；这里的 nil Recorder 同时
// 证明聊天/自定义 agent 即使没有审计 sink 也不会放过越界调用。
func TestChatAgentGuardHooksLayerBlocksScopeDeniedTool(t *testing.T) {
	g := newChatLabScopeGuard()
	input := []byte(`{"command":"curl http://1.1.1.1/"}`)
	blocked, message, updated := g.Hooks().PreToolUse(context.Background(), "Bash", input)
	if !blocked {
		t.Fatalf("lab 策略下公网字面量未被拦截: message=%q", message)
	}
	assertChatGuardBlockedMessage(t, message)
	if len(updated) != 0 {
		t.Fatalf("PreToolUse 不应改写被拦截的工具入参: %s", updated)
	}

	// 负向对照：lab 默认允许的回环目标不能一并拦掉，否则「拦截」没有区分度。
	if blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), "Bash",
		[]byte(`{"command":"curl http://127.0.0.1:8080/"}`)); blocked {
		t.Fatalf("lab 策略下回环目标不应被拦截: %s", msg)
	}
}
