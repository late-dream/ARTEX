package server

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/scope"
)

// newChatGuardFixture 构造真实的 Manager（PG + scope.Runtime/审计）和 Server，
// 用于验证 server/intercept.go 的 chatGuard() 工厂——它是聊天页（server.go 的
// s.chatAgent.SetGuard）与按 LLM profile 构建的自定义 agent（server.go 的
// ca.SetGuard，同一 ChatAgent 也按 agentKey 服务自定义 agent）唯一的 Guard 来源。
//
// 与 newScopeAPIFixture 同构，但返回 *Server：本文件断言的是未导出的工厂与
// Hook 行为，不是 HTTP API。无测试库时跳过（TestMain 已用咨询锁串行化共享 PG）。
func newChatGuardFixture(t *testing.T) (*Manager, *Server) {
	t.Helper()
	clearScopeEnv(t) // 隔离外部 shell 的 ARTEX_SCOPE_*：策略与审计都落在本用例的 TempDir
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	// 必须注册在 t.TempDir() 之后（LIFO）：先关审计文件句柄，再删临时目录，
	// 否则 Windows 会因审计文件仍被打开而 RemoveAll 失败。
	t.Cleanup(func() { _ = m.Close() })
	s := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir())
	return m, s
}

// labChatGuardPolicy 是合法的最小 lab 策略：没有 allow 规则，靠模式默认分支判定。
func labChatGuardPolicy(t *testing.T) *scope.Policy {
	t.Helper()
	p, err := scope.ParsePolicy([]byte(`{"version":1,"mode":"lab"}`))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	return p
}

// 接线（M8 的核心）：chatGuard() 必须把 Manager 的进程级 scope.Runtime 原样注入，
// 且每次重建 Guard（applyLLM 重建聊天页 Guard、按 profile 重建自定义 agent 的
// ChatAgent）都指向同一个 Runtime 指针。这是「策略热更新对聊天页和自定义 agent
// 同时生效、且不需要遍历重接线」的前提。
func TestChatGuardSharesManagerScopeRuntime(t *testing.T) {
	m, s := newChatGuardFixture(t)

	g := s.chatGuard()
	if g == nil {
		t.Fatal("chatGuard() 返回 nil")
	}
	if g.Scope() == nil {
		t.Fatal("chatGuard() 未注入 scope Runtime：聊天页/自定义 agent 的 Bash/WebFetch 会绕过 RoE 判定")
	}
	if g.Scope() != m.Scope() {
		t.Fatal("chatGuard().Scope() 与 Manager.Scope() 不是同一个 Runtime 指针，热更新不会共享")
	}

	// 工厂每次调用都返回新的 Guard（聊天页一次、每个 profile 的自定义 agent 一次），
	// 但 Runtime 指针必须始终相同——这是「不重建也能热更新」的接线契约。
	for i := 0; i < 3; i++ {
		again := s.chatGuard()
		if again == g {
			t.Fatalf("第 %d 次 chatGuard() 复用了同一个 Guard 指针，applyLLM 重建语义被破坏", i+1)
		}
		if again.Scope() != m.Scope() {
			t.Fatalf("第 %d 次 chatGuard() 的 Runtime 指针与 Manager 不一致", i+1)
		}
	}

	// 热更新只换 Runtime 内部快照：无需重建 Guard，已持有的 Guard 立即看到新策略。
	if err := m.SetScopePolicy(labChatGuardPolicy(t)); err != nil {
		t.Fatalf("SetScopePolicy: %v", err)
	}
	if g.Scope() != m.Scope() {
		t.Fatal("热更新替换了 Runtime 对象（应只替换 Runtime 内部的策略快照）")
	}
	if g.Scope().Digest() != m.Scope().Digest() {
		t.Fatalf("热更新后已持有的 Guard 未看到新策略: guard=%q manager=%q",
			g.Scope().Digest(), m.Scope().Digest())
	}
	if got := g.Scope().Policy().Mode; got != scope.ModeLab {
		t.Fatalf("热更新后 Guard 看到的 mode = %q，期望 %q", got, scope.ModeLab)
	}
}

// 行为：lab 策略下，聊天页/自定义 agent 的 Bash 调用经 chatGuard().Hooks() 的
// PreToolUse 必须被 scope 层拒绝，模型可见文案带平台管控措辞与机器可读错误码；
// 审计落 guard 层，并带上 intercept.WithTaskContext 注入的 task_id/agent 与
// 产生该结论的同一版 digest（docs/scope-design.md §7）。
func TestChatGuardBlocksScopeDeniedToolUse(t *testing.T) {
	m, s := newChatGuardFixture(t)
	if err := m.SetScopePolicy(labChatGuardPolicy(t)); err != nil {
		t.Fatalf("SetScopePolicy: %v", err)
	}
	digest := m.Scope().Digest()

	ctx := intercept.WithTaskContext(context.Background(), "task-chat-1", "chat", nil)
	input := []byte(`{"command":"curl http://1.1.1.1/"}`)
	blocked, message, updated := s.chatGuard().Hooks().PreToolUse(ctx, "Bash", input)
	if !blocked {
		t.Fatalf("lab 策略下公网字面量未被拦截（ChatAgent 的 opts.Hooks 接线失效）: message=%q", message)
	}
	for _, want := range []string{
		"【ARTEX 平台管控·非目标防御】",
		"目标不在授权范围内",
		"1.1.1.1",
		scope.CodeDenyPublicEgress,
	} {
		if !strings.Contains(message, want) {
			t.Fatalf("拦截文案缺少 %q: %s", want, message)
		}
	}
	if len(updated) != 0 {
		t.Fatalf("PreToolUse 不应改写被拦截的工具入参: %s", updated)
	}

	rec := m.Scope().Recorder()
	if rec == nil {
		t.Fatal("Manager 未注入 scope Recorder")
	}

	// 负向对照：同一工厂、同一策略下，lab 默认允许的回环目标不应被拦截——证明
	// Guard 真的在做 scope 判定，而不是把聊天工具调用一律拒掉。
	allowCtx := intercept.WithTaskContext(context.Background(), "task-chat-2", "chat", nil)
	allowInput := []byte(`{"command":"curl http://127.0.0.1:8080/"}`)
	if blocked, allowMsg, _ := s.chatGuard().Hooks().PreToolUse(allowCtx, "Bash", allowInput); blocked {
		t.Fatalf("lab 策略下回环目标不应被拦截: %s", allowMsg)
	}

	// 审计：deny 条目必须来自 guard 层、带上下文身份与判定时的 digest。
	var deny *scope.Entry
	var allow *scope.Entry
	for _, e := range rec.Recent(20) {
		e := e
		switch {
		case e.Layer == scope.LayerGuard && e.Code == scope.CodeDenyPublicEgress:
			deny = &e
		case e.Layer == scope.LayerGuard && e.Code == scope.CodeAllowLabDefault:
			allow = &e
		}
	}
	if deny == nil {
		t.Fatalf("审计缺少 guard 层的 deny_public_egress 条目: %+v", rec.Recent(20))
	}
	if deny.TaskID != "task-chat-1" || deny.Agent != "chat" {
		t.Fatalf("deny 审计的 task_id/agent 未取到上下文身份: %+v", *deny)
	}
	if deny.Tool != "Bash" || deny.Target != "http://1.1.1.1/" {
		t.Fatalf("deny 审计的工具/目标异常: %+v", *deny)
	}
	if deny.Decision != scope.DecisionDeny || deny.PolicyDigest != digest {
		t.Fatalf("deny 审计的结论/策略 digest 异常: %+v（期望 digest=%q）", *deny, digest)
	}
	if allow == nil || allow.TaskID != "task-chat-2" || allow.Decision != scope.DecisionAllow {
		t.Fatalf("审计缺少 guard 层放行回环目标的条目: %+v", rec.Recent(20))
	}
	if _, denials := rec.Stats(); denials < 1 {
		t.Fatalf("Recorder 计数器未记录拒绝: deny=%d", denials)
	}
}
