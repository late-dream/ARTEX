package scope

import (
	"sync"
	"testing"
)

// off 兜底必须是稳定、共享、非 nil 的：接入层会直接判而不判空，
// 若每次 NewRuntime(nil) 都造新对象，digest 会漂移、热更新判重也会失真。
func TestRuntimeNilPolicyFallsBackToOff(t *testing.T) {
	rt := NewRuntime(nil, nil)
	p := rt.Policy()
	if p == nil {
		t.Fatal("NewRuntime(nil) 的 Policy() 不应为 nil")
	}
	if p.Mode != ModeOff {
		t.Fatalf("nil 策略应兜底成 off，实际 mode=%q", p.Mode)
	}
	if rt.Recorder() != nil {
		t.Fatal("未注入 Recorder 时应返回 nil")
	}
	if rt.Digest() == "" {
		t.Fatal("off 兜底策略也应有 digest")
	}
	if got, want := NewRuntime(nil, nil).Digest(), rt.Digest(); got != want {
		t.Fatalf("两次 nil 兜底的 digest 不一致: %s != %s", got, want)
	}
}

// 零值 Runtime 的指针尚未 Store，Evaluate 不能 panic，且按 off 语义判定。
func TestRuntimeZeroValueIsOff(t *testing.T) {
	var rt Runtime
	d, digest := rt.Evaluate(Target{Host: "vulnlab", Port: 3000}, fixedNow)
	if !d.Allow || d.Code != CodeAllowRule {
		t.Fatalf("零值 Runtime 应按 off 放行，实际 allow=%v code=%q", d.Allow, d.Code)
	}
	if digest != rt.Digest() {
		t.Fatalf("Evaluate 返回的 digest 应与快照一致: %s != %s", digest, rt.Digest())
	}
}

// SetPolicy(nil) 必须落回 off 快照，不能把 nil 存进 atomic.Pointer。
func TestRuntimeSetNilPolicyFallsBackToOff(t *testing.T) {
	rt := NewRuntime(&Policy{Version: 1, Mode: ModeLab}, nil)
	rt.SetPolicy(nil)
	if got := rt.Policy().Mode; got != ModeOff {
		t.Fatalf("SetPolicy(nil) 应落回 off，实际 mode=%q", got)
	}
}

// Evaluate 的 digest 必须与结论取自同一次快照：热更新前返回旧 digest，
// 热更新后返回新 digest，且两者与 Policy().Digest() 各自对得上。
func TestRuntimeEvaluateReturnsSnapshotDigest(t *testing.T) {
	allowPolicy := &Policy{Version: 1, Mode: ModeOff}
	denyPolicy := &Policy{Version: 1, Mode: ModeLab}
	if allowPolicy.Digest() == denyPolicy.Digest() {
		t.Fatal("测试前提失败：两份策略的 digest 必须可区分")
	}

	// 192.0.2.10 是文档网段（公网）：off 放行，lab 拒绝公网出口。
	target := Target{Host: "192.0.2.10", Port: 80}
	rt := NewRuntime(allowPolicy, nil)

	d, digest := rt.Evaluate(target, fixedNow)
	if !d.Allow {
		t.Fatalf("off 策略应放行，实际 code=%q", d.Code)
	}
	if digest != allowPolicy.Digest() {
		t.Fatalf("旧快照 digest 不一致: %s != %s", digest, allowPolicy.Digest())
	}

	rt.SetPolicy(denyPolicy)
	d, digest = rt.Evaluate(target, fixedNow)
	if d.Allow {
		t.Fatalf("lab 策略应拒绝公网目标，实际 code=%q", d.Code)
	}
	if digest != denyPolicy.Digest() {
		t.Fatalf("新快照 digest 不一致: %s != %s", digest, denyPolicy.Digest())
	}
}

// 并发热更新下，(结论, digest) 必须始终成对自洽：不允许出现"按新策略判、
// 记旧 digest"的组合。这正是 Evaluate 返回 digest 而不是事后另读的原因。
func TestRuntimeEvaluateDigestMatchesDecisionUnderHotSwap(t *testing.T) {
	allowPolicy := &Policy{Version: 1, Mode: ModeOff}
	denyPolicy := &Policy{Version: 1, Mode: ModeLab}
	allowDigest, denyDigest := allowPolicy.Digest(), denyPolicy.Digest()
	if allowDigest == denyDigest {
		t.Fatal("测试前提失败：两份策略的 digest 必须可区分")
	}

	rt := NewRuntime(allowPolicy, nil)
	target := Target{Host: "192.0.2.10", Port: 80}

	var wg sync.WaitGroup
	errCh := make(chan string, 8)
	fail := func(msg string) {
		select {
		case errCh <- msg:
		default:
		}
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			if i%2 == 0 {
				rt.SetPolicy(denyPolicy)
			} else {
				rt.SetPolicy(allowPolicy)
			}
		}
	}()

	for reader := 0; reader < 4; reader++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				d, digest := rt.Evaluate(target, fixedNow)
				switch {
				case d.Allow && digest != allowDigest:
					fail("判定放行但 digest 不是 off 版本: " + digest)
				case !d.Allow && digest != denyDigest:
					fail("判定拒绝但 digest 不是 lab 版本: " + digest + " code=" + d.Code)
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Error(msg)
	}
}

// Recorder 透传：注入后 Recorder() 返回同一实例，Evaluate 本身不写审计。
func TestRuntimeRecorderPassthrough(t *testing.T) {
	rec, err := NewRecorder("", 0)
	if err != nil {
		t.Fatalf("内存 Recorder 不应失败: %v", err)
	}
	rt := NewRuntime(nil, rec)
	if rt.Recorder() != rec {
		t.Fatal("Recorder() 应返回注入的实例")
	}
	if _, _ = rt.Evaluate(Target{Host: "vulnlab", Port: 3000}, fixedNow); len(rec.Recent(0)) != 0 {
		t.Fatal("骨架阶段 Evaluate 不应写审计")
	}
}
