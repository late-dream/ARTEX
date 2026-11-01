package guard

import (
	"sync"
	"testing"

	"github.com/Autumn-27/artex/scope"
)

// SetScope 必须 nil 安全，且「替换指针」与「读取指针」并发时无数据竞争
// （配合 go test -race 验证）。判定接线后 hook goroutine 会并发读 Scope()。
func TestGuardSetScopeAtomic(t *testing.T) {
	g := New()
	if g.Scope() != nil {
		t.Fatal("未注入时 Scope() 应为 nil")
	}
	g.SetScope(nil) // nil 是合法值，不应 panic
	if g.Scope() != nil {
		t.Fatal("SetScope(nil) 后 Scope() 应为 nil")
	}

	rt := scope.NewRuntime(nil, nil)
	g.SetScope(rt)
	if g.Scope() != rt {
		t.Fatal("Scope() 应返回注入的 runtime")
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			if i%2 == 0 {
				g.SetScope(rt)
			} else {
				g.SetScope(nil)
			}
		}
	}()
	for i := 0; i < 1000; i++ {
		_ = g.Scope()
	}
	wg.Wait()
}
