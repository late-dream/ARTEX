package server

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/scope"
)

// 这些用例需要真实 PostgreSQL（与 server 其他 PG 用例一致：连不上就 skip）。
// 覆盖本机没有 PG 时只能靠代码审阅的两条路径：NewManager 的三处 scope 注入，
// 以及启动失败时审计文件句柄必须被关闭（Windows 上未关闭会锁住数据目录）。

// NewManager 之后：Manager/traffic/task guard 三处必须共享同一个 Runtime，
// CreateTask 与 LoadExisting（重启后重建任务句柄）两条路径都要接上。
func TestNewManagerScopeWiringWithPG(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(dir, "127.0.0.1:0") // 开代理，才能验证 traffic 侧注入
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	rt := m.Scope()
	if rt == nil {
		t.Fatal("NewManager 路径初始化后 Scope() 不应为 nil")
	}
	if got, want := m.ScopePath(), filepath.Join(dir, "scope-policy.json"); got != want {
		t.Fatalf("ScopePath() = %q，期望 %q", got, want)
	}
	if got := rt.Policy().Mode; got != scope.ModeOff {
		t.Fatalf("无策略文件时应按 off 运行，实际 mode=%q", got)
	}
	if rt.Recorder() == nil {
		t.Fatal("默认应注入落盘 Recorder")
	}
	if m.traffic == nil {
		t.Fatal("traffic 代理未启动，无法验证 proxy 侧注入")
	}
	if m.traffic.Scope() != rt {
		t.Fatal("traffic 未共享 Manager 的 scope Runtime")
	}

	// 新建任务路径（CreateTaskWithOptions 里的 SetScope）。
	task, err := m.CreateTask("scope wiring", "scope wiring", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if task.Guard.Scope() != rt {
		t.Fatal("新建任务的 Guard 未共享 Manager 的 scope Runtime")
	}

	// 历史任务重载路径（LoadExisting 里的 SetScope）：用同一个 PG、另一个数据
	// 目录模拟进程重启，确认重建出来的任务句柄同样被接上。
	if err := m.Close(); err != nil {
		t.Fatalf("关闭第一个 Manager: %v", err)
	}
	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("第二次 NewManager: %v", err)
	}
	t.Cleanup(func() { _ = m2.Close() })
	// 删行必须早于 m2.Close（cleanup LIFO：后注册的先跑）。
	t.Cleanup(func() {
		_, _ = m2.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_, _ = m2.DeleteTask(task.ID, DeleteTaskOptions{DeleteFiles: true})
	})

	loaded := m2.LoadExisting()
	var reloaded bool
	for _, lt := range loaded {
		if lt.ID != task.ID {
			continue
		}
		reloaded = true
		if lt.Guard.Scope() != m2.Scope() {
			t.Fatal("LoadExisting 重建的任务 Guard 未共享 Manager 的 scope Runtime")
		}
	}
	if !reloaded {
		t.Fatalf("LoadExisting 未加载回任务 %s（loaded=%d）", task.ID, len(loaded))
	}
	for _, lt := range loaded {
		if lt.Guard.Scope() != m2.Scope() {
			t.Fatalf("任务 %s 的 Guard 未接线", lt.ID)
		}
	}
}

// 启动失败（流量暂存日志损坏）时 NewManager 必须关闭已打开的审计文件句柄：
// Windows 不允许 unlink 打开中的文件，句柄泄漏会让数据目录无法清理。
func TestNewManagerClosesScopeAuditOnStartupFailure(t *testing.T) {
	dir := t.TempDir()
	stageDir := filepath.Join(dir, "traffic", "_delete_staging", "stage-1")
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 坏 journal：traffic.RecoverHostDeleteStages 会返回错误，触发 NewManager 的
	// 失败清理路径（tr.Close → pg.Close → scope 审计 Close）。
	if err := os.WriteFile(filepath.Join(stageDir, "journal.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := NewManager(dir, "127.0.0.1:0")
	if err == nil {
		if m != nil {
			_ = m.Close()
		}
		t.Skip("流量暂存恢复未失败（可能代理不可用），跳过")
	}
	if !strings.Contains(err.Error(), "recover traffic delete staging") {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	if m != nil {
		t.Fatalf("启动失败时不应返回 Manager，实际 %+v", m)
	}

	// 审计文件在 initScope 阶段已打开；closeScope 若没执行，这里会报
	// "The process cannot access the file"（Windows）。
	if rmErr := os.RemoveAll(dir); rmErr != nil {
		t.Fatalf("启动失败后 scope 审计句柄未关闭: %v", rmErr)
	}
}
