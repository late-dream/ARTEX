package scope

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustRecorder(t *testing.T, path string, capacity int) *Recorder {
	t.Helper()
	r, err := NewRecorder(path, capacity)
	if err != nil {
		t.Fatalf("NewRecorder(%q, %d) 失败: %v", path, capacity, err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func TestNewRecorder(t *testing.T) {
	t.Run("空路径只保留内存", func(t *testing.T) {
		r, err := NewRecorder("", 0)
		if err != nil {
			t.Fatalf("NewRecorder 失败: %v", err)
		}
		if r.file != nil {
			t.Fatal("空路径不应打开文件")
		}
		if r.capacity != defaultRecorderCapacity {
			t.Fatalf("capacity=%d，期望缺省 %d", r.capacity, defaultRecorderCapacity)
		}
		if r.LastError() != nil {
			t.Fatalf("初始 LastError=%v，期望 nil", r.LastError())
		}
		if err := r.Close(); err != nil {
			t.Fatalf("Close 失败: %v", err)
		}
	})

	t.Run("创建父目录并落盘", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "data", "nested", "scope-audit.jsonl")
		r := mustRecorder(t, path, 10)
		r.Append(Entry{Decision: DecisionAllow})
		if err := r.Close(); err != nil {
			t.Fatalf("Close 失败: %v", err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("审计文件不存在: %v", err)
		}
		if info.IsDir() {
			t.Fatal("审计文件路径是目录")
		}
	})

	t.Run("路径是目录时报错", func(t *testing.T) {
		_, err := NewRecorder(t.TempDir(), 10)
		if err == nil {
			t.Fatal("jsonlPath 是目录时 NewRecorder 应报错")
		}
	})
}

func TestRecorderRing(t *testing.T) {
	r := mustRecorder(t, "", 3)
	for i := 1; i <= 5; i++ {
		r.Append(Entry{TaskID: fmt.Sprintf("t-%d", i), Decision: DecisionAllow})
	}

	got := r.Recent(0)
	if len(got) != 3 {
		t.Fatalf("Recent(0) 返回 %d 条，期望容量 3", len(got))
	}
	for i, want := range []string{"t-5", "t-4", "t-3"} {
		if got[i].TaskID != want {
			t.Fatalf("Recent(0)[%d]=%q，期望 %q（最新在前）", i, got[i].TaskID, want)
		}
	}
	if got := r.Recent(2); len(got) != 2 || got[0].TaskID != "t-5" || got[1].TaskID != "t-4" {
		t.Fatalf("Recent(2)=%v，期望 [t-5 t-4]", got)
	}
	if got := r.Recent(99); len(got) != 3 {
		t.Fatalf("Recent(99) 返回 %d 条，期望截断到 3", len(got))
	}
	if got := r.Recent(1); len(got) != 1 || got[0].TaskID != "t-5" {
		t.Fatalf("Recent(1)=%v，期望 [t-5]", got)
	}

	// 返回的是副本：改它不应影响记录器内部。
	got[0].TaskID = "changed"
	if r.Recent(1)[0].TaskID != "t-5" {
		t.Fatal("Recent 返回的切片与内部缓冲共享内存")
	}
}

func TestRecorderStats(t *testing.T) {
	r := mustRecorder(t, "", 2)
	r.Append(Entry{Decision: DecisionAllow})
	r.Append(Entry{Decision: DecisionDeny})
	r.Append(Entry{Decision: DecisionAllow})
	// 未知 decision 不计入统计（文档只定义 allow/deny）。
	r.Append(Entry{Decision: "maybe"})

	allow, deny := r.Stats()
	if allow != 2 || deny != 1 {
		t.Fatalf("Stats=(%d,%d)，期望 (2,1)", allow, deny)
	}
}

func TestRecorderTimestamps(t *testing.T) {
	r := mustRecorder(t, "", 4)

	r.Append(Entry{})
	got := r.Recent(1)[0].TS
	if got.IsZero() {
		t.Fatal("零值 TS 应被补成当前时间")
	}
	if got.Location() != time.UTC {
		t.Fatalf("TS 时区=%v，期望 UTC", got.Location())
	}

	local := time.Date(2026, 11, 2, 12, 0, 0, 0, time.FixedZone("CST", 8*3600))
	r.Append(Entry{TS: local})
	got = r.Recent(1)[0].TS
	if !got.Equal(local) {
		t.Fatalf("TS=%v，期望与传入时刻相同（%v）", got, local.UTC())
	}
	if got.Location() != time.UTC {
		t.Fatalf("TS 时区=%v，期望归一为 UTC", got.Location())
	}
}

func TestRecorderJSONL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit", "scope-audit.jsonl")
	r := mustRecorder(t, path, 10)

	r.Append(Entry{
		TaskID: "t-1024", Agent: "worker", Layer: LayerProxy,
		Tool: "WebFetch", Method: "GET",
		Target:   "http://192.0.2.10:8080/?access_token=secret",
		Decision: DecisionDeny, Code: CodeDenyPublicEgress,
		Reason:       "lab 模式：解析到 192.0.2.10（公网），不在允许范围",
		PolicyDigest: "3f2a9c1d4e5b6a7c",
	})
	r.Append(Entry{Layer: LayerGuard, Tool: "Bash", Target: "vulnlab:3000", Decision: DecisionAllow, Code: CodeAllowRule})
	if err := r.Close(); err != nil {
		t.Fatalf("Close 失败: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取审计文件: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("JSONL 行数=%d，期望 2", len(lines))
	}

	// 字段名必须与文档 §7 一致（下划线命名）。
	var keys map[string]json.RawMessage
	if err := json.Unmarshal([]byte(lines[0]), &keys); err != nil {
		t.Fatalf("第一行不是合法 JSON: %v", err)
	}
	for _, want := range []string{"ts", "task_id", "agent", "layer", "tool", "method", "target", "decision", "code", "reason", "policy_digest"} {
		if _, ok := keys[want]; !ok {
			t.Fatalf("审计行缺少字段 %q: %s", want, lines[0])
		}
	}

	var first Entry
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("反序列化第一行: %v", err)
	}
	if first.TaskID != "t-1024" || first.Code != CodeDenyPublicEgress || first.PolicyDigest != "3f2a9c1d4e5b6a7c" {
		t.Fatalf("第一行内容不符: %+v", first)
	}
	if first.Target != "http://192.0.2.10:8080/" {
		t.Fatalf("Target=%q，期望落盘前剥掉 query", first.Target)
	}
	if strings.Contains(lines[0], "access_token") {
		t.Fatal("审计行里出现了 query 凭据")
	}
	t.Logf("JSONL 示例: %s", lines[0])
	var tsRaw string
	if err := json.Unmarshal(keys["ts"], &tsRaw); err != nil {
		t.Fatalf("ts 不是字符串: %v", err)
	}
	if _, err := time.Parse(time.RFC3339, tsRaw); err != nil {
		t.Fatalf("ts=%q 不是 RFC3339: %v", tsRaw, err)
	}
	if !strings.HasSuffix(tsRaw, "Z") {
		t.Fatalf("ts=%q 应为 UTC（Z 结尾）", tsRaw)
	}

	// host:port 不是 URL，不应被 sanitizeTarget 改动。
	var second Entry
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("反序列化第二行: %v", err)
	}
	if second.Target != "vulnlab:3000" {
		t.Fatalf("Target=%q，期望保留 host:port 原样", second.Target)
	}

	// Close 之后 Append 是静默丢弃：不 panic、不写文件、不进内存。
	r.Append(Entry{Decision: DecisionDeny})
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("Close 后读取审计文件: %v", err)
	}
	if strings.Count(string(after), "\n") != 2 {
		t.Fatalf("Close 后仍写入了审计行: %s", after)
	}
	if len(r.Recent(0)) != 2 {
		t.Fatalf("Close 后 Recent=%d，期望保持 2", len(r.Recent(0)))
	}
}

// TestRecorderTargetSanitization 覆盖 M-3 返工：http(s) 目标在 Append 入环/落盘前
// 必须剥掉 userinfo、query 与 fragment，且 scheme 大小写不敏感；host:port 原样保留。
func TestRecorderTargetSanitization(t *testing.T) {
	r := mustRecorder(t, "", 32)
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"剥 query", "http://192.0.2.10:8080/?access_token=secret", "http://192.0.2.10:8080/"},
		{"大写 scheme 剥 query", "HTTPS://host/p?access_token=secret", "https://host/p"},
		{"剥 userinfo", "http://user:pass@host/p", "http://host/p"},
		{"剥 fragment", "https://host/p#access_token=secret", "https://host/p"},
		{"host:port 原样", "vulnlab:3000", "vulnlab:3000"},
		{"IP 端口原样", "10.0.0.1:8080", "10.0.0.1:8080"},
		// 回退分支（复验项）：url.Parse 失败或 Host 为空时按首个 '?' 或 '#'（取更早者）
		// 截断，只保证 query/fragment 不落盘；以下畸形 URL 均不含 userinfo。
		{"畸形 IPv6 URL 回退截 query", "http://[::1/x?token=1", "http://[::1/x"},
		{"Host 为空回退截 query", "http://?token=1", "http://"},
		{"畸形 IPv6 URL 回退截 fragment", "http://[::1/x#access_token=secret", "http://[::1/x"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r.Append(Entry{Target: tc.in, Decision: DecisionDeny})
			got := r.Recent(1)[0].Target
			if got != tc.want {
				t.Fatalf("Target=%q，期望 %q", got, tc.want)
			}
			for _, leak := range []string{"access_token", "pass@", "secret"} {
				if strings.Contains(got, leak) {
					t.Fatalf("清洗后 target 仍含凭据 %q: %q", leak, got)
				}
			}
		})
	}
}

func TestRecorderAppendAfterClose(t *testing.T) {
	r := mustRecorder(t, "", 5)
	r.Append(Entry{Decision: DecisionAllow})
	if err := r.Close(); err != nil {
		t.Fatalf("Close 失败: %v", err)
	}
	r.Append(Entry{Decision: DecisionDeny}) // 不应 panic

	allow, deny := r.Stats()
	if allow != 1 || deny != 0 {
		t.Fatalf("Stats=(%d,%d)，期望 (1,0)（Close 后不再计数）", allow, deny)
	}
	if len(r.Recent(0)) != 1 {
		t.Fatalf("Recent=%d，期望 1", len(r.Recent(0)))
	}
	if err := r.Close(); err != nil {
		t.Fatalf("重复 Close 应返回 nil，实际: %v", err)
	}
}

// TestRecorderWriteError 白盒模拟写盘失败：同包测试直接关掉底层文件。
// 目标是验证"失败不 panic、LastError 可见、内存记录不丢"。
func TestRecorderWriteError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	r := mustRecorder(t, path, 10)
	r.Append(Entry{Decision: DecisionAllow})

	r.mu.Lock()
	err := r.file.Close()
	r.mu.Unlock()
	if err != nil {
		t.Fatalf("关闭底层文件: %v", err)
	}

	r.Append(Entry{Decision: DecisionDeny}) // 不应 panic
	if r.LastError() == nil {
		t.Fatal("写盘失败后 LastError 仍为 nil")
	}
	if len(r.Recent(0)) != 2 {
		t.Fatalf("Recent=%d，期望写盘失败时内存仍记录 2 条", len(r.Recent(0)))
	}
	if allow, deny := r.Stats(); allow != 1 || deny != 1 {
		t.Fatalf("Stats=(%d,%d)，期望 (1,1)", allow, deny)
	}
	if err := r.Close(); err == nil {
		t.Fatal("底层文件已关闭时 Close 应返回错误")
	}
}

func TestRecorderConcurrentAppend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scope-audit.jsonl")
	r := mustRecorder(t, path, 100)

	const workers, perWorker = 10, 100
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				decision := DecisionAllow
				if (w+i)%2 == 0 {
					decision = DecisionDeny
				}
				r.Append(Entry{TaskID: fmt.Sprintf("w%d-%d", w, i), Decision: decision, Layer: LayerGuard})
			}
		}(w)
	}
	wg.Wait()

	allow, deny := r.Stats()
	if total := allow + deny; total != workers*perWorker {
		t.Fatalf("累计记录 %d 条，期望 %d", total, workers*perWorker)
	}
	if got := len(r.Recent(0)); got != 100 {
		t.Fatalf("Recent 返回 %d 条，期望环形容量 100", got)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close 失败: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取审计文件: %v", err)
	}
	if got := strings.Count(string(data), "\n"); got != workers*perWorker {
		t.Fatalf("JSONL 行数=%d，期望 %d（并发写入不能丢）", got, workers*perWorker)
	}
}
