package scope

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 单文件写到 maxBytes 时轮转为 .1：磁盘占用有界、最新记录不丢、内存环形缓冲
// 不因轮转减少，且两份文件都必须能逐行解析（不允许半行）。
func TestRecorderRotatesAtMaxBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scope-audit.jsonl")
	const maxBytes = 400
	rec, err := NewRotatingRecorder(path, 0, maxBytes)
	if err != nil {
		t.Fatalf("NewRotatingRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	const appended = 20
	for i := 0; i < appended; i++ {
		rec.Append(Entry{TaskID: fmt.Sprintf("t-%d", i), Decision: DecisionAllow, Reason: strings.Repeat("x", 60)})
	}

	backup := path + ".1"
	if _, err := os.Stat(backup); err != nil {
		t.Fatalf("达到上限后应生成轮转备份: %v", err)
	}
	total := 0
	for _, p := range []string{path, backup} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("读取审计文件 %s: %v", p, err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var e Entry
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				t.Fatalf("文件 %s 有截断/非法行: %v", p, err)
			}
			total++
		}
	}
	if total == 0 {
		t.Fatal("轮转后两个文件都为空")
	}
	if got := len(rec.Recent(0)); got != appended {
		t.Fatalf("轮转不应影响内存缓冲: Recent=%d，期望 %d", got, appended)
	}
	// 单份文件大小应有界（轮转发生在写完之后，最多再多一行）。
	for _, p := range []string{path, backup} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() > maxBytes+1024 {
			t.Fatalf("文件 %s 大小 %d 超过上限 %d（轮转未生效）", p, info.Size(), maxBytes)
		}
	}
}

// NewRecorder（不轮转）不能生成 .1：轮转是显式选择，保持旧构造函数的语义。
func TestRecorderWithoutRotationNeverBacksUp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scope-audit.jsonl")
	rec := mustRecorder(t, path, 0)
	for i := 0; i < 60; i++ {
		rec.Append(Entry{TaskID: fmt.Sprintf("t-%d", i), Decision: DecisionAllow, Reason: strings.Repeat("x", 40)})
	}
	if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
		t.Fatalf("NewRecorder 不应轮转，stat err=%v", err)
	}
}

// 重启后已有文件的大小必须计入阈值：否则历史文件很大时，进程会先无限追加。
func TestRotatingRecorderCountsExistingFileSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scope-audit.jsonl")
	const maxBytes = 100
	// 预置一个已超限的旧文件（内容不参与解析，Recorder 只追加）。
	if err := os.WriteFile(path, []byte(strings.Repeat("x", maxBytes*4)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec, err := NewRotatingRecorder(path, 0, maxBytes)
	if err != nil {
		t.Fatalf("NewRotatingRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	rec.Append(Entry{TaskID: "after-restart", Decision: DecisionAllow})
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("打开已超限文件后的首次写入应触发轮转: %v", err)
	}
}
