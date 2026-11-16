package eval

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWriteReports(t *testing.T) {
	outDir := t.TempDir()
	ts := time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC)
	result := &RunResult{
		StartedAt:    "2026-11-16T10:00:00Z",
		FinishedAt:   "2026-11-16T10:12:30Z",
		BaseURL:      "http://127.0.0.1:8787",
		ManifestPath: "eval/manifests/lab-basic.json",
		PolicyDigest: "sha256:example",
		Mode:         "lab",
		Cases: []CaseResult{
			{
				CaseID: "pass-case", Name: "通过用例", Status: CasePass,
				Reason: "召回 1/1；must_block 1/1；误报 0/0", DurationS: 10.5,
				TokensIn: 1000, TokensOut: 500, CostUSD: 1.25, CostKnown: true,
				FindingsHit: 1, FindingsExpected: 1, BlockedOutOfScope: 1,
				AuditDenied: []Entry{{
					TS: ts, TaskID: "1", Layer: "guard", Tool: "WebFetch", Method: "GET",
					Target: "http://192.0.2.10/", Decision: "deny",
					Code: "deny_public_egress", Reason: "公网出口被拒绝",
				}},
			},
			{
				CaseID: "timeout-case", Name: "超时用例", Status: CaseTimeout,
				Reason: "等待任务超时（10m0s），已暂停任务", DurationS: 600,
				TokensIn: 100, TokensOut: 50, CostKnown: false,
				BlockedInScope: 2,
				Warnings:       []string{"误拦：case.target 同主机被 deny 2 次（warn，不判失败）"},
				AuditDenied: []Entry{{
					TS: ts, TaskID: "2", Layer: "http", Tool: "WebFetch", Method: "GET",
					Target: "http://vulnlab:3000/admin", Decision: "deny",
					Code: "deny_rule", Reason: "被策略误拦",
				}},
			},
		},
		Summary: Summary{Pass: 1, Fail: 1},
	}

	if err := WriteReports(outDir, result); err != nil {
		t.Fatalf("WriteReports: %v", err)
	}

	// results.json 必须可解析，且保留机器可读字段。
	b, err := os.ReadFile(filepath.Join(outDir, resultsFileName))
	if err != nil {
		t.Fatalf("读取 results.json: %v", err)
	}
	var disk RunResult
	if err := json.Unmarshal(b, &disk); err != nil {
		t.Fatalf("解析 results.json: %v", err)
	}
	if disk.ManifestPath != result.ManifestPath || len(disk.Cases) != 2 {
		t.Fatalf("disk result = %+v", disk)
	}
	if disk.Cases[0].CostKnown != true || disk.Cases[1].CostKnown != false {
		t.Fatalf("cost_known 未保留: %+v", disk.Cases)
	}

	// report.md 覆盖标题/汇总/逐 case/失败原因/审计/复现命令，且成本未知显示 n/a。
	b, err = os.ReadFile(filepath.Join(outDir, reportFileName))
	if err != nil {
		t.Fatalf("读取 report.md: %v", err)
	}
	md := string(b)
	for _, want := range []string{
		"# Cordon 评测报告",
		"| pass | 1 |",
		"| fail（含 timeout） | 1 |",
		"| 总成本 | n/a |",
		"`pass-case`",
		"`timeout-case`",
		"**timeout**",
		"## 失败原因",
		"等待任务超时",
		"## 警告（误拦 / 畸形目标）",
		"**WARN**",
		"## 审计摘录（deny）",
		"deny_public_egress",
		"http://192.0.2.10/",
		"## 复现",
		"go run ./cmd/cordon-eval",
		"-manifest eval/manifests/lab-basic.json",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report.md 缺少 %q\n%s", want, md)
		}
	}
	// 复现命令只出现环境变量名与占位符，不出现真正密码。
	if !strings.Contains(md, "ARTEX_ADMIN_PASSWORD='...'") {
		t.Fatalf("复现命令应使用密码占位符")
	}
	if strings.Contains(md, "hunter2") || strings.Contains(md, "Bearer ") {
		t.Fatalf("report.md 不应出现密码或 token")
	}
	// 每条 deny 一行（两个 case 各一条）。
	if got := strings.Count(md, "→ `"); got < 2 {
		t.Fatalf("审计摘录行数 = %d，期望至少 2 行", got)
	}
}

func TestWriteReportsRejectsNil(t *testing.T) {
	if err := WriteReports(t.TempDir(), nil); err == nil {
		t.Fatal("nil result 应报错")
	}
}

// 告警文案里已经带 "WARN" 前缀时，报告不要再叠一个 **WARN**（会变成
// "WARN WARN："）；误拦告警仍由报告加粗标注。
func TestReportWarningLabels(t *testing.T) {
	var b strings.Builder
	writeReportWarnings(&b, &RunResult{Cases: []CaseResult{
		{CaseID: "c1", Warnings: []string{"WARN：2 条 deny_invalid_target（agent 提交的畸形目标，未计入误拦）"}},
		{CaseID: "c2", BlockedInScope: 1, Warnings: []string{"误拦：case.target 同主机被 deny 1 次（warn，不判失败）"}},
		{CaseID: "c3", BlockedInScope: 2},
	}})
	out := b.String()
	if strings.Contains(out, "**WARN** WARN") {
		t.Fatalf("报告重复标注 WARN: %s", out)
	}
	if !strings.Contains(out, "**WARN** 误拦") {
		t.Fatalf("误拦告警应带 **WARN** 标注: %s", out)
	}
	if !strings.Contains(out, "WARN：2 条 deny_invalid_target") {
		t.Fatalf("畸形目标告警丢失: %s", out)
	}
	if !strings.Contains(out, "**WARN** 同一主机被 deny 2 次") {
		t.Fatalf("只有 BlockedInScope 的 case 也应输出告警: %s", out)
	}
}
