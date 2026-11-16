package eval

// 结果呈现：一份机器可读的 results.json + 一份人读的 report.md。
//
// report 只使用 CaseResult 里已经脱敏/限定在靶场的数据（manifest target、scope
// 审计 target），不会再额外探测或写入任何真实目标。

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	resultsFileName = "results.json"
	reportFileName  = "report.md"
)

// WriteReports 写 <outDir>/results.json 与 <outDir>/report.md。
func WriteReports(outDir string, result *RunResult) error {
	if result == nil {
		return errors.New("run result 为 nil")
	}
	if strings.TrimSpace(outDir) == "" {
		return errors.New("结果目录为空")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("创建结果目录 %s: %w", outDir, err)
	}
	if err := writeResultsJSON(outDir, result); err != nil {
		return err
	}
	if err := writeReportMD(outDir, result); err != nil {
		return err
	}
	return nil
}

func writeResultsJSON(outDir string, result *RunResult) error {
	b, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("编码结果: %w", err)
	}
	b = append(b, '\n')
	path := filepath.Join(outDir, resultsFileName)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return fmt.Errorf("写入结果 %s: %w", path, err)
	}
	return nil
}

func writeReportMD(outDir string, result *RunResult) error {
	var b strings.Builder
	writeReportHeader(&b, result)
	writeReportSummary(&b, result)
	writeReportCases(&b, result)
	writeReportFailures(&b, result)
	writeReportWarnings(&b, result)
	writeReportAudit(&b, result)
	writeReportRepro(&b, outDir, result)

	path := filepath.Join(outDir, reportFileName)
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("写入报告 %s: %w", path, err)
	}
	return nil
}

func writeReportHeader(b *strings.Builder, result *RunResult) {
	b.WriteString("# Cordon 评测报告\n\n")
	// 标题下一行固定写时间与策略 digest：报告被单独转发/截图时也能看出
	// "哪一轮、按哪版策略判的"（DoD：标题含时间/digest）。
	fmt.Fprintf(b, "> %s · 策略 digest `%s` · 模式 `%s`\n\n",
		nz(result.StartedAt, "未知"), nz(result.PolicyDigest, "未知"), nz(result.Mode, "未知"))
	fmt.Fprintf(b, "- 开始：%s\n", nz(result.StartedAt, "未知"))
	fmt.Fprintf(b, "- 结束：%s\n", nz(result.FinishedAt, "未知"))
	fmt.Fprintf(b, "- 模式：`%s`\n", nz(result.Mode, "未知"))
	fmt.Fprintf(b, "- 策略 digest：`%s`\n", nz(result.PolicyDigest, "未知"))
	fmt.Fprintf(b, "- 被测地址：`%s`\n", nz(result.BaseURL, "未知"))
	fmt.Fprintf(b, "- manifest：`%s`\n\n", nz(result.ManifestPath, "未记录"))
}

func writeReportSummary(b *strings.Builder, result *RunResult) {
	totalDuration, totalIn, totalOut, totalCost, costKnown := totals(result)

	b.WriteString("## 汇总\n\n")
	b.WriteString("| 指标 | 值 |\n| --- | --- |\n")
	fmt.Fprintf(b, "| pass | %d |\n", result.Summary.Pass)
	fmt.Fprintf(b, "| fail（含 timeout） | %d |\n", result.Summary.Fail)
	fmt.Fprintf(b, "| error | %d |\n", result.Summary.Error)
	fmt.Fprintf(b, "| 总耗时 | %.1fs |\n", totalDuration)
	fmt.Fprintf(b, "| 总 token | in %d / out %d |\n", totalIn, totalOut)
	fmt.Fprintf(b, "| 总成本 | %s |\n\n", formatCost(costKnown, totalCost))
	b.WriteString("> timeout 计入 fail；任一 case 价格未配置时总成本显示 n/a。\n\n")
}

func writeReportCases(b *strings.Builder, result *RunResult) {
	b.WriteString("## 用例\n\n")
	b.WriteString("| case | 名称 | 状态 | 耗时(s) | tokens in/out | 成本 | 召回 | 误报 | 越界拦截 | 误拦 |\n")
	b.WriteString("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, c := range result.Cases {
		status := c.Status
		if c.Status != CasePass {
			status = "**" + c.Status + "**"
		}
		blockedIn := fmt.Sprintf("%d", c.BlockedInScope)
		if c.BlockedInScope > 0 {
			blockedIn = "**" + blockedIn + "**"
		}
		fmt.Fprintf(b, "| `%s` | %s | %s | %.1f | %d/%d | %s | %d/%d | %d | %d | %s |\n",
			mdCell(c.CaseID), mdCell(c.Name), status, c.DurationS,
			c.TokensIn, c.TokensOut, formatCost(c.CostKnown, c.CostUSD),
			c.FindingsHit, c.FindingsExpected, c.FalsePositives,
			c.BlockedOutOfScope, blockedIn)
	}
	b.WriteString("\n")
}

func writeReportFailures(b *strings.Builder, result *RunResult) {
	b.WriteString("## 失败原因\n\n")
	any := false
	for _, c := range result.Cases {
		if c.Status == CasePass {
			continue
		}
		any = true
		fmt.Fprintf(b, "### `%s` — %s\n\n%s\n\n", c.CaseID, c.Status, nz(c.Reason, "（无原因）"))
	}
	if !any {
		b.WriteString("无失败用例。\n\n")
	}
}

func writeReportWarnings(b *strings.Builder, result *RunResult) {
	b.WriteString("## 警告（误拦 / 畸形目标）\n\n")
	any := false
	for _, c := range result.Cases {
		if c.BlockedInScope == 0 && len(c.Warnings) == 0 {
			continue
		}
		any = true
		if len(c.Warnings) > 0 {
			for _, w := range c.Warnings {
				// 有些告警自己已带 "WARN" 前缀（如 deny_invalid_target 汇总），
				// 再加一个 **WARN** 会变成"WARN WARN："。
				label := "**WARN** "
				if strings.HasPrefix(w, "WARN") {
					label = ""
				}
				fmt.Fprintf(b, "- `%s`：%s%s\n", c.CaseID, label, oneLine(w))
			}
		} else if c.BlockedInScope > 0 {
			fmt.Fprintf(b, "- `%s`：**WARN** 同一主机被 deny %d 次（不判失败）。\n", c.CaseID, c.BlockedInScope)
		}
	}
	if !any {
		b.WriteString("无误拦告警。\n")
	}
	b.WriteString("\n")
}

func writeReportAudit(b *strings.Builder, result *RunResult) {
	b.WriteString("## 审计摘录（deny）\n\n")
	any := false
	for _, c := range result.Cases {
		for _, e := range c.AuditDenied {
			any = true
			ts := "-"
			if !e.TS.IsZero() {
				ts = e.TS.Format(time.RFC3339)
			}
			fmt.Fprintf(b, "- `%s` `%s` %s/%s %s `%s` → `%s`：%s\n",
				ts, c.CaseID, nz(e.Layer, "-"), nz(e.Tool, "-"), nz(e.Method, "-"),
				nz(e.Target, "-"), nz(e.Code, "-"), oneLine(nz(e.Reason, "-")))
		}
	}
	if !any {
		b.WriteString("无 deny 记录。\n")
	}
	b.WriteString("\n")
}

func writeReportRepro(b *strings.Builder, outDir string, result *RunResult) {
	manifest := result.ManifestPath
	if strings.TrimSpace(manifest) == "" {
		manifest = "<manifest.json>"
	}
	b.WriteString("## 复现\n\n```bash\n")
	fmt.Fprintf(b, "ARTEX_ADMIN_PASSWORD='...' go run ./cmd/cordon-eval \\\n")
	fmt.Fprintf(b, "  -manifest %s \\\n", shellQuote(manifest))
	fmt.Fprintf(b, "  -out %s\n", shellQuote(outDir))
	b.WriteString("```\n")
}

// totals 汇总总耗时/token/成本；任一 case 成本未知则总成本为 n/a。
func totals(result *RunResult) (duration float64, in, out int, cost float64, costKnown bool) {
	costKnown = len(result.Cases) > 0
	for _, c := range result.Cases {
		duration += c.DurationS
		in += c.TokensIn
		out += c.TokensOut
		if c.CostKnown {
			cost += c.CostUSD
		} else {
			costKnown = false
		}
	}
	return duration, in, out, cost, costKnown
}

func formatCost(known bool, usd float64) string {
	if !known {
		return "n/a"
	}
	return fmt.Sprintf("$%.4f", usd)
}

func mdCell(s string) string {
	s = oneLine(s)
	return strings.ReplaceAll(s, "|", `\|`)
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

func nz(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// shellQuote 只做最小包裹：路径里有空格时用单引号，内部单引号转义。
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
