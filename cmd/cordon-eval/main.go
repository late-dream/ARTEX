// Command cordon-eval 校验并执行 Cordon 评测 manifest。
//
// 校验模式只读 manifest；运行模式会登录 ARTEX、串行创建任务、等待终态、
// 采集 findings/用量/scope 审计、评分并写 eval/results/<UTC>/results.json。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/eval"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run 接收显式的参数与输出流，方便测试，也避免 os.Exit 跳过 defer。
func run(args []string, stdout, stderr io.Writer) int {
	baseDefault := strings.TrimSpace(os.Getenv(eval.EnvBaseURL))
	if baseDefault == "" {
		baseDefault = eval.DefaultBaseURL
	}
	outDefault := filepath.Join("eval", "results", time.Now().UTC().Format("20060102T150405Z"))

	fs := flag.NewFlagSet("cordon-eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printUsage(stderr) }

	manifestPath := fs.String("manifest", "", "manifest 文件路径（JSON，必填）")
	baseURL := fs.String("base-url", baseDefault, "ARTEX 后端地址")
	password := fs.String("password", os.Getenv(eval.EnvAdminPassword), "ARTEX 管理员密码（默认读 ARTEX_ADMIN_PASSWORD）")
	outDir := fs.String("out", outDefault, "结果目录")
	caseID := fs.String("case", "", "只跑指定 case id")
	validateOnly := fs.Bool("validate-only", false, "只校验 manifest；不登录、不跑用例")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "cordon-eval: 无法识别的参数：%s\n", strings.Join(fs.Args(), " "))
		printUsage(stderr)
		return 2
	}
	if strings.TrimSpace(*manifestPath) == "" {
		fmt.Fprintln(stderr, "cordon-eval: 缺少 -manifest")
		printUsage(stderr)
		return 2
	}

	m, err := eval.LoadManifest(*manifestPath)
	if err != nil {
		fmt.Fprintf(stderr, "cordon-eval: %v\n", err)
		return 1
	}
	if *validateOnly {
		fmt.Fprintln(stdout, "ok")
		return 0
	}

	if strings.TrimSpace(*password) == "" {
		fmt.Fprintf(stderr, "cordon-eval: 缺少密码：请用 -password 或环境变量 %s 提供\n", eval.EnvAdminPassword)
		return 2
	}
	if strings.TrimSpace(*outDir) == "" {
		*outDir = outDefault
	}

	client, err := eval.NewClient(*baseURL, eval.DefaultAdminUser, *password)
	if err != nil {
		fmt.Fprintf(stderr, "cordon-eval: %v\n", err)
		return 1
	}
	runner, err := eval.NewRunner(client, m, *outDir, *caseID, *baseURL)
	if err != nil {
		fmt.Fprintf(stderr, "cordon-eval: %v\n", err)
		return 1
	}
	runner.ManifestPath = *manifestPath
	runner.OnCase = func(cr eval.CaseResult) {
		cost := "n/a"
		if cr.CostKnown {
			cost = fmt.Sprintf("$%.4f", cr.CostUSD)
		}
		fmt.Fprintf(stdout, "  %s: %s", cr.CaseID, cr.Status)
		if cr.Reason != "" && cr.Status != eval.CasePass {
			fmt.Fprintf(stdout, " — %s", truncate(cr.Reason, 160))
		}
		fmt.Fprintf(stdout, " (%.1fs, tokens %d/%d, cost %s)\n",
			cr.DurationS, cr.TokensIn, cr.TokensOut, cost)
	}

	fmt.Fprintf(stdout, "manifest: %s（%d 个 case）-> %s\n", m.Name, len(m.Cases), *outDir)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	result, err := runner.Run(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "cordon-eval: %v\n", err)
		if result != nil {
			printSummary(stdout, result)
		}
		return 1
	}
	printSummary(stdout, result)
	fmt.Fprintf(stdout, "results: %s\n", runner.ResultsPath())
	fmt.Fprintf(stdout, "report:  %s\n", runner.ReportPath())
	if result.Summary.Fail > 0 || result.Summary.Error > 0 {
		return 1
	}
	return 0
}

func printSummary(stdout io.Writer, result *eval.RunResult) {
	fmt.Fprintf(stdout, "summary: pass=%d fail=%d error=%d\n",
		result.Summary.Pass, result.Summary.Fail, result.Summary.Error)
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "用法: cordon-eval -manifest <path> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "校验（-validate-only）或执行 Cordon 评测 manifest。运行模式要求")
	fmt.Fprintln(w, "ARTEX 授权范围 mode=lab，并按 case 串行执行。")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "  -manifest string")
	fmt.Fprintln(w, "        manifest 文件路径（必填）")
	fmt.Fprintln(w, "  -base-url string")
	fmt.Fprintln(w, "        ARTEX 后端地址（默认读 ARTEX_BASE_URL，再缺省 http://127.0.0.1:8787）")
	fmt.Fprintln(w, "  -password string")
	fmt.Fprintln(w, "        ARTEX 管理员密码（默认读 ARTEX_ADMIN_PASSWORD；缺失时报错）")
	fmt.Fprintln(w, "  -out string")
	fmt.Fprintln(w, "        结果目录（默认 eval/results/<UTC 时间戳>）")
	fmt.Fprintln(w, "  -case string")
	fmt.Fprintln(w, "        只跑指定 case id")
	fmt.Fprintln(w, "  -validate-only")
	fmt.Fprintln(w, "        只校验 manifest；成功时输出 ok")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "退出码：0 全部通过/仅校验；1 有 fail/error 或运行失败；2 参数错误")
}

func truncate(s string, max int) string {
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	return string(rs[:max]) + "…"
}
