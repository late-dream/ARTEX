// Command artex runs the ARTEX backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/scope"
	"github.com/Autumn-27/artex/selfupdate"
	"github.com/Autumn-27/artex/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

// ARTEX_SCOPE_* 是 Manager 侧第 3 周已经定义的进程级配置契约。本程序新增的
// -scope-* flag 不直接改 NewManager 签名（那会波及它的全部调用点与测试夹具），
// 而是把解析结果写回这组环境变量，交给 Manager 现有的 initScope 消费——这样
// flag 与 env 走完全相同的路径，语义天然一致。
const (
	envScopeMode   = "ARTEX_SCOPE_MODE"
	envScopePolicy = "ARTEX_SCOPE_POLICY"
	envScopeAudit  = "ARTEX_SCOPE_AUDIT"
	// envScopeDisable 是内部交接变量：只有显式 -scope-mode=off 才置 "1"，
	// Manager 看到它时跳过策略文件加载（文件保持原样）。与 server/manager.go
	// 的 envScopeDisable 常量必须保持一致。
	envScopeDisable = "ARTEX_SCOPE_DISABLE"
)

const banner = `
    _    ____ _____ _______  __
   / \  |  _ \_   _| ____\ \/ /
  / _ \ | |_) || | |  _|  \  /
 / ___ \|  _ < | | | |___ /  \
/_/   \_\_| \_\|_| |_____/_/\_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI 自主渗透测试系统")
	fmt.Printf("  版本 %s  ·  %s/%s  ·  %s  ·  监听 %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol — the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) — so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	os.Exit(run())
}

func run() int {
	var (
		addr    = flag.String("addr", ":8787", "HTTP listen address")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		// 授权范围（RoE）启动开关。空串表示"未显式指定"，按 env → 缺省 回退；
		// 显式 -scope-mode=off 是应急停止（见 resolveScopeBootstrap）。
		scopeMode   = flag.String("scope-mode", "", "授权范围模式 off/lab/authorized（默认读 "+envScopeMode+"，再缺省 off）")
		scopePolicy = flag.String("scope-policy", "", "授权范围策略文件（默认读 "+envScopePolicy+"，再缺省 <data>/scope-policy.json；相对路径按当前工作目录解析）")
		scopeAudit  = flag.String("scope-audit", "", "授权范围审计文件（默认读 "+envScopeAudit+"，再缺省 <data>/scope-audit.jsonl；相对路径按当前工作目录解析）")
	)
	flag.Parse()

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying. Must run before we open
	// the stores or bind a port — this may end with "exit and let the start script
	// relaunch me", and there is no point paying for either first.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] 配置文件: %s", cfgPath)
	} else {
		log.Printf("[config] 配置文件: %s (不存在 — 将仅尝试环境变量 ARTEX_PG_DSN)", cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	// 授权范围（RoE）启动配置：flag > ARTEX_SCOPE_* > 缺省；解析结果写回环境
	// 变量交给 Manager（原因见 installScopeBootstrap）。默认 lab 策略只在
	// "非 off 且文件不存在"时生成，且绝不覆盖手改过的策略文件。
	boot := resolveScopeBootstrap(*scopeMode, *scopePolicy, *scopeAudit, *dataDir)
	if boot.ModeInvalid {
		log.Printf("[scope] %s=%q 不是 off/lab/authorized，按 off 运行", boot.ModeSource, boot.Requested)
	}
	installScopeBootstrap(boot)
	ensureDefaultScopePolicy(boot)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	// 生效状态以 Manager 实际加载的结果为准：策略文件存在时文件里的 mode
	// 优先于 flag/env（第 3 周契约），所以这里不能直接打印 boot.Mode。
	if rt := mgr.Scope(); rt != nil {
		effective := rt.Policy().Mode
		log.Printf("[scope] mode=%s policy=%s digest=%s", effective, mgr.ScopePath(), rt.Digest())
		switch effective {
		case scope.ModeLab:
			log.Printf("[scope] ===== LAB 模式已启用：仅限本地隔离靶场，越界请求会被拦截并写入审计（回退：-scope-mode off）=====")
		case scope.ModeAuthorized:
			log.Printf("[scope] ===== AUTHORIZED 模式已启用：默认拒绝，仅放行策略里的 allow 规则（回退：-scope-mode off）=====")
		}
		// 文件里写了 mode 时它是权威来源（第 3 周契约），flag/env 只负责"文件
		// 不存在时"的默认值。两者不一致必须显式提示，否则操作者会以为 flag 生效。
		if effective != boot.Mode && boot.Mode != scope.ModeOff {
			log.Printf("[scope] 注意：启动配置 %s=%s 未生效，策略文件里的 mode=%s 优先；如需切换请编辑策略文件后重启", boot.ModeSource, boot.Mode, effective)
		}
		if mgr.ScopeDisabled() {
			log.Printf("[scope] 运行期策略保存已锁定：显式 off 期间 PUT /api/scope 返回 409，重启去掉 -scope-mode off 即恢复")
		}
	}

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill 目录: %s", skillDir)
	srv := server.New(ctx, mgr, skillDir, *dataDir, config.BaseDir())
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("ARTEX %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Two ways out: a signal (normal stop → exit 0, the start script stops looping)
	// or a staged update / rollback (→ exit 75, the script relaunches us and the
	// bootstrap above installs the new build).
	code := 0
	select {
	case <-ctx.Done():
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return code
}

// scopeBootstrap 是启动前解析好的授权范围配置（flag/env/缺省合并后的结果）。
type scopeBootstrap struct {
	Mode        scope.Mode
	Requested   string // 归一前的模式原文，仅用于日志
	ModeSource  string // 模式来源（"-scope-mode" 或环境变量名），仅用于日志
	ModeInvalid bool   // 来源写了非法模式，已按 off 处理
	PolicyPath  string // 绝对路径
	AuditPath   string // 绝对路径
	// ExplicitOff 表示命令行显式传了 -scope-mode=off：跳过策略文件加载。
	ExplicitOff bool
}

// resolveScopeBootstrap 按 flag > 环境变量 > 缺省 解析授权范围配置。
//
// 相对路径的基准是刻意区分的：命令行 flag 里的相对路径按**当前工作目录**解析
// （操作者在 shell 里输入相对路径的直觉），ARTEX_SCOPE_* 里的相对路径按**数据
// 目录**解析（第 3 周契约，Manager 的 scopeEnvPath 同款）。两者最终都写成绝对
// 路径交给 Manager，所以 Manager 侧不需要知道区别，也不会受进程 CWD 影响。
func resolveScopeBootstrap(flagMode, flagPolicy, flagAudit, dataDir string) scopeBootstrap {
	dir := dataDir
	if abs, err := filepath.Abs(dataDir); err == nil {
		dir = abs
	}

	rawMode := strings.TrimSpace(flagMode)
	source := "-scope-mode"
	if rawMode == "" {
		rawMode = strings.TrimSpace(os.Getenv(envScopeMode))
		source = envScopeMode
	}
	mode, modeOK := parseScopeMode(rawMode)

	b := scopeBootstrap{
		Mode:        mode,
		Requested:   rawMode,
		ModeSource:  source,
		ModeInvalid: rawMode != "" && !modeOK,
		PolicyPath:  resolveScopePath(flagPolicy, envScopePolicy, dir, "scope-policy.json"),
		AuditPath:   resolveScopePath(flagAudit, envScopeAudit, dir, "scope-audit.jsonl"),
	}
	// 只有"显式敲了 -scope-mode=off"才是应急停止。默认解析出的 off 必须保持
	// 第 3 周"策略文件优先"的语义：否则现有 lab 部署（有策略文件、不带 flag
	// 启动，如 start.bat/start.sh）会被一次普通重启静默关掉。
	b.ExplicitOff = strings.TrimSpace(flagMode) != "" && modeOK && b.Mode == scope.ModeOff
	return b
}

// parseScopeMode 归一模式值。空串按 off（未配置策略时的兼容缺省）；未知值
// 返回 false，由调用方告警后按 off 运行——拼错不能悄悄放宽范围。
func parseScopeMode(raw string) (scope.Mode, bool) {
	switch scope.Mode(strings.ToLower(strings.TrimSpace(raw))) {
	case "", scope.ModeOff:
		return scope.ModeOff, true
	case scope.ModeLab:
		return scope.ModeLab, true
	case scope.ModeAuthorized:
		return scope.ModeAuthorized, true
	default:
		return scope.ModeOff, false
	}
}

// resolveScopePath 解析 flag/env 里的路径；缺省落在数据目录下。
//
// flag 显式给出的相对路径按进程 CWD 解析（CLI 习惯），env 里的相对路径按数据
// 目录解析（第 3 周契约）——这正是 week4 验收命令 `-scope-policy .\data\...`
// 不会误落到 `<data>\data\...` 的原因。
func resolveScopePath(flagValue, envName, dir, fallback string) string {
	if raw := strings.TrimSpace(flagValue); raw != "" {
		if filepath.IsAbs(raw) {
			return filepath.Clean(raw)
		}
		if abs, err := filepath.Abs(raw); err == nil {
			return abs
		}
		return filepath.Clean(raw)
	}
	raw := strings.TrimSpace(os.Getenv(envName))
	if raw == "" {
		return filepath.Join(dir, fallback)
	}
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw)
	}
	return filepath.Join(dir, raw)
}

// installScopeBootstrap 把解析结果写回环境变量，交给 Manager 的 initScope。
//
// 为什么用 env 过渡而不是给 NewManager 加参数：Manager 的 scope 配置本来就只
// 从环境变量读（第 3 周契约），加参数要同步改签名、调用点和全部测试夹具；env
// 交接让 flag 与 env 走完全相同的路径，Manager 侧逻辑不变。代价是这些变量会
// 被 agent 子进程继承——里面只有路径和模式，没有策略正文。
func installScopeBootstrap(b scopeBootstrap) {
	setEnv := func(name, value string) {
		if err := os.Setenv(name, value); err != nil {
			log.Printf("[scope] 写入环境变量 %s 失败: %v", name, err)
		}
	}
	setEnv(envScopeMode, string(b.Mode))
	setEnv(envScopePolicy, b.PolicyPath)
	setEnv(envScopeAudit, b.AuditPath)
	if b.ExplicitOff {
		setEnv(envScopeDisable, "1")
		return
	}
	// 清掉可能从父进程继承的旧值：是否禁用只由本次显式 flag 决定，残留值
	// 不能让一次普通启动变成 hard-off。
	if err := os.Unsetenv(envScopeDisable); err != nil {
		log.Printf("[scope] 清除环境变量 %s 失败: %v", envScopeDisable, err)
	}
}

// ensureDefaultScopePolicy 只在 `-scope-mode lab` 且策略文件不存在时写入默认 lab 策略。
//
// 为什么不是"任何非 off 模式都写 lab 策略"：策略文件里的 mode 优先于 flag/env
// （第 3 周契约），如果 authorized 首启也写一份 mode=lab 的文件，用户显式选择的
// 严格模式会被静默降级成 lab（放行私网），只剩一条启动日志提示。authorized 的
// 语义是"默认拒绝、只放行显式 allow"，空策略恰好就是它，因此这里不生成文件。
//
// 只在首次启动写、绝不覆盖（WritePolicyIfAbsent 的契约）：这是默认值，不是
// 策略保存入口，手改过的策略不能被重启悄悄改回去。写失败不阻止启动：Manager
// 找不到文件时会按 ARTEX_SCOPE_MODE 构造空 lab 策略，lab 语义仍在（允许私网、
// 拒绝公网），只是没有显式的 allow/deny 清单。
func ensureDefaultScopePolicy(b scopeBootstrap) {
	if b.Mode == scope.ModeOff {
		return
	}
	if b.Mode == scope.ModeAuthorized {
		log.Printf("[scope] mode=authorized 且策略文件不存在：不生成默认策略（空 authorized 策略即默认拒绝），请按需写入 allow 规则")
		return
	}
	created, err := scope.WritePolicyIfAbsent(b.PolicyPath, scope.DefaultLabPolicy())
	switch {
	case err != nil:
		log.Printf("[scope] 生成默认 lab 策略失败（继续以 mode=%s 启动）: %v", b.Mode, err)
	case created:
		log.Printf("[scope] 已生成默认 lab 策略，请按需修改: %s", b.PolicyPath)
	default:
		log.Printf("[scope] 策略文件已存在，保持不覆盖: %s", b.PolicyPath)
	}
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
