# AGENTS.md

本文件是在本仓库改代码的 AI agent 的开发契约。优先级：用户当前指令 > 本文件 > 模型默认习惯。
安装、部署、升级、反向代理与使用说明见 `README.md`，本文件不重复；这里只回答：改代码时怎么动、怎么算做完、哪里会炸。

## 项目速览

ARTEX 是「LLM 多 agent 驱动的自主渗透测试系统」：一个 Go 后端同时提供 JSON API、JWT 鉴权和 SSE，并把 Next.js 静态导出的前端用 `go:embed` 内嵌成单二进制。每个任务由事件驱动的 planner 加 N 个 worker 推进，agent 能力来自外部 SDK `github.com/Autumn-27/norma`。

| 目录 | 职责 |
| --- | --- |
| `cmd/artex` | 入口：参数解析、启动顺序、退出码（75 = 请求重启换装） |
| `config` | 配置解析：`BaseDir` / `Path` / `PostgresDSN` / `SkillDir`（DSN 与 `data/`、`skills/` 路径都从这来） |
| `server` | `net/http` 路由、JWT、SSE、`Manager`/Engine 调度、内嵌 UI、日志 sink |
| `agent` | goals / planner / worker / mainagent / pentest / chat，工具与提示词目录 |
| `db` | PostgreSQL 存储（pgx，无 ORM）；启动时重跑内嵌 `schema.sql`，播种内置 agent 行与变量 |
| `traffic` | MITM 记录代理 + SQLite 流量索引（modernc 纯 Go） |
| `enrich` | 非 AI 的 DNS/HTTP 异步资产补全 |
| `guard` / `intercept` | 工具调用审批门与审计（`intercept` 含 LLM judge），不要绕过 |
| `notify` / `report` / `evidence` | 漏洞通知渠道、Markdown 报告、证据快照 |
| `llmpool` / `llmrec` / `mcphttp` | LLM 故障转移、请求录制、远程 MCP 客户端 |
| `sidequestion` / `selfupdate` | `/btw` 旁问；GitHub Release 一键更新协议 |
| `eval` / `cmd/cordon-eval` | 评测 harness：manifest 校验 + 串行 runner + 评分 + `results.json`/`report.md`；只在本地 lab 跑，结果目录默认被 ignore |
| `skills` | 运行时 skill 目录（SKILL.md + 可选 scripts），支持按功能分文件夹：`skills/<分类>/<名称>/SKILL.md`；随发布包与二进制一起分发 |
| `web` | Next.js 16 App Router + shadcn/radix + Biome 前端 |

- PostgreSQL 是唯一业务数据源；SQLite 只做 `traffic/` 的本地索引。两者都是纯 Go 驱动，构建不需要 CGO。
- 业务核心是双图：资产图（全局资产真值，按公司归属）与探索图（每任务的 goal/intent/fact/finding 血缘），靠锚点相连。详见 README「系统技术架构」。

## 环境与命令

前置：Go 1.26.3+、Node.js 22+、PostgreSQL。发布构建固定 `CGO_ENABLED=0`。
若 `go mod download` 超时（默认 proxy.golang.org 不可达），设 `GOPROXY=https://goproxy.cn,direct`。

编译与静态检查（最快的验证）：
```bash
go build ./...
go vet ./...
```

完整单二进制（内嵌前端）。干净检出没有 `server/webui/dist`，必须先导出前端，否则 `//go:embed all:webui/dist` 直接编译失败：
```bash
(cd web && npm ci && npm run build:static)   # 产出 web/out
rm -rf server/webui/dist && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
```
发布 / 跨平台打包用 `./build.sh`（`--release` 出 5 平台 zip；需要 `rsync`、`zip`），它把上面几步都做了。

前端：
```bash
cd web && npm ci          # 首次或 package.json 变更后
cd web && npm run dev     # dev server，/api 反代到后端 :8787（端口见「陷阱」）
cd web && npm run check   # Biome；提交前必跑，check:fix 自动修
```
Windows：`npm run build:static` 是 `NEXT_EXPORT=1 next build`，cmd.exe 不认前置赋值——用 Git Bash，或先 `$env:NEXT_EXPORT=1` 再 `npm run build`。`dev.sh`/`build.sh` 只能在 POSIX shell（Git Bash/WSL）跑；`start.bat` 是发布用守护入口，只启动已构建的 `artex.exe`，不负责构建。

开发运行：
```bash
./dev.sh              # 后端 :8787 + 流量代理 :8788 + next dev（端口以输出为准）
go run ./cmd/artex    # 只起后端；不带 -tags embedui 时前端返回 404
```
不要用 `./artex` 或 `start.sh` 跑开发构建：`start.sh`/`start.bat` 是正式发布的守护入口，靠退出码 75 完成一键更新与回滚。

## 完成判据

声称「做完」前必须满足：

1. `go build ./...` 与 `go vet ./...` 通过。
2. 跑受影响包的测试；触及 `db`/`server`/`agent`/`evidence` 的改动必须连真实 PostgreSQL 实跑。无 DSN 时行为不一致：`db`/`agent`/`evidence` 静默 skip、`server` 直接失败——「没起库但全绿」不算通过。
3. 声称完成前跑 `go test ./... -count=1`，标准是「相对改动前的失败集合没有新增失败」，不是「全绿」——Windows 本机存在基线失败，见「测试」。
4. 空库第一次跑全量前，先 `go test ./db/ -count=1`：`llmrec` 的用例直接查 `llm_usage`，而建表不在 `db.Open` 里（由 `EnsureLLMUsageTable` 负责），否则会报 `relation "llm_usage" does not exist`。
5. 改了 `web/` 再加 `npm run check`（Biome）；类型检查没有单独脚本，用 `npx tsc --noEmit` 或 `npm run build:static`。

一次性测试库（仅本机、仅测试；测试会 DELETE 共享表，绝不要指向任何真实部署库）：
```bash
docker run -d --rm --name artex-pg-test -e POSTGRES_PASSWORD=artex -e POSTGRES_USER=artex -e POSTGRES_DB=artex -p 127.0.0.1:5432:5432 postgres:16-alpine
export ARTEX_PG_DSN='postgres://artex:artex@127.0.0.1:5432/artex?sslmode=disable'  # PowerShell: $env:ARTEX_PG_DSN='...'
go test ./... -count=1
docker rm -f artex-pg-test   # 用完清理
```
注意：`go test` 的 CWD 是各包目录，仓库根的 `config.json` 不会被读到，连库统一用 `ARTEX_PG_DSN`。

授权范围（scope）运行时配置（进程级；策略正文永不进日志，加载失败只记脱敏后的错误）：
- 启动 flag：`-scope-mode` / `-scope-policy` / `-scope-audit`；优先级 flag > env > 缺省。flag 的相对路径按 CWD 解析，env 的相对路径按数据目录；显式 `-scope-mode off` 是应急停止——跳过策略加载、不生成默认策略、运行期 `PUT /api/scope` 返回 409（文件不动，重启去掉 flag 恢复）。默认 lab 策略只在 `lab` 且文件不存在时生成；`authorized` 不写文件（空策略=默认拒绝，避免把严格模式降级成 lab）
- `ARTEX_SCOPE_POLICY`（默认 `<data>/scope-policy.json`）；文件存在时文件里的 `mode` 优先于 env/flag（不一致时启动日志提示）
- `ARTEX_SCOPE_AUDIT`（默认 `<data>/scope-audit.jsonl`）
- `ARTEX_SCOPE_MODE`（默认 `off`；只在策略文件不存在时决定空策略的模式）
- `ARTEX_SCOPE_AUDIT_MAX_BYTES`（默认 64 MiB；到上限轮转为 `<path>.1` 单份备份，写 `0` 关闭轮转）
- `ARTEX_SCOPE_DISABLE`：内部交接变量（仅 `cmd/artex` 显式 off 时置位），不要手工设置
- 本地可执行能力准入（R4）：Agent 通过平台工具创建 MCP stdio / 自定义 `command`、`script` 工具默认拒绝，需 `ARTEX_ALLOW_AGENT_LOCAL_EXEC=1`；`ARTEX_MCP_STDIO_ALLOWLIST`（逗号分隔命令名/绝对路径）对保存与 MCP 连接启动同时生效（`server/localexec_policy.go`、`docs/safety.md` §3.4）
- 容器出站收口最小版：`deploy/lab/egress-firewall.sh`（Linux root + iptables；Docker Desktop 不适用）
- 任务创建 `targets` 预检：越界返回 400 并写 `layer=preflight` 审计（allow/跳过不写），DNS 失败仅 warning；`targets` 不参与执行（`server/scope_preflight.go`）——评测 runner 必须把 target 写进 goal，否则 agent 没有被测主机（`eval.TaskGoal`）
策略加载失败按 `off` 运行、不阻止启动。`NewManager` 会常开审计文件句柄——见「陷阱」13。

## 代码约定

- 错误：`fmt.Errorf("...: %w", err)` 包装；需要映射 HTTP 状态时用导出的 sentinel error；用户可见文案用中文。
- HTTP：响应统一走 `server/server.go` 的 `writeJSON` / `writeErr`，不要自己拼 JSON。
- 日志：`log.Printf("[tag] ...")`（`[pg]` `[engine]` `[traffic]` `[auth]` …），中文、可读——日志会进日志页和 SSE，是用户可见界面的一部分。
- 上下文：请求级工作用 `r.Context()`；agent 长任务刻意脱离请求生命周期（绑到 server ctx）。取消必须带具名原因：`context.WithCancelCause` + `agent.AbortCause`（见 `agent/cancelcause.go`）；裸 `cancel()` 会丢掉界面上展示的中断原因。
- 数据库：`database/sql` + pgx；原始 SQL，PG 用 `$n`，`traffic/` 的 SQLite 用 `?`；手写事务记得 `defer tx.Rollback()`；并发抢占用 `FOR UPDATE` / `SKIP LOCKED`。
- 咨询锁保留键：7337741001（schema 迁移）、7337741002（跨包测试）、7337741003（company scope）、7337741004（finding evidence）、7337741010（复测）。这是手工约定，只有 `db/company_lock_test.go`、`db/finding_traffic_archive_test.go` 校验部分组合，别指望测试兜底；新增锁取别的值。
- server ↔ agent 用包级钩子装配：`agent.PromptOverride`、`ToolResolve`、`ToolAugment`、`WrapupOverride`、`FindingTrafficBindingEnabled`；nil 表示功能关闭，写测试要保存/恢复。
- 新增内置 agent / 工具 / 提示词的落点：`db/db.go` 的 `builtinAgents`（行 + 变量）、`agent/toolcatalog.go`（工具定义，启动时 `server/assembly.go` 的 `wireTools` 播种）、`agent/promptcatalog.go`（默认提示词，`seedPrompts` 播种）。DB 只存可编辑副本，工具 handler 永远在代码里。
- skill 的文件发现/解析统一走 `server/skillfs.go`（`walkSkillDirs` / `loadSkills` / `resolveSkillDir`）：支持任意深度分类目录，且只把 `SKILL.md` 当 skill。不要换回 norma 的 `skill.LoadDir`——它只扫一层，还会把 skill 目录里的 `README.md` / `SCENARIOS.md` 变成假 skill。skill 名 = 目录 basename，是 `agent_skill_visibility` 的键：分类目录可随便改名移动，但不同分类下不要重名。
- 命名：PG handler 前缀 `pgXxx`、skill 文件 handler 前缀 `fsXxx`；agent 工具名与 JSON 字段用 snake_case。
- 注释写「为什么」；踩坑类的历史原因值得保留。

## 测试

- 同包测试（`*_test.go`），表驱动 + `t.Run`；中文子测试名正常。
- 文件系统与 SQLite 测试用 `t.TempDir()`，不写死路径。
- 需要 PG 的测试：`db`/`agent`/`evidence` 用 `t.Skipf`，`server` 无 DSN 会直接失败；`db`/`agent`/`server`/`evidence`/`llmrec` 的 `TestMain` 用 `pg_advisory_lock(7337741002)` 串行化共享库，别删；新包操作 PG 时照抄 `db/testmain_test.go`。**锁必须早于 `db.Open`**：`db.Open` 每次都会重跑 `schema.sql`，DDL 落在锁外会和并行包的读写抢表锁，偶发 `deadlock detected (40P01)`。
- 测试共享真实库并自行清理，不要依赖执行顺序。
- 关闭 `*db.DB` 用 `t.Cleanup(func() { d.Close() })`，不要 `defer d.Close()`：`defer` 在测试函数返回时先跑、早于所有 `t.Cleanup`，删行的清理就打在已关闭的连接上、错误被静默丢弃，固定名数据（如 `llm_profiles` 的 `t-pool-*`）会永久残留，同一个库跑第二轮直接撞唯一键。注意 `go test ./db/` + `go test ./...` 就是同一库跑两轮，本地复现前先重建一次性测试库。
- Windows 已有失败（动手前先跑一遍记录基线）：`evidence` 的目录 fsync 报 `sync ...: Access is denied`，并连带 `server` 的 finding-traffic 用例失败；`TestSkillRelPath` 期望 `/` 但 Windows 返回 `\`。除非改动就在对应链路（evidence / traffic 证据绑定 / skill 路径），否则不要顺手修，也不要把它算作回归。`gofmt -l` 同理：CRLF 检出会把本次改动的 CRLF 文件（如 `server/dto.go`）报为未格式化，勿为此整文件重写行尾。
- 前端另有少量 `node:test` `.mjs`（`web/src/lib/*.test.mjs`），未接入 npm/CI；改对应模块时手动跑。Biome 基线本身非零，且 `format` 诊断随 CRLF/LF 检出变化（Windows CRLF 检出更多）；判据是改动文件无新增 error，别拿工作树数字当基线。
- 评测 harness 不依赖靶场：`go test ./eval/... ./cmd/cordon-eval -count=1 -race`（fake client + httptest）。真实跑 `go run ./cmd/cordon-eval -manifest eval/manifests/<set>.json` 要 lab 起来、scope `mode=lab` 和 `ARTEX_ADMIN_PASSWORD`；每份 manifest 实跑 ≤2 次（单次 ~2–7 分钟、~1M token）。

## 陷阱（会静默出错或破坏启动）

1. 生成物不要手改：`server/webui/dist`、`web/out`、`web/src/lib/preferences/theme.ts` 的 `generated:themePresets` 块、`web/src/components/ui`（shadcn vendored，Biome 已排除）。theme 块由 `npm run generate:presets` 生成，`web/.husky/pre-commit` 会重生成并 `git add`；hook 需在 `web/` 跑一次 `npm ci` 接线（`prepare` 为 `cd .. && husky web/.husky`），未接线时 hook 不生效。
2. `db/schema.sql` 每次启动重跑：新增 DDL 必须幂等（`IF NOT EXISTS` / `OR REPLACE`），否则所有实例启动失败。
3. `docs/` 大部分仍被 `.gitignore` 忽略，只放行面向使用者的文档（`architecture.md` / `safety.md` / `eval.md` / `upstream.md` / `scope-design.md` / `scope-api.md` / `release.md` / `retro.md`）；`docs/images/` 只放行图片（`png/gif/jpg/jpeg/webp/svg`，单个 ≤5MiB，超限由 `scripts/check-docs-images.sh` 在 pre-commit 拦截，`ARTEX_MAX_IMAGE_MB` 调上限、`ARTEX_SKIP_IMAGE_SIZE_CHECK=1` 临时跳过）；`docs/finding-traffic-evidence.md` 是上游已跟踪的流量证据说明（由 `docs/漏洞流量证据.md` 重命名）；周计划/周报/设计稿只留本地（`/docs/week*.md` 规则在 `.gitignore` 末尾保证 last-match 优先级）。代码注释里的 `docs/§x` 多半不在仓库里——别去找，也别改这些引用。
4. 版本号来自 `-ldflags -X main.version`（`build.sh` 用 `git describe` 并去掉 `v` 前缀）；`web/package.json` 的版本与产品版本无关。
5. `jwt.key` 在可执行文件旁（不是 `data/`）；`data/` 是运行态（流量 SQLite、CA 私钥、上传、transcript）。两者都被 `.gitignore` 忽略：永不提交、不要删除。
6. 前端是 `output: "export"` 静态导出，没有 Node 运行时：不要引入 server actions、依赖请求的 Route Handler、`next/image` 优化等动态特性；要后端能力就调 `/api`。
7. dev 下 SSE 直连 `:8787`（`web/src/lib/api.ts`），不要让它走 Next `/api` 反代（会缓冲导致收不到事件）；token 走 `?token=`。
8. `web/src/proxy.ts` 是 Next 16 的鉴权 guard（middleware 改名而来），不是网络代理；生产由 Go 直接服务静态文件，它不会执行，鉴权靠后端 `/api` 与客户端守卫。
9. 遗留命名不要顺手改：`AUTOPENTEST_API`（dev 后端地址覆盖）、`artex_token`（cookie 名）。
10. 启动没有默认 DSN：用 `ARTEX_PG_DSN` 或 `config.json`。复制 `config.example.json` 后必须改 `database`（示例端口 5433、密码为空）和 `skill_dir`（示例是 `/opt/artex/skills`），照抄会启动失败或写错路径。
11. 内置工具/提示词的 seed 是 first-insert-only（`db/tools.go` 的 `SeedTool`、`db/config.go` 的 `SeedPromptIfEmpty`）：改代码默认值不会更新已有库，要写一次性迁移（改默认描述/schema 用 `RefreshToolDefaults`，改默认绑定用 `RemoveAgentFromTool`；`UpsertToolForce` 是重置、会覆盖用户编辑；提示词侧参考 `server/orchestration.go` 带 settings flag 的 reseed 逻辑），或接受只对新库生效。
12. `dev.sh`/README 写的前端 `:5173` 并没有真正设置：`web/package.json` 的 `dev` 只有 `next dev`，未设 `PORT`，实际默认 3000；以启动输出为准，要固定端口用 `PORT=5173 npm run dev`。
13. `NewManager` 会在数据目录常开 `scope-audit.jsonl` 句柄（审计 sink）。Windows 不允许 unlink 打开中的文件：任何「建了 Manager 不 Close」的测试/工具都会让 `t.TempDir()` 的 RemoveAll 报 `The process cannot access the file ...`。测试里用 `t.Cleanup(func() { _ = m.Close() })`，且要注册在 `t.TempDir()` 之后（LIFO 才能先关句柄再删目录）。

## 安全与合规（硬边界）

- 本仓库是攻击性安全工具：只在本地隔离环境或 mock/演示模式下验证；不要向真实线上系统发请求，不要给测试或示例加真实外联、扫描逻辑。
- 不提交 `.env`、`config.json`、`jwt.key`、`data/`、真实流量与漏洞证据。
- AGPL-3.0：分发衍生作品须同样以 AGPL-3.0 开源。

## 提交

- 提交信息遵循仓库历史：Conventional Commits + 中文摘要，如 `feat(db): ...`、`fix(web): ...`、`docs(readme): ...`；scope 用包名或子系统。
- 默认只改工作区，不自动 `git commit` / `git push`，除非用户当次明确要求；不要 revert 用户未提交的改动。

## 维护

- 改构建/测试命令、目录结构、schema 或生成流程时，同一提交更新本文件。
- 本文件目标 ≤150 行：新坑并入「陷阱」，长内容放 README 或代码注释，用指针引用。
