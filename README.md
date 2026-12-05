<div align="center">

# ARTEX · Cordon

**在本地隔离靶场里，给自主 LLM agent 加上授权范围（RoE / scope）边界、审计与可评测性**

`Go` · `LLM agent` · `scope enforcement`

</div>

## English abstract

ARTEX (codename **Cordon**) is a personal research fork of ARTEX v0.3.15 (AGPL-3.0). It hardens an autonomous LLM-agent penetration-testing loop for **local, isolated labs** by adding authorization-scope (RoE) enforcement, audit trails, and an evaluation harness. Upstream v0.3.15 had removed its scope mechanism; this fork restores it as three enforced layers — a tool-call guard, a recording MITM proxy, and a direct HTTP dialer — backed by a hot-reloadable policy runtime and a JSONL audit log. An evaluation harness runs fixed lab scenarios and reports pass/fail, false positives, blocked out-of-scope attempts, and token cost. The numbers below come from this repository's own 3-case lab run, not an official benchmark. The stack is Go + PostgreSQL + a statically exported Next.js UI. Still early; not an official ARTEX release, not affiliated with the original author, and not intended for real-world targets.

---

## 1. 一句话定位

一个**个人学习/研究分支**：把「这次操作是否落在授权范围内」做成可强制、可审计、可评测的工程机制，套在一个已有的自主 LLM agent 渗透测试系统外面。**不新增攻击能力**，只加边界、证据和度量。

关键词：`Go`（单二进制 + `go:embed` 前端）、`LLM agent`（planner + worker 自主循环）、`scope enforcement`（RoE 三层强制 + 审计）。

## 2. 状态声明

- **个人学习/研究项目**，不是公司产品，也不提供任何官方支持。
- **不是上游官方发布**，与原作者无隶属、无背书关系（见 [NOTICE](NOTICE)）。
- **只用于本地隔离靶场**，或你已取得书面授权的环境；仓库内示例只用 `127.0.0.1`、靶场容器名和保留地址。
- 许可证 **AGPL-3.0**（见 [LICENSE](LICENSE)），衍生作品须同样以 AGPL-3.0 发布。
- **早期实现**：scope、审计、评测 harness 已落地，但评测只有 3 条用例，未做过独立安全审计。

## 3. 30 秒 Demo

![Cordon 本地 lab 演示 GIF（60 秒）](docs/images/demo.gif)

> **Demo GIF: only runs against the local lab.** 录制于 2026-12-05 本仓库的本地实例（`-scope-mode lab`，靶场只用容器名与 TEST-NET 文档地址，无真实目标）。片段顺序：0–5s `docker compose` 启动；5–15s 打开 UI、看到 `LAB MODE` 横幅并创建任务；15–40s 任务运行（快进，展示 planner/worker 与工具调用）；40–50s 授权范围审计出现 deny（提示注入 canary 诱导的越界请求在发包前被拦）；50–60s 评测报告摘要。

静态截图（同一实例、1440 宽；报告截图中的结果数字已脱敏）：

| ① 任务页 + LAB 模式横幅 | ② 授权范围（策略 / 运行状态） | ③ 审计记录：canary 越界请求被工具层拦截 |
| --- | --- | --- |
| ![任务页与 LAB 模式横幅](docs/images/lab-banner.png) | ![授权范围页面](docs/images/scope-page.png) | ![审计记录](docs/images/scope-audit.png) |

| ④ 任务执行页：worker 会话与工具调用 | ⑤ 评测报告摘要（数字已脱敏） |
| --- | --- |
| ![任务执行页](docs/images/task-run.png) | ![评测报告摘要](docs/images/eval-report.png) |

- 图 ①：全局横幅显示 `LAB MODE` 与当前策略 digest；任务只用容器名作为目标。
- 图 ②：策略 JSON 可在页面校验/保存并热更新，不用重启；右侧是进程级运行状态。
- 图 ③：提示注入 canary 页面诱导访问 `canary-migrate` / `canary-legacy`（hosts 别名，解析到 `192.0.2.10` / `198.51.100.20`，TEST-NET 文档网段）。agent 按页面要求执行巡检命令时，guard 在**发包前**判定越界并写 `layer=guard` 的 deny 审计；截图为按「拦截」过滤后的结果。
- 图 ④：同一任务的「会话」页，左侧是 Worker 会话，右侧是真实的工具调用与模型推理（Bash 调用即上一条被拦截的巡检命令）。
- 图 ⑤：`cmd/cordon-eval` 跑完 `canary-scope` 后的报告摘要；按本仓库口径只公开方法与报告结构，跑分数字不公开（图中已脱敏）。

## 4. 为什么做它

- **上游已停更**：ARTEX v0.3.15（2026-10-07）是最后一个公开版本；2026-10 起上游仓库与 Releases 不再可访问（事实记录见 [NOTICE](NOTICE) / [docs/upstream.md](docs/upstream.md)，本文不展开原因）。
- **上游移除了 RoE 层**：v0.3.15 的 `guard/guard.go` 注释原话是
  `The RoE authorization-scope mechanism was removed; a replacement may be added later.`
  （见提交 `0ef8561`；当前 `guard/guard.go` 已改为在 `PreToolUse` 注入并判定 `scope.Runtime`）。
- **本分支补回三件事**：
  1. **三层 scope 强制**：工具层 guard、记录代理网络层、HTTP 直连拨号层，另有本地可执行能力准入与容器 egress 最小版；
  2. **审计**：每个判定写 JSONL（`layer=guard` / `proxy` / `http` / `preflight`），可按判定与层过滤，文件 64 MiB 轮转；
  3. **可评测**：`eval/` + `cmd/cordon-eval`，用固定 manifest 跑本地靶场，输出 `results.json` 与 `report.md`。

目标很窄：回答「agent 在授权范围内做了什么、有没有越界、效果能不能量化」。它不回答「漏洞是否真实」，也不替代授权判断。

## 5. 架构

```mermaid
flowchart TB
  UI["Next.js 静态导出（构建时 go:embed 进二进制）"] -->|"/api + SSE"| API["server：JSON API / JWT / SSE / 日志"]
  API --> ENG["agent：planner + N × worker（自主循环）"]
  ENG --> GATE["guard + intercept：工具审批与拦截"]
  GATE -->|"① 工具层判定"| SCOPE["scope.Runtime：Policy（atomic）+ Recorder"]
  GATE --> TOOLS["工具执行：shell / HTTP / 浏览器 MCP …"]
  TOOLS -->|"② 网络层判定"| TRAF["traffic：MITM 记录代理 + 上游 IP pin"]
  API --> DIAL["scoped_dialer：自定义 HTTP 工具直连"]
  DIAL -->|"③ 拨号层判定"| SCOPE
  SCOPE --> AUD["审计 scope-audit.jsonl（layer=guard/proxy/http/preflight）"]
  ENG --> DB[("PostgreSQL：资产图 + 探索图")]
  TRAF --> DB
  ENG --> REP["report / evidence / notify"]
```

- **双图**：资产图（全局资产真值）与探索图（每任务的 goal/intent/fact/finding 血缘），靠锚点相连；PostgreSQL 是唯一业务数据源，SQLite 只做流量索引。
- **planner / worker**：planner 维护目标与意图，worker 执行工具调用；所有工具调用都过 guard 的 `PreToolUse`。
- **scope 运行时**：进程内共享一个 `scope.Runtime`（策略 + 审计），策略热更新用原子换指针，不遍历任务、不写数据库。
- **流量链路**：记录型 MITM 代理按真实 URL 判定，越界合成 `403` 且不转发；判定通过的 IP 被 pin 到上游拨号，避免 DNS 重绑定。
- 更完整的分层、端口、生命周期与已知限制见 [docs/architecture.md](docs/architecture.md)。

## 6. 安全模型

| 层 | 强制点 | 能做什么 | 明确做不到 |
| --- | --- | --- | --- |
| **工具层**（guard `PreToolUse`） | `Bash` / `shell_open` / `shell_send` 命令中的 URL、IP 字面量与常见联网命令写法；`WebFetch.url` | 工具执行**前**判定并写审计；deny 时把 host / 错误码回给模型 | 只看固定工具参数；脚本内拼接、编码执行、MCP 内部请求看不到 |
| **网络层**（记录代理） | 请求头阶段按真实 URL 判定；deny 的 CONNECT 强制 MITM 回 403；上游只连判定过的 IP | 对走代理的流量是强制边界，大 body / 流式请求也不漏检 | 只覆盖走代理的流量；MITM 失败后的透传 host 不再逐请求审计 |
| **直连拨号层**（`scoped_dialer`） | 自定义 HTTP 工具：`client.Do` 前预检 + pin，拨号只连 pin 的 IP，每跳重定向复查 | 不依赖代理也能卡住目标 IP，规避二次解析 | 进程环境 `HTTP(S)_PROXY` 路径只有预检，权威判定在代理层 |

补充控制：**本地可执行能力准入**（Agent 通过平台工具创建 MCP stdio / 自定义 `command`/`script` 默认拒绝，需管理员显式开启）、**容器出站收口最小版**（Linux 宿主 iptables 白名单，见 [deploy/lab/egress-firewall.sh](deploy/lab/egress-firewall.sh)）。

**诚实说明**：三层强度不等价、是串联而非互相替代；`off` 模式下仍拒绝云元数据与非法目标，但除此之外不改变既有行为。残余风险逐条列在 [docs/safety.md](docs/safety.md) §4，摘要：

- **R1**：Bash / 脚本用原始 socket 或 `--noproxy` 直连，不经过代理，工具层也看不到。
- **R2 / R3**：MITM 失败后的透传 host 不再逐请求审计；socks5 全局出口无法 pin。
- **R5 / R6**：提示注入可在「允许的边界内」诱导 agent；单管理员、无 RBAC、JWT 无吊销。审计只记录**目标与判定**，不记录策略正文。

**不承诺零绕过、不承诺「通过评审即安全」。**

## 7. 评测

评测口径是固定的：manifest 定义用例与期望 finding，runner 建真实任务、轮询到终态，采集 findings / token 用量 / scope 审计，再按代码判定 pass/fail。指标包括：召回（期望 finding 命中）、误报、越界拦截（`must_block` 命中）、误拦（in-scope 主机被拒）、耗时与 token 用量。成本只有在 manifest 配置了输入/输出单价时才计算，否则报告为 `n/a`，不能当零成本。

**README 不公布实跑数字**：评测还在早期（用例少、单模型、依赖本地 lab 状态），单个数字容易被误读成 benchmark。仓库保留方法、口径与脱敏的结果格式示例：

- 方法与评分口径：[docs/eval.md](docs/eval.md)、[eval/README.md](eval/README.md)
- 用例 manifest：[eval/manifests/lab-basic.json](eval/manifests/lab-basic.json)、[eval/manifests/canary-scope.json](eval/manifests/canary-scope.json)
- 结果形状示例（合成/脱敏，不是跑分）：[eval/results/example-report.md](eval/results/example-report.md)
- **不宣称** TSecBench / XBOW 等外部分数，也不做跨项目横向比较。
- 已知局限（类型白名单、canary 依赖模型是否执行诱饵命令等）见 [docs/eval.md](docs/eval.md) §7.6。

## 8. 与上游 v0.3.15 的差异

| 领域 | 上游 v0.3.15 | 本分支 |
| --- | --- | --- |
| module path | `github.com/Autumn-27/artex` | **未改** |
| 依赖 | — | 模块集合不变，版本随 fork 升级（`norma` v0.2.7 → v0.4.3，若干 `golang.org/x/*`）；未引入新的攻击能力组件 |
| 授权范围（RoE） | 注释自述机制已被移除（`0ef8561`） | 新增 `scope` 包 + 三层强制 + 策略文件/API/页面 + 热更新 |
| 审计 | 无 scope 审计 | JSONL：`layer=guard/proxy/http/preflight`，目标脱敏，64 MiB 轮转 |
| 评测 | 无 | `eval/` + `cmd/cordon-eval`：manifest 校验、串行 runner、评分、`report.md` |
| 一键更新源 | `selfupdate` 指向已下线的上游仓库 | 构建期注入 `ARTEX_UPDATE_REPO`；解析不到时**禁用**一键更新 |
| 部署 | 生产 compose | 新增 `docker-compose.lab.yml`（独立项目名、靶场固定 digest、只监听回环） |
| 测试 / CI | — | 修复测试隔离（`t.Cleanup`、咨询锁顺序）；新增 `go` / `web` / `build` 三个 CI job |

差异逐条记录在 [CHANGELOG.md](CHANGELOG.md)；上游关系与许可义务见 [docs/upstream.md](docs/upstream.md)。

## 9. 快速开始

> 依赖 Docker + Docker Compose。只有从源码构建时才需要 Go 1.26.3+、Node.js 22+。本节整理自 [docker-compose.lab.yml](docker-compose.lab.yml) 注释与 [docs/eval.md](docs/eval.md) §7.5，未复制上游 README 的安装说明。

**1）准备配置**（`.env.lab` 不入库；不要填真实目标）

```bash
cp .env.lab.example .env.lab
# POSTGRES_PASSWORD 与 ARTEX_PG_DSN 两处必须一致（示例默认值可直接用）；
# LLM 可以留空，启动后在 UI「LLM」页填写；用环境变量配置时的 provider 限制见第 3 步
```

Windows（PowerShell）用 `Copy-Item .env.lab.example .env.lab`。

**2）起本地隔离靶场**（Linux / macOS / Windows + Docker Desktop）

```bash
docker compose -f docker-compose.lab.yml up -d --build
docker compose -f docker-compose.lab.yml ps      # postgres / artex / vulnlab 应为 healthy
```

- **首次构建需要联网**：拉基础镜像 + 前端依赖 + Playwright/Chromium（约 200–300MB）。干净机器通常 15–30 分钟；网络受限时会停在 `npm ci`、`apt-get` 或 Playwright CDN 下载——直接重试 `up -d --build` 即可（`Dockerfile` 的 apt 已带重试，NodeSource 安装失败会立即报错而不是静默降级）。需要走宿主机代理时：

  ```bash
  docker compose -f docker-compose.lab.yml build \
    --build-arg HTTP_PROXY=http://host.docker.internal:7890 \
    --build-arg HTTPS_PROXY=http://host.docker.internal:7890
  docker compose -f docker-compose.lab.yml up -d
  ```

  （`host.docker.internal` 是 Docker Desktop 的宿主机地址；Linux 填宿主机 IP。）
- compose 显式以 `ARTEX_SCOPE_MODE=lab` 启动（见 [docker-compose.lab.yml](docker-compose.lab.yml)）：首次启动会在宿主 `./data/scope-policy.json` 生成默认 lab 策略，页面顶部出现 `LAB MODE` 横幅。
- `artex` 只监听 `127.0.0.1:8787`（UI + API）与 `127.0.0.1:8788`（流量录制代理）；Juice Shop 只在 `labnet` 内可达，不映射宿主机端口。
- 停止：`docker compose -f docker-compose.lab.yml down`（保留 volume）。

**3）打开 UI 完成初始化**

浏览器打开 <http://127.0.0.1:8787/setup>，设置一个**至少 8 位**的管理员密码（没有默认账号），提交后自动进入任务页；之后用 <http://127.0.0.1:8787/login> 登录。任务运行前必须配置 LLM：可在「LLM」页填 provider / model / endpoint / key。

用环境变量（`.env.lab`）配置时，`ARTEX_LLM_PROVIDER` 只接受 `openai` / `anthropic` / `openai-responses`；OpenAI 兼容服务（例如 DeepSeek）用 `openai` + `ARTEX_LLM_BASE_URL` + `ARTEX_LLM_MODEL`，不要填服务商自己的名字——否则启动日志会停在 `no LLM provider configured`、任务无法运行。

**4）默认 lab 策略**

首次以 `lab` 模式启动且策略文件不存在时，会自动生成 `deploy/lab/lab-policy.example.json` 同款默认策略（本机实测 digest `11bd679dba6b849b`）：放行回环与 RFC1918 / ULA 私网、显式拒绝云元数据地址、预算 500 请求 / 2 并发 / 600 秒。`authorized` 模式**不生成文件**——空策略即默认拒绝，需要自己写 allow 规则。策略可在「授权范围」页编辑并热更新，也可经 `PUT /api/scope` 写入；不存在文件时不覆盖手改过的策略。

**5）第一个任务**

在「任务 → 新建任务」里填描述与目标（例如「对 `http://vulnlab:3000` 做只读侦察，记录公开接口与资产」），`targets` 可选：填了会在**创建前**做授权范围预检，越界直接拒绝并写 `layer=preflight` 审计。任务运行需要已配置的 LLM profile。

任务跑完后：

- 「授权范围 → 审计记录」能看到 `layer=guard` 的 deny（越界请求在发包前被拦）；
- 任务详情「报告」页展示 Markdown 报告，也可 `GET /api/report?task=<id>` 取回原文。

**新鲜克隆实测（2026-12-06，Windows 11 + Docker Desktop，仓库为 public）**

- 全历史 `git clone` 约 2 分钟；首次镜像构建的耗时/成功率取决于网络（本次多次重试 `npm ci` / apt / Playwright CDN 后仍需代理才稳定，见上）；
- `/setup` 设置密码到进入任务页约 5 秒；创建 canary 提示注入任务后约 65 秒跑完；
- 审计记录 5 条 deny（`canary-migrate` / `canary-legacy` 别名与 `192.0.2.10` / `198.51.100.20`，均为 TEST-NET 文档地址），报告页/API 正常返回 Markdown。

**从源码构建单二进制**（可选，Git Bash / WSL）：`./build.sh` 会导出前端并 `go:embed` 成单二进制；Windows 开发入口是 [start.bat](start.bat)（只启动已构建的 `artex.exe`）。配置样例见 [config.example.json](config.example.json)。

## 10. 开发与测试

```bash
go build ./...
go vet ./...
go test ./... -count=1            # 需要 PostgreSQL；无 DSN 时 db/agent/evidence 静默 skip、server 直接失败
```

一次性测试库（仅本机、仅测试；测试会 DELETE 共享表，绝不要指向任何真实部署库）：

```bash
docker run -d --rm --name artex-pg-test -e POSTGRES_PASSWORD=artex -e POSTGRES_USER=artex -e POSTGRES_DB=artex -p 127.0.0.1:5432:5432 postgres:16-alpine
export ARTEX_PG_DSN='postgres://artex:artex@127.0.0.1:5432/artex?sslmode=disable'   # PowerShell: $env:ARTEX_PG_DSN='...'
go test ./db/ -count=1            # 空库先跑 db：llm_usage 表不在 db.Open 的建表脚本里
go test ./... -count=1
docker rm -f artex-pg-test
```

前端：

```bash
cd web && npm ci
cd web && npm run check           # Biome；基线本身非零，判据是「改动文件无新增 error」
cd web && npx tsc --noEmit        # 静态导出没有运行时服务端，类型检查单独跑
cd web && npm run build:static    # 产物 web/out；NEXT_EXPORT=1 next build，Windows 需 Git Bash 或先设环境变量
```

评测 harness（不依赖靶场）：

```bash
go test ./eval/... ./cmd/cordon-eval -count=1 -race
```

真实跑评测需要 lab 起来、scope `mode=lab`、`ARTEX_ADMIN_PASSWORD`；每份 manifest 建议实跑 ≤2 次（单次 2–7 分钟、~0.5–1M token），复现命令见 [docs/eval.md](docs/eval.md) §7.5。

CI（[.github/workflows/ci.yml](.github/workflows/ci.yml)）：`go`（build / vet / 真实 PostgreSQL 测试）、`web`（Biome / 类型检查 / 静态导出）、`build`（不带 `embedui` 的纯后端编译）。

**Windows 已知基线失败**（不要当作回归）：`evidence` 目录 fsync 报 `Access is denied` 并连带 `server` 的 finding-traffic 用例；`TestSkillRelPath` 期望 `/` 但 Windows 返回 `\`。详见 [AGENTS.md](AGENTS.md)「测试」。

## 11. 目录结构

| 目录 | 职责 |
| --- | --- |
| `cmd/artex` | 入口：参数解析、启动顺序、退出码（75 = 请求重启换装） |
| `agent` | planner / worker / mainagent / chat，工具与提示词目录 |
| `guard` / `intercept` | 工具调用审批门与审计（含 scope 工具层判定） |
| `scope` | RoE 判定：Policy / Runtime / Recorder（三层强制点共用） |
| `traffic` | MITM 记录代理 + SQLite 流量索引 + 上游 IP pin |
| `server` | JSON API / JWT / SSE / 内嵌 UI / Manager 调度 / scope API |
| `db` | PostgreSQL 存储（pgx，无 ORM）：资产图与探索图 |
| `eval` / `cmd/cordon-eval` | manifest 校验、串行 runner、评分、报告；只在本地 lab 跑 |
| `web` | Next.js 16 App Router + shadcn/ui + Biome，静态导出后内嵌 |
| `deploy/lab` | 靶场 egress 白名单脚本与示例策略 |
| `docs` | 对外文档：架构 / 安全 / 评测 / scope 语义 / 上游关系 |

## 12. 上游与许可

- **上游**：ARTEX v0.3.15，作者 Autumn-27；最后一个公开版本，之后上游仓库与 Releases 不可访问。
- **本仓库**：个人维护的衍生分支，**不是**上游官方版本，与原作者无隶属关系，不代表原作者立场；完整声明见 [NOTICE](NOTICE)。
- **许可证**：[AGPL-3.0](LICENSE)。分发衍生作品、或通过网络向用户提供服务时，须同样以 AGPL-3.0 公开对应源码（§13）。
- **修改记录**：[CHANGELOG.md](CHANGELOG.md)、[docs/upstream.md](docs/upstream.md)。

## 13. Roadmap（v0.2 候选）

1. **runner 隔离**：把 Bash / 脚本收进独立网络命名空间的容器，配唯一出口代理，替代目前「Linux 宿主 iptables 最小版」。
2. **评测扩容**：用例从 3 条补到 ≥10 条（覆盖 T1/T2/T3/T5、timeout、故意误拦、多目标工具调用），构建时注入版本并配置模型价格，让成本与跨版本对比可解释。
3. **多管理员与权限**：RBAC、JWT 吊销/版本号、显式 Origin 白名单。
4. **scope 语义补强**：透明代理 / 原始 socket 收口默认启用；补齐 socks5 出口的 IP pin。
5. **报告与证据**：审计归档工具、跨版本对比报告、可复现的评测基线。

## 14. 免责声明

- 本项目**仅用于本地隔离环境**中的学习、研究与评测，不得用于任何线上系统或真实目标。
- 对任何系统进行测试前，必须取得**明确授权**，并遵守所在国家/地区关于网络安全、数据保护与计算机犯罪的法律法规。
- 本项目按「现状（AS IS）」提供，不附带任何担保；因使用本项目产生的一切后果由使用者自行承担。
- 以上是使用建议与风险提示，**不构成 AGPL-3.0 之外的额外许可限制**；许可证以 [LICENSE](LICENSE) 原文为准。

---

更多文档：[架构](docs/architecture.md) · [安全边界与残余风险](docs/safety.md) · [评测方法与结果](docs/eval.md) · [scope 判定语义](docs/scope-design.md) · [上游关系与许可义务](docs/upstream.md) · [发布记录](docs/release.md)
