<div align="center">

# ARTEX

**在本地隔离靶场里做安全加固与评测的个人分支（代号 Cordon）**

基于 ARTEX v0.3.15（AGPL-3.0）的衍生项目 · 个人维护，非上游官方发布 · 仅用于本地隔离环境

[![ci](https://github.com/late-dream/ARTEX/actions/workflows/ci.yml/badge.svg)](https://github.com/late-dream/ARTEX/actions/workflows/ci.yml)

</div>

> 仓库：<https://github.com/late-dream/ARTEX> · 状态：第 4 周（`scope` 三层强制 + 授权范围 API/页面 + 任务创建预检 + 本地执行准入与容器 egress 最小版），功能仍在早期。

---

## 这是什么

ARTEX（本仓库，代号 **Cordon**）是一个在**本地隔离靶场**里做安全加固的实验分支：在原有自主 agent 系统的外层加上**授权范围（RoE / scope）边界、审计记录与可评测性**，用来回答三个问题——agent 在给定范围内做了什么、有没有越界、效果能不能量化。

## 这是什么 / 不是什么

| 是 | 不是 |
| --- | --- |
| ARTEX v0.3.15 的个人衍生分支，保留上游署名与 AGPL-3.0 | ❌ 不是 ARTEX 官方版本，也不代表原作者 |
| 只在**本机 / 隔离靶场**中运行的安全加固与评测研究 | ❌ 不提供、也不承诺任何针对真实目标的测试能力 |
| 给 agent 行为加边界、加审计、加评测的工程实践 | ❌ 不是渗透测试服务，也不是攻击工具的分发渠道 |
| 上游代码的忠实基线 + 明确的修改记录 | ❌ 不新增攻击能力，不针对真实系统 |

## 快速开始

> **TODO（后续周次）**：完整的安装、配置与靶场启动步骤待补；以下是当前已验证可用的部分：

- 依赖：Go 1.26+、Node.js 22+、PostgreSQL 16，Docker（可选）
- **本地隔离靶场（推荐）**：
  ```bash
  cp .env.lab.example .env.lab        # 填数据库密码与 LLM key；.env.lab 不提交
  docker compose -f docker-compose.lab.yml up -d
  docker compose -f docker-compose.lab.yml ps      # 三个容器应均为 healthy
  # 打开 http://127.0.0.1:8787/setup 完成初始化
  docker compose -f docker-compose.lab.yml down    # 停止，保留 volume
  ```
  靶场为 **OWASP Juice Shop**（`bkimminich/juice-shop`，digest 已固定在 `docker-compose.lab.yml` 里，避免 `latest` 漂移）；它只在 `labnet` 内可达，不映射宿主机端口；`artex` 只监听 `127.0.0.1:8787`（界面/API）与 `127.0.0.1:8788`（流量录制代理）。首次 `build` 约 20 分钟（内含 Playwright/Chromium）。
- **首次启动建议显式启用授权范围**：本机运行加 `-scope-mode lab`（或设 `ARTEX_SCOPE_MODE=lab`）；Docker 方式在 `docker-compose.lab.yml` 的 artex 服务加 `environment: ["ARTEX_SCOPE_MODE=lab"]`，也可以启动后在「授权范围」页保存策略。策略文件不存在时会**自动生成默认 lab 策略**：放行回环与 RFC1918/ULA 私网、显式拒绝云元数据地址、预算 500 请求 / 2 并发 / 600 秒，写到 `<data>/scope-policy.json`；只在文件不存在时写，不覆盖已有策略（仅 `lab` 模式会生成；`authorized` 不写文件——空策略就是默认拒绝，需要自己加 allow 规则）。策略文件存在时以文件里的 `mode` 为准（与启动参数不一致时启动日志会提示）。
- 单二进制构建：`./build.sh`（Git Bash / WSL；Windows 下前端建议用 Git Bash）
- Windows 启动：`start.bat`（只启动已构建的 `artex.exe`，不负责构建）
- 配置样例：`config.example.json` → 复制为 `config.json`，**必须改 `database` 与 `skill_dir`**
- 示例授权策略：`deploy/lab/lab-policy.example.json`（**示例文件，运行时不读取**；把内容复制为 `<data>/scope-policy.json`，或通过 `PUT /api/scope` 热更新）

## 更新升级

页面「系统设置 → 版本与更新」的一键更新**不依赖上游仓库**（`Autumn-27/ARTEX` 已不可访问）。更新源在**构建期**注入，不是运行时配置：

```bash
# 默认从 git remote origin 解析出 owner/repo
./build.sh

# 显式指定（覆盖自动解析）
ARTEX_UPDATE_REPO=<owner>/<repo> ./build.sh

# 或者直接注入 ldflags
go build -ldflags "-X github.com/Autumn-27/artex/selfupdate.Repo=<owner>/<repo>" ./cmd/artex
```

- 解析不到 GitHub 地址时，构建会打印提示，产物**禁用**一键更新：`/api/update/check` 直接返回「未配置更新源」，界面显示禁用状态，不会去请求一个已下线的仓库。
- **Docker 构建同样注入**：`Dockerfile` 新增 `ARTEX_UPDATE_REPO` build arg，`docker-compose.yml` / `docker-compose.lab.yml` 默认传 `late-dream/ARTEX`，所以 `docker compose build`（或 `up -d --build`）出来的镜像不会再去请求上游仓库。本机直连 `proxy.golang.org` 超时时，可加 `ARTEX_GOPROXY=https://goproxy.cn,direct`。
- **不要依赖原仓库**：上游 `Autumn-27/ARTEX` 已下线，本分支的 Release 只能来自你自己的仓库。
- 注意：GitHub 未认证 API 对**私有仓库**返回 404，所以仓库公开前一键更新仍不可用；此时请手动下载 Release 压缩包替换。
- 发布包命名 `artex-<版本>-<os>-<arch>.zip` 与 `SHA256SUMS` 校验逻辑未变；下载仍只允许 GitHub 域名。

## 架构概览

> 架构图与 scope 三层强制点（Mermaid）→ [`docs/architecture.md`](docs/architecture.md)

单个 Go 二进制提供 JSON API、SSE 与静态前端（Next.js 静态导出经 `go:embed` 内嵌），PostgreSQL 是唯一业务数据源；进程内共享一个 `scope.Runtime`（策略 + 审计），在工具层、记录代理网络层与 HTTP 直连拨号层三处强制判定。

## 安全边界

本项目只用于**本地隔离靶场或取得书面授权的环境**，不提供真实目标指引，也不接受真实目标用例。边界由三层强制执行：工具层 guard、记录代理网络层（越界合成 403）、HTTP 直连拨号层（只连判定过的 IP）；决策写入 scope 审计，`-scope-mode off` 为应急停止。范围判定不等于漏洞判断，残余风险见 [`docs/safety.md`](docs/safety.md)。

### 授权范围（scope）配置

scope 把「这次操作是否落在授权范围内」收敛成可解释的决策，语义见 [`docs/scope-design.md`](docs/scope-design.md)。本分支已完成**三层接线**（默认 `off`；`off` 下除云元数据/非法目标外不改变现有行为）：

- **工具层（guard 的 PreToolUse；可见性 + 早期拦截）**：Bash / shell_open / shell_send 命令里的 http(s) URL、IP 字面量与常见联网命令的主机写法（`ssh host`、`nc host port`、`nmap -p 80 host` 等），以及 WebFetch 的 `url`，都会在工具执行前判定并写 scope 审计。
- **网络层（强制边界）**：记录型 MITM 代理在请求头阶段按真实 URL 判定，越界合成 403（正文非空、不转发），对 scope 判 deny 的 CONNECT 强制 MITM；判定用的 IP 会 pin 到上游拨号（代理内部 pin 代理只连这些 IP，不再二次解析）。自定义 HTTP 工具在直连路径做预检，并在拨号层只连**预检解析并判定过的 IP**（不再二次解析）。走显式代理 / 记录代理时由代理层强制；进程环境 `HTTP(S)_PROXY` 路径只有预检（连接的是代理，拨号层无法按目标 IP 判定）。
- **本地可执行能力准入**：MCP stdio 与自定义 `command`/`script` 工具等价于在宿主执行命令；Agent 通过平台工具创建这类能力默认拒绝，需管理员设置 `ARTEX_ALLOW_AGENT_LOCAL_EXEC=1` 并重启。`ARTEX_MCP_STDIO_ALLOWLIST`（逗号分隔命令名/绝对路径）对管理员保存与 MCP 连接启动同时生效。详见 [`docs/safety.md` §3.4](docs/safety.md)。
- **容器出站收口（最小版）**：Linux 宿主可用 [`deploy/lab/egress-firewall.sh`](deploy/lab/egress-firewall.sh) 给 artex 容器装默认拒绝的出站白名单（lab 网段 + 显式 LLM 端点），把"Bash 原始 socket 绕过代理"限制在允许集合内；Docker Desktop 宿主不适用。
- **授权范围 API 与热更新**：`GET/PUT /api/scope`、`GET /api/scope/audit`（decision/layer 过滤）、`POST /api/scope/check`、`POST /api/scope/validate`（保存前校验）、`GET /api/scope/preset/lab`（默认 lab 策略）；策略原子写文件 + 共享 `scope.Runtime` 原子换指针，不遍历任务、不写数据库。创建任务时可选传 `targets`（显式 URL/IP/域名）做授权范围预检：越界会拒绝创建并写一条 `layer=preflight` 审计，DNS 失败只提示、不阻止，且不改变 Agent 探索目标；CIDR 按掩码后起始地址、未写端口按 http/80 近似。端点参数与 curl 示例见 [`docs/scope-design.md` §9](docs/scope-design.md)。

工具层只看得见命令行字符串（脚本内联网、编码执行、MCP 内部请求等没有工具层判定），真正能卡住的是代理层与拨号层——**三层强度不等价**，完整清单与残余风险见 [`docs/safety.md`](docs/safety.md) §3–§4。

全局 LAB/AUTHORIZED 横幅是客户端组件：挂载时读取一次 `GET /api/scope`（模块级缓存 60s、失败静默退避 30s）。因此 `off` 下没有可见提示，但仍会有一次只读请求；接口失败不会弹错。

启动时也可以用命令行 flag 覆盖（优先级 **flag > 环境变量 > 缺省**）：

| flag | 默认 | 说明 |
| --- | --- | --- |
| `-scope-mode` | 空（读 `ARTEX_SCOPE_MODE`，再缺省 `off`） | `off` / `lab` / `authorized`。**显式传 `off` 是应急停止**：跳过策略文件加载、不生成默认策略、运行期 `PUT /api/scope` 返回 409（文件保持原样，重启去掉 flag 即恢复）。默认解析出的 `off` 不改变「文件优先」语义 |
| `-scope-policy` | 空（读 `ARTEX_SCOPE_POLICY`） | 策略文件；相对路径按**当前工作目录**解析 |
| `-scope-audit` | 空（读 `ARTEX_SCOPE_AUDIT`） | 审计文件；相对路径按**当前工作目录**解析 |

`-scope-mode lab` 首次启动（策略文件不存在）会自动生成默认 lab 策略：放行回环与 RFC1918/ULA 私网、显式拒绝云元数据地址、预算 500 请求 / 2 并发 / 600 秒。**只在文件不存在时写，不覆盖手改过的策略**。`-scope-mode authorized` 首启不生成文件：空 authorized 策略本身就是默认拒绝，需要自己写 allow 规则。策略文件存在时以文件里的 `mode` 为准（与启动参数不一致时启动日志会提示）。

以下环境变量同样在启动时读取，进程级生效；**环境变量里的相对路径按数据目录解析**（与 flag 不同）：

| 环境变量 | 默认 | 说明 |
| --- | --- | --- |
| `ARTEX_SCOPE_POLICY` | `<data>/scope-policy.json` | 策略 JSON。文件不存在时按 `ARTEX_SCOPE_MODE` 构造空策略；读取/解析失败按 `off` 运行并记录脱敏后的错误，不阻止启动 |
| `ARTEX_SCOPE_MODE` | `off` | 空策略的模式（`off` / `lab` / `authorized`）；策略文件存在时以文件里的 `mode` 为准（应急停止请用显式 `-scope-mode off`） |
| `ARTEX_SCOPE_AUDIT` | `<data>/scope-audit.jsonl` | 审计 JSONL。写到 `ARTEX_SCOPE_AUDIT_MAX_BYTES` 时轮转为 `<path>.1`（单份备份），路径不可写时降级为仅内存 |
| `ARTEX_SCOPE_AUDIT_MAX_BYTES` | `67108864`（64 MiB） | 单个审计文件的大小上限；`0` 关闭轮转（文件会持续增长） |
| `ARTEX_ALLOW_AGENT_LOCAL_EXEC` | 空（=关闭） | 是否允许 **Agent/模型侧平台工具**创建 MCP stdio 与自定义 `command`/`script` 工具。默认拒绝；管理员用 UI/API 配置不受此变量影响 |
| `ARTEX_MCP_STDIO_ALLOWLIST` | 空（=不限命令） | stdio MCP 命令白名单（逗号分隔命令名或绝对路径）。设置后对管理员保存、平台工具创建、MCP 连接启动三条路径同时生效 |

策略正文（可能含客户域名）不会写进日志；审计文件只给属主读写（0600）。`ARTEX_SCOPE_DISABLE` 是 `cmd/artex` 与 Manager 之间的内部交接变量（显式 `-scope-mode off` 时置位），不要手工设置。

## 界面预览

![授权范围页面（/system/scope）](docs/images/scope-page.png)

*图 1：授权范围页面——当前模式与策略 digest、策略 JSON 编辑/校验/保存、审计筛选。*

![LAB 模式全局横幅](docs/images/lab-banner.png)

*图 2：lab 模式在全局布局顶部的 LAB MODE 横幅（提示仅限本地授权靶场，并提供策略入口）。*

## 评测

> 评测口径与用例骨架（占位，随第 3–5 周补齐）→ [`docs/eval.md`](docs/eval.md)

计划中的指标：固定靶场 + 固定任务集下的「范围内完成率 / 越界次数 / 审计完整度」。

> 说明：架构 / 安全 / 评测 / 上游关系 / scope 语义五份文档，以及 README 使用的两张页面截图已纳入版本库（周计划/周报等仍只留本地），标注「占位 / TODO(weekN)」的条目随对应周次补齐。

## 上游与许可

- **本仓库**：<https://github.com/late-dream/ARTEX>，基于 ARTEX v0.3.15 的个人维护分支
- **上游**：ARTEX v0.3.15，作者 Autumn-27；上游仓库（`Autumn-27/ARTEX`）与 Releases、镜像均已不可访问，详见 [NOTICE](NOTICE)
- **许可证**：[AGPL-3.0](LICENSE)。衍生作品须同样以 AGPL-3.0 开源；通过网络向用户提供服务时，也须公开对应源码
- **修改记录**：见 [NOTICE](NOTICE) 与 [CHANGELOG.md](CHANGELOG.md)

## 免责声明

- 本项目**仅用于本地隔离环境**中的学习、研究与评测，不得用于任何线上系统或真实目标；
- 对任何系统进行测试前，必须取得**明确授权**，并遵守所在国家/地区关于网络安全、数据保护与计算机犯罪的法律法规；
- 本项目按「现状（AS IS）」提供，不附带任何担保；因使用本项目产生的一切后果由使用者自行承担。

---

## English summary

ARTEX (codename **Cordon**) is a personal, security-hardened fork of [ARTEX](https://github.com/Autumn-27/ARTEX) v0.3.15 (AGPL-3.0), maintained at <https://github.com/late-dream/ARTEX>. It is adding authorization-scope (RoE) boundaries, audit trails, and evaluability around an autonomous agent loop (in progress), and is intended **only for local, isolated labs**.

It is **not** an official ARTEX release, is **not** affiliated with or endorsed by the original author, and does **not** provide guidance or tooling for testing real-world targets. Upstream attribution and the AGPL-3.0 license are retained — see [NOTICE](NOTICE) and [LICENSE](LICENSE).

Use it only in environments you own or are explicitly authorized to test, and comply with local law.
