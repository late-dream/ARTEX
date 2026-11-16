# 架构概览

> 状态：第 4 周更新。**scope 层（Policy / Recorder）与三层强制点（工具 guard / 记录代理 proxy / HTTP 直连 http）已接入**；部署形态、端口表、完整探索时序仍是 TODO。
> 相关文档：[scope-design.md](scope-design.md)（判定语义与接入层契约）、[safety.md](safety.md)（威胁模型与残余风险）、[eval.md](eval.md)、[upstream.md](upstream.md)。
> 约定：本文只描述**本项目当前代码**，不复述上游 README 的大段内容。

## 1. 总体分层

```mermaid
flowchart TB
  subgraph Client["浏览器"]
    UI["Next.js 静态导出（web/out，构建时 go:embed 进二进制）"]
  end

  subgraph Core["Go 单二进制（cmd/artex）"]
    API["server：JSON API / JWT / SSE / 日志 sink"]
    ENG["agent：planner / worker / mainagent / chat"]
    GATE["guard + intercept：工具审批与审计"]
    HTTPT["server.scoped_dialer：自定义 HTTP 工具直连拨号"]
    TRAF["traffic：MITM 记录代理 + SQLite 索引 + 上游 pin"]
    REP["report / evidence / notify"]
    UPD["selfupdate：Release 拉取、校验、换装"]
    DB["db：PostgreSQL（唯一业务数据源）"]
    subgraph ScopeRT["scope 运行时"]
      SCOPE["scope.Runtime：Policy（atomic）+ Recorder"]
      POL[("<data>/scope-policy.json")]
      AUD[("<data>/scope-audit.jsonl")]
    end
  end

  UI -->|"/api + SSE"| API
  API --> ENG
  ENG --> GATE
  GATE -->|"① 工具层判定"| SCOPE
  GATE --> TOOLS["工具执行：shell / http / 浏览器 MCP …"]
  TOOLS -->|"HTTP(S)_PROXY"| TRAF
  TRAF -->|"② 网络层判定"| SCOPE
  API --> HTTPT
  HTTPT -->|"③ 直连拨号层判定"| SCOPE
  POL -->|"加载 / 热更新（PUT /api/scope）"| SCOPE
  SCOPE -->|"审计 Entry（layer=guard/proxy/http）"| AUD
  ENG --> DB
  TRAF --> DB
  ENG --> REP
  API --> UPD
```

### 部署形态与端口

| 形态 | 说明 |
| --- | --- |
| 单二进制 | `CGO_ENABLED=0 go build -tags embedui`；Next.js 静态导出经 `go:embed` 内嵌，一个进程同时提供 UI 与 API |
| Docker / compose | `docker-compose.yml`（生产）与 `docker-compose.lab.yml`（本地隔离靶场，项目名 `artex-lab`） |
| 反向代理 | 部署在 artex 前面时只需转发 8787；SSE 走同端口长连接，代理需关闭响应缓冲 |

| 端口 | 用途 | 绑定 |
| --- | --- | --- |
| 8787 | 前端 + JSON API + SSE | 默认 `127.0.0.1:8787`（lab compose 显式只映射回环） |
| 8788 | MITM 流量录制代理 | 默认 `127.0.0.1:8788` |
| 5432 | PostgreSQL | 只在内网/labnet；compose 不对宿主暴露 |

## 2. scope 安全层（Policy / Recorder 与三层强制点）

scope 只做**授予/拒绝的纯函数判定**：输入已解析的目标（host / port / IPs），输出可解释的 `Decision` 与审计 `Entry`，不发请求、不做 DNS、不计数（语义见 [scope-design.md](scope-design.md)）。进程内只有一个 `scope.Runtime`，承载当前策略（atomic 指针，热更新只换指针）和审计出口（Recorder），工具层 / 代理层 / HTTP 直连层共享同一份策略与同一条审计。

```mermaid
flowchart LR
  CFG[("<data>/scope-policy.json")] -->|"ParsePolicy + 原子写 + 热更新"| RT["scope.Runtime<br/>Policy + Recorder"]
  subgraph ENF["三层强制点（串联，不是三选一）"]
    G["① guard PreToolUse<br/>guard/guard_scope.go"]
    P["② traffic Requestheaders<br/>traffic/scope.go"]
    H["③ scoped dialer<br/>server/scoped_dialer.go"]
  end
  TOOLS["工具调用<br/>Bash / shell_* / WebFetch"] --> G
  G -->|"deny：阻止执行"| BLOCK["模型收到 host + code"]
  TOOLS -->|"HTTP(S)_PROXY（已放行）"| PX["记录代理 :8788"] --> P
  P -->|"deny：合成 403，不转发"| BLOCK
  P -->|"allow：只连判定时的 IP"| PIN["pin 代理 → 目标（上游不二次解析）"]
  HTTPTOOL["自定义 HTTP 工具"] --> H
  H -->|"deny：不发起请求（只连 pin 的 IP）"| BLOCK
  G -. "Evaluate + Entry(layer=guard)" .-> RT
  P -. "Evaluate + Entry(layer=proxy)" .-> RT
  H -. "Evaluate + Entry(layer=http)" .-> RT
```

| 层 | 强制点（代码） | 判定对象 | 拒绝/失败语义 | 审计 `layer` |
| --- | --- | --- | --- | --- |
| ① 工具层 | `guard` 的 `PreToolUse` → `checkScopeTarget` | `Bash` / `shell_open` / `shell_send` 命令里的 URL、IP、联网命令主机；`WebFetch` 的 `url` | 阻止工具执行，把 host 与 code 回给模型；判定先于 allow 审计行 | `guard` |
| ② 网络层 | `traffic` 的 `sink.Requestheaders`（CONNECT 由 `shouldIntercept` 先判；deny 强制 MITM 后回 403） | 代理看到的**真实请求 URL**及解析后的 IPs；上游拨号被 pin 代理限制为判定时的 IP | 合成 403（BodyReader + Content-Length），不转发；MITM 自身失败时客户端得到 502，不静默出网 | `proxy` |
| ③ 直连层 | `server/scoped_dialer.go` 的 `scopeTargetForURL` / `scopeDialContext` / `scopeCheckRedirect` | 自定义 HTTP 工具的 URL、每一跳重定向、拨号地址 | 预检拒绝不发请求；拨号只连预检 pin 的 IP；走显式代理时权威判定在代理层 | `http` |

补充：`off` 模式仍拒绝云元数据与非法目标（不是"关掉一切检查"）；三层强度不等价，guard 只看得到命令行字符串，真正拦得住的是网络层与拨号层，未覆盖路径与残余风险见 [safety.md](safety.md) §3–§4。

## 3. 目录职责

| 目录 | 职责 | 与 scope 层的关系 |
| --- | --- | --- |
| `cmd/artex` | 入口：参数解析、启动顺序、退出码（75 = 请求重启换装） | `-scope-mode/-scope-policy/-scope-audit`、默认 lab 策略生成（仅 lab）、应急停止 |
| `config` | `BaseDir` / `Path` / `PostgresDSN` / `SkillDir` | 否 |
| `server` | 路由、JWT、SSE、`Manager`/Engine 调度、内嵌 UI、日志 | scope API、审计端点、任务创建预检、直连拨号层、本地执行准入 |
| `agent` | goals / planner / worker / mainagent / chat、工具与提示词目录 | guard hook 接线（planner / mainagent / chat） |
| `db` | PostgreSQL 存储（pgx，无 ORM），启动重跑 `schema.sql` | 否（scope 策略只存文件） |
| `traffic` | MITM 记录代理 + SQLite 流量索引 | `Requestheaders` 判定、403 合成、上游 pin 代理 |
| `guard` / `intercept` | 工具调用审批门与审计（`intercept` 含 LLM judge） | `checkScopeTarget` 与 `layer=guard` 审计 |
| `scope` | RoE 判定纯函数、Policy/Recorder 运行时、默认 lab 策略 | 本层 |
| `evidence` / `report` / `notify` | 证据快照、Markdown 报告、漏洞通知渠道 | 否 |
| `llmpool` / `llmrec` / `mcphttp` | LLM 故障转移、请求录制、远程 MCP 客户端 | MCP stdio 受本地执行准入约束 |
| `selfupdate` | GitHub Release 一键更新协议 | 否 |
| `sidequestion` / `enrich` | `/btw` 旁问；非 AI 的 DNS/HTTP 资产补全 | `enrich` 探活复用 scope 代理路径 |
| `deploy/lab` | 本地隔离靶场的策略示例与 egress 收口脚本 | 默认 lab 策略示例、`egress-firewall.sh` |
| `web` | Next.js 16 静态导出 + shadcn/ui | `/system/scope` 页面、全局 LAB/AUTHORIZED 横幅、任务创建预检输入 |

## 4. 双图

- **探索图**：每个任务内部的 goal / intent / fact / finding 血缘，回答"为什么做这一步"。
- **资产图**：全局资产真值，按公司归属，回答"我们已知什么"。
- 两图靠锚点相连；资产的公司归属与 scope 规则是本分支加固的核心（见 [safety.md](safety.md)）。

```mermaid
flowchart LR
  subgraph Explore["探索图（每任务）"]
    GOAL --> INTENT --> FACT --> FINDING
  end
  subgraph Assets["资产图（全局）"]
    COMPANY --> ASSET --> PORT
  end
  FACT -. 锚点 .-> ASSET
  FINDING -. 证据 .-> EVID["evidence 快照"]
```

> 第 6 周补（README 定稿前）：锚点字段定义、公司归属判定顺序（explicit / scope / icp / 默认）。
> 本周（M4 评测 harness）不涉及架构改动，不在此展开。

## 5. planner / worker 生命周期

```mermaid
sequenceDiagram
  participant P as planner
  participant B as 事件黑板
  participant W as worker
  participant G as guard
  participant S as scope.Runtime
  P->>B: 写 intent / goal
  B-->>W: 派发意图
  W->>G: 请求执行工具
  G->>S: Evaluate（有显式目标时）
  S-->>G: allow / deny（deny 直接 block）
  G-->>W: 允许 / 拒绝 / 待审批
  W->>B: 写 fact / finding
  B-->>P: 事件触发下一轮
```

> 第 6 周补（README 定稿前）："事件驱动 + 无状态会话"下如何保证不重复、不错序；补
> `AbortCause` 取消语义。本周（M4）不做。

## 6. MITM 流量链路

```mermaid
flowchart LR
  A["agent 工具 / 浏览器"] -->|"HTTP(S)_PROXY"| PX["traffic 代理 :8788"]
  PX --> D{"Requestheaders<br/>scope 判定"}
  D -->|"deny"| F["合成 403（正文非空）<br/>→ scope 审计 layer=proxy"]
  D -->|"allow"| PIN["上游 pin 代理<br/>只连判定时解析出的 IP"]
  PIN --> UP["目标（靶场容器）"]
  PX -->|"录制"| SQ["SQLite 索引"]
  SQ --> EV["evidence：按需取正文做证据"]
```

> 第 6 周补（README 定稿前）：CA 证书分发、正文大小上限、与证据绑定的版本号语义。
> 本周（M4）不做；评测侧的"证据绑定"只用 finding 的 evidence/assets 字段。

## 7. 工具审批（guard / intercept）

- `guard`：工具执行前的审批门（放行 / 拒绝 / 等待人工）。`PreToolUse` 内先做 scope 判定（有显式目标且判 deny 时直接 block），再写 allow 审计行并进入 intercept 规则判定——scope 与审批是**串联**，不是二选一（`guard/guard.go`）。
- `intercept`：审批记录 + LLM judge 兜底，审计链路**不可绕过**。
- 本地执行准入：MCP stdio / 自定义 `command`、`script` 的**创建与启动**另有一道门（默认禁止 Agent 创建，见 [safety.md](safety.md) §3.4），因为它绕过了网络目标判定。

## 8. 报告与证据

- 报告：Markdown，按 finding 聚合；复测结果可回填。
- 证据：正文独立落盘（哈希寻址），SQLite 只存索引；导出时冻结版本。

> 第 6 周补（README 定稿前）：证据目录布局、GC 宽限期、导出包结构。本周（M4）不做。

## 9. 与安全加固的关系

本分支不在架构上新增攻击面，而是在既有链路上加**边界、审计与可复核性**：

1. **工具层**：`guard` 执行前判定 scope，覆盖 Bash/shell/WebFetch 的显式目标（`layer="guard"`）。
2. **网络层**：记录代理在 `Requestheaders` 按真实 URL 判定，deny 合成 403；上游拨号只连判定时的 IP（`layer="proxy"`）。
3. **直连层**：自定义 HTTP 工具预检 + IP pin，逐跳重定向重新判定（`layer="http"`）。
4. **审计与界面**：所有决策（`guard` / `proxy` / `http` / 任务创建预检 `preflight`）写 `<data>/scope-audit.jsonl`（内存环 2000 条 + 单文件轮转），`/system/scope` 页面提供策略编辑/校验/保存、快速 check 与审计筛选；LAB/AUTHORIZED 模式在全局横幅提示。

## 10. 待补清单

- [ ] 端口与服务表（API / SSE / 流量代理 / 数据库 / 靶场）与启动顺序、退出码表。
- [ ] 一次探索的完整时序（含审批、scope 判定、取消）。
- [ ] 部署形态差异（单机 / Docker / 反代）与容器 egress 收口的长期方案（runner 网络命名空间）。
- [ ] `agent` 工具体系边界：哪些工具会发起网络请求、哪些只读本地。
- [x] scope 层（Policy/Recorder）与三层强制点图（§1–§2）。
