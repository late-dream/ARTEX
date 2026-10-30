# 架构概览（骨架）

> 状态：**占位**。第 1 周只落事实与边界，细节随第 2–4 周实现补齐。
> 相关文档：[safety.md](safety.md)（威胁模型与强制点）、[eval.md](eval.md)（评测口径）、[upstream.md](upstream.md)（上游与许可）。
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
    TRAF["traffic：MITM 记录代理 + SQLite 索引"]
    REP["report / evidence / notify"]
    UPD["selfupdate：Release 拉取、校验、换装"]
    DB["db：PostgreSQL（唯一业务数据源）"]
  end

  UI -->|"/api + SSE"| API
  API --> ENG
  ENG --> GATE
  GATE --> TOOLS["工具执行：shell / http / 浏览器 MCP …"]
  ENG --> DB
  TRAF --> DB
  ENG --> REP
  API --> UPD
```

> TODO(week2)：补部署形态（单二进制 / Docker / 反向代理）与端口表（8787 API+UI、8788 流量代理）。

## 2. 目录职责

| 目录 | 职责 | 本周是否改动 |
| --- | --- | --- |
| `cmd/artex` | 入口：参数解析、启动顺序、退出码（75 = 请求重启换装） | 否 |
| `config` | `BaseDir` / `Path` / `PostgresDSN` / `SkillDir` | 否 |
| `server` | 路由、JWT、SSE、`Manager`/Engine 调度、内嵌 UI、日志 | 只加禁用态 |
| `agent` | goals / planner / worker / mainagent / chat、工具与提示词目录 | 只改测试 |
| `db` | PostgreSQL 存储（pgx，无 ORM），启动重跑 `schema.sql` | 只改测试 |
| `traffic` | MITM 记录代理 + SQLite 流量索引 | 否 |
| `guard` / `intercept` | 工具调用审批门与审计（`intercept` 含 LLM judge） | 否 |
| `evidence` / `report` / `notify` | 证据快照、Markdown 报告、漏洞通知渠道 | 只改测试 |
| `llmpool` / `llmrec` / `mcphttp` | LLM 故障转移、请求录制、远程 MCP 客户端 | 只改测试 |
| `selfupdate` | GitHub Release 一键更新协议 | 是 |
| `sidequestion` / `enrich` | `/btw` 旁问；非 AI 的 DNS/HTTP 资产补全 | 否 |
| `deploy/lab` | 本地隔离靶场的策略占位文件 | 新增 |
| `web` | Next.js 16 静态导出 + shadcn/ui | 是（a11y/禁用态） |

> TODO(week2)：每个目录补一张「输入 → 输出 → 依赖」小表。

## 3. 双图

- **探索图**：每个任务内部的 goal / intent / fact / finding 血缘，回答"为什么做这一步"。
- **资产图**：全局资产真值，按公司归属，回答"我们已知什么"。
- 两图靠锚点相连；资产的公司归属与 scope 规则是本分支要加固的核心（见 [safety.md](safety.md)）。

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

> TODO(week2)：补锚点字段定义、公司归属判定顺序（explicit / scope / icp / 默认）。

## 4. planner / worker 生命周期

```mermaid
sequenceDiagram
  participant P as planner
  participant B as 事件黑板
  participant W as worker
  participant G as guard
  P->>B: 写 intent / goal
  B-->>W: 派发意图
  W->>G: 请求执行工具
  G-->>W: 允许 / 拒绝 / 待审批
  W->>B: 写 fact / finding
  B-->>P: 事件触发下一轮
```

> TODO(week2)：说明"事件驱动 + 无状态会话"下如何保证不重复、不错序；补 `AbortCause` 取消语义。

## 5. MITM 流量链路

```mermaid
flowchart LR
  A["agent 工具 / 浏览器"] -->|"HTTP(S)_PROXY"| PX["traffic 代理 :8788"]
  PX -->|"录制"| SQ["SQLite 索引"]
  PX --> UP["目标（靶场容器）"]
  SQ --> EV["evidence：按需取正文做证据"]
```

> TODO(week3)：补 CA 证书分发、正文大小上限、与证据绑定的版本号语义。

## 6. 工具审批（guard / intercept）

- `guard`：工具执行前的审批门（放行 / 拒绝 / 等待人工）。
- `intercept`：审批记录 + LLM judge 兜底，审计链路**不可绕过**。

> TODO(week3)：画出"规则命中 → 人工审批 → LLM 兜底"的决策顺序图，并标出 scope 检查应插在哪一步。

## 7. 报告与证据

- 报告：Markdown，按 finding 聚合；复测结果可回填。
- 证据：正文独立落盘（哈希寻址），SQLite 只存索引；导出时冻结版本。

> TODO(week4)：补证据目录布局、GC 宽限期、导出包结构。

## 8. 与安全加固的关系

本分支不在架构上新增攻击面，而是在既有链路上加**边界与可观测性**：

1. 工具层：执行前问 scope（第 2–3 周）。
2. 网络层：代理/请求前二次校验（第 3–4 周）。
3. 审计层：每次决策落一条可复核记录（第 3 周起）。

> TODO(week2)：把这三个插入点在图上标出来，并链接到 `scope-design.md`（第 2 周产出）。

## 9. 待补清单

- [ ] 端口与服务表（API / SSE / 流量代理 / 数据库 / 靶场）。
- [ ] 启动顺序与退出码表（0 / 75 / 其它）。
- [ ] 一次探索的完整时序（含审批与取消）。
- [ ] 部署形态差异（单机 / Docker / 反代）。
- [ ] 与 `agent` 工具体系的边界：哪些工具会发起网络请求。
