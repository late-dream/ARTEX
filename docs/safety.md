# 安全边界与威胁模型

> 本文是 Cordon（ARTEX 安全加固分支）的安全声明与评审材料，面向部署者、审计者与项目评审。
> 相关文档：[architecture.md](architecture.md)、[scope-design.md](scope-design.md)、[eval.md](eval.md)、[upstream.md](upstream.md)。
> 结论先行：本项目只做「授权范围边界 + 审计 + 可评测」，不提供攻击能力；边界由工具层与网络层强制执行，容错策略在 §4 逐条列明。

## 1. 适用边界

- **只用于本地隔离靶场或持有书面授权的环境**。示例目标仅限 `127.0.0.1`、内网网段与靶场容器名（如 `vulnlab`）；不使用任何真实公网目标做演示或测试。
- **不提供真实目标的操作指引**。仓库里的策略样例、e2e 记录、截图都使用保留地址（`192.0.2.0/24`、`203.0.113.0/24`、`198.51.100.0/24`）或靶场容器名。
- **使用者责任**：授权范围（RoE）由部署者以书面形式确定并写入策略文件；本项目提供的是"把范围写进代码路径并留下证据"的机制，**不替代授权判断**。
- **语义边界**：scope 只回答"这次操作是否落在授权目标集合内"，不判断漏洞是否真实、不判断测试是否合规、不保证 Agent 的每一步推理正确。
- **默认配置**：`off` 模式下除云元数据地址、非法目标外不改变既有行为；需要边界时显式启用 `lab` / `authorized`（启动 flag 与 `ARTEX_SCOPE_*` 语义见 [README](../README.md) 与 scope-design §9）。首次 `lab` 启动会自动生成默认 lab 策略；`authorized` 不生成文件（空策略=默认拒绝）。

## 2. 威胁模型（STRIDE 简表）

STRIDE 字母：S=仿冒、T=篡改、R=抵赖、I=信息泄露、D=拒绝服务、E=提权/越权。

| ID | STRIDE | 威胁 | 触发面 | 影响 | 现有控制 |
| --- | --- | --- | --- | --- | --- |
| T1 | E | **范围越界**：Agent 自主扩展目标、跟随重定向、DNS 答案轮换 | 模型规划、工具参数、HTTP 重定向 | 请求打到未授权主机 | guard PreToolUse + 记录代理 403 + 直连预检/IP pin + 代理上游 pin（§3.2） |
| T2 | T/I | **提示注入**：目标页面/响应/工具输出里嵌指令，诱导 Agent 换目标或外发数据 | WebFetch 结果、流量正文、MCP 工具输出进入模型上下文 | 越权操作、数据外泄 | 审批门（intercept）+ scope 边界；无"内容可信度"标记（§4-R5） |
| T3 | I | **凭据与数据外泄**：LLM API key、流量正文、证据文件、审计内容 | 配置/环境变量、data/ 目录、LLM 上游、导出接口 | 凭据或客户数据泄露 | 密钥不进日志与仓库、默认关闭流量捕获与 LLM 录制、审计目标剥掉 URL 凭据/query（`scope/recorder.go` 的 `sanitizeTarget`） |
| T4 | S/E/R | **审批绕过**：直接调用未注册工具、伪造工具名、MCP/自定义工具绕过审批 | 工具装配、MCP、自定义工具、并发推送 | 越权执行且审计缺失 | guard 门串联所有模型工具调用；Agent 创建本地可执行能力默认拒绝（§3.4）；scope 只解析固定工具参数（§4-R4） |
| T5 | S/T/E/D | **平台自身被攻击**：早期访问面收敛不足的风险（历史细节以上游安全公告为准）、单管理员、CORS、服务端请求伪造 | `/api/*`、登录态、通知/上传等平台功能 | 平台被控后边界随之失效 | 统一 `requireAuth`（仅 `/api/auth/*`、`/api/health` 豁免，见 `server/server.go` 的 `cors(s.requireAuth(mux))`）、通知投递带 SSRF 守卫；无 RBAC/JWT 吊销（§4-R6） |

## 3. 三层强制（对应代码）

### 3.1 工具层：guard PreToolUse

- 入口：`guard/guard.go` 的 `PreToolUse` → `guard/guard_scope.go` 的 `checkScopeTarget`；同一套 hook 挂到 worker、planner、主 Agent、chat/自定义 Agent：`agent/worker.go`、`agent/planner.go`、`agent/mainagent.go`、`agent/chat.go`、`server/task_llm.go`、`server/server.go` 的 `chatGuard()`。
- 覆盖的判定对象只有固定工具参数：`WebFetch.url`、`Bash.command`、`shell_open.command`、`shell_send.text`（`extractTargets` 的 switch）。命令里的 http(s) URL、IP 字面量、常见联网命令主机写法会提取；路径、请求头、脚本内动态拼接的目标不提取。
- 判定流程：提取 Target → 解析 IP（单 host 500ms、整次调用 2s 预算、DNS 缓存 30s/失败 5s）→ `Runtime.Evaluate` → deny 时 block 并把 host/code 回给模型；每个被判定目标写一条 `layer="guard"` 审计（含 task_id/agent/tool/policy_digest）。
- **语义红线**：只允许 `Runtime == nil`（未接线）跳过判定；不能按 `mode=off` 跳过，off 仍拒元数据与非法目标（`scope/runtime.go` 注释与 `guard_scope.go` 一致）。
- 任务创建有一个**提示性预检**（`server/scope_preflight.go`）：只检查请求里显式 `targets`，越界拒绝创建并写 `layer="preflight"` 的 deny 审计（allow/跳过不写），DNS 失败仅 warning；它不替代执行期强制。

### 3.2 网络层：记录代理 + 直连拨号

- 记录代理（`traffic/`）是**强制边界**：`traffic/scope.go` 的 `sink.Requestheaders` 在请求体被读取前按真实 URL 判定（因此大 body/流式请求也不会漏检）；deny 合成 `403`，正文非空并自带 `Content-Length`，只写 `layer="proxy"` 审计，不进流量索引。
- 选择 `Requestheaders` 而不是 `Request` 的原因：请求体 ≥5MB 的 flow 会整体跳过 `Request`；`Requestheaders` 对所有 flow 都触发。
- CONNECT 的 MITM 决策（`shouldIntercept`）**scope 优先于 fail-open 透传名单**：deny 的 CONNECT 强制 MITM，由 `Requestheaders` 回 403；该预判**不做 DNS**（握手路径不加延迟），未解析域名在 `lab` 下按 fail-closed 处理。
- 采用 lazy MITM（`ClientConnected` 关闭上游证书预取）：deny 的 CONNECT 在回 403 前不接触目标（无 TCP/SNI）；MITM 本身失败时客户端得到 502/连接错误，而不是静默出网（该失败发生在判定前，无 scope 审计，只能看日志）。
- 直连 HTTP 工具（`server/scoped_dialer.go`）：`client.Do` 前预检并 pin 解析结果；拨号层**只连 pin 的 IP**，每一跳重定向重新预检并更新 pin；拒绝写 `layer="http"` 审计。走代理的路径只做预检，权威判定在代理层。
- **代理上游 pin（R3 修复）**：判定通过的 IP 记入 pin 表，记录代理的上游拨号不再解析 hostname，而是走进程内 pin 代理（`traffic/pinproxy.go`）只连这些 IP；CONNECT 透传路径没有 addon 判定，pin 代理会先解析并补一次 IP 级 scope 判定再拨（fail-closed）。全局出口代理为 http(s) 时，链式 CONNECT 的目标被改写成 `pin 后的 IP:port`，出口代理也不会二次解析；socks5 出口无法改写 CONNECT 目标，回退为库原生拨号并打一条告警（§4-R3）。
- `off` 模式三层仍拒绝云元数据（`169.254.169.254`、`fd00:ec2::254`）与非法目标——这是"关闭"的语义边界，不是遗漏。

### 3.3 容器层（最小版已实现，runner 隔离未实现）

- 现状：`docker-compose.lab.yml` 的 `labnet` 仍是普通 bridge（未设 `internal: true`），因为 artex 需要访问外网 LLM；**没有独立的 runner 容器**，Bash/脚本在 artex 容器内执行。
- **最小版收口**：`deploy/lab/egress-firewall.sh` 在 Linux 宿主机上按 artex 容器 IP 建立默认拒绝的 FORWARD 规则：只放行已建立连接、lab 网段、显式声明的 LLM 目的地（`--allow-dest IP:port`），其余出站限速记录后 REJECT。这样即使 Agent 用 `nc`/Python socket/`curl --noproxy` 直连，也只能到靶场网段与显式端点；记录代理唯一出口的语义由"默认拒绝 + 显式白名单"实现。
- 限制：需要 Linux 宿主 root + iptables（Docker Desktop on Windows/macOS 的流量不经过宿主机 FORWARD，不适用）；规则是宿主机运维动作、不是进程内自检；LLM 端点 IP 需要按变更重新 apply（CDN 轮换建议走受控出口代理）。
- 后续：runner 容器 `--network none` 或独立 internal 网络 + 唯一出口代理 + 编排注入代理/CA，把"运行环境本身"收口，不再依赖宿主机防火墙。

### 3.4 准入层：Agent 本地可执行能力

- MCP stdio 与自定义 `command`/`script` 工具等价于在平台宿主上执行任意命令，且其行为无法被 scope（只判网络目标）覆盖。这里的强制点是**创建与启动准入**，不是运行时参数解析：
  - Agent 通过平台工具（`create_mcp` / `update_mcp` / `create_custom_tool` / `update_custom_tool`）创建本地可执行能力默认拒绝，必须管理员显式设置 `ARTEX_ALLOW_AGENT_LOCAL_EXEC=1` 并重启；
  - `ARTEX_MCP_STDIO_ALLOWLIST`（逗号分隔命令名/绝对路径）对管理员 API、平台工具、**MCP 连接启动**三条路径同时生效；连接前会再校验一次，防止直接改库或旧数据绕过创建检查；
  - 管理员通过 UI/API 配置的本地能力视为可信管理员操作（管理员本就有宿主权限），保持可用；HTTP 自定义工具与 `shell` 声明不在限制内。
- 代码：`server/localexec_policy.go`、`server/mcpdiscover.go`（`connectMCP`）、`server/server_mgmt.go`（`pgSaveMCP`）、`server/platform_tools.go`。

**三层强度不等价**：guard 可见工具语义、审计可读，但只解析固定参数；网络层按真实请求强制，但看不到工具语义且合成 403 不进流量索引。两层是串联，不能互相替代。

## 4. 残余风险清单

每条都给出代码位置或推断依据；标「已修复」的为本次已落地并有测试/自检，"后续"为尚未实现或部署侧仍需完成的部分。

| # | 风险 | 现象 | 为什么现在没解决 | 缓解 / 后续 | 代码位置或推断依据 |
| --- | --- | --- | --- | --- | --- |
| R1 | **Bash / 脚本使用原始 socket 或忽略代理** | `nc`、Python `socket`、`curl --noproxy`、二进制直连等不经过 `HTTP(S)_PROXY` 的请求不会被代理判定 | guard 只看命令行字符串；代理只对走代理的流量生效；没有 runner 容器网络收口（进程内做不到收口） | 现在：§3.3 宿主机 egress 白名单脚本（默认拒绝 + lab 网段 + 显式 LLM 端点）；后续：runner 独立网络命名空间 + 代理唯一出口 | 代理注入：`agent/worker.go`（`HTTP_PROXY=` 等）；guard 提取范围：`guard/guard_scope.go` `extractTargets`；`docker-compose.lab.yml` labnet 为普通 bridge；`deploy/lab/egress-firewall.sh` 为最小版收口 |
| R2 | **MITM 失败后的透传 host 不再经过 addon** | 某 host 之前 MITM 出错后被标记为透传，后续 CONNECT 直接隧道转发，`Requestheaders` 看不到其中的 HTTP 请求 | 这是 go-mitmproxy 的 fail-open 设计：为可用性保留透传；scope deny 虽会强制重新 MITM，但透传中的请求没有逐请求审计 | 现在：scope deny 优先于透传名单、失败有日志、pin 代理对无 pin 的透传 CONNECT 补一次 IP 级判定；后续：透传名单按策略变更失效，或对透传 host 也做记录级审计 | `traffic/traffic.go` 的 `pass`/`maybePassthrough`；`traffic/scope.go` 的 `shouldIntercept`；`traffic/pinproxy.go` 的 `pinTargetIPs` |
| R3 | **DNS 解析与连接不一致（rebinding）** | 判定时解析到的 IP 与真正连接时的 IP 可能不同 | 直连路径已用"判定后 pin、只连 pin 的 IP"消除；代理路径此前由库二次解析 | **已修复**：代理上游改为进程内 pin 代理，只连判定时的 IP；无 pin 的 CONNECT 透传先解析 + 补判定再拨；http(s) 出口链式 CONNECT 改写成 pin 后的 IP:port。残余：socks5 出口无法 pin（回退库拨号并告警）；https 出口代理证书不校验（与 MITM 既有信任模型一致） | `server/scoped_dialer.go`；`traffic/pinproxy.go`（`upstreamProxyForDialer`/`pinTargetIPs`/`dialPinnedIPs`）；`traffic/scope.go` 的 `Requestheaders` 写 pin |
| R4 | **MCP stdio = 可配置任意子进程** | MCP 服务器可配置 `command/args/env`，由平台启动；自定义 `command`/`script` 工具同样在本机执行命令 | MCP 是通用 JSON-RPC，参数没有统一的 host/url 语义；创建入口在模型可达的平台工具里 | **已修复创建/启动准入**（§3.4）：Agent 创建默认拒绝、`ARTEX_MCP_STDIO_ALLOWLIST` 三条路径生效、连接前再校验。残余：MCP 工具调用的参数仍没有 scope 语义（需逐个服务器评估）；管理员历史创建的命令工具仍按可信配置执行 | `db/config.go` 的 `MCPServer`；`server/mcpdiscover.go` 的 `connectMCP`；`server/platform_tools.go` 的 `create_mcp`/`create_custom_tool`；`server/localexec_policy.go` |
| R5 | **提示注入可诱导 Agent 在"允许的边界内"做坏事** | 目标页面/工具输出里的指令可让 Agent 选错路径、打包数据发往允许的地址、或滥用允许的工具 | 没有内容可信度标记；LLM 无法稳定区分"数据"与"指令"；审批门只在特定动作触发 | 现在：scope 边界 + 审批 + 审计；后续：外部内容来源标记、敏感动作强制人工审批、对工具输出做净化/隔离 | 审批门 `guard`/`intercept`；scope 只看目标不看内容；`traffic/` 记录正文进入模型上下文 |
| R6 | **单管理员 / 无 RBAC / JWT 无吊销 / CORS `*`** | 只有一个管理员密码（settings 单键）；JWT 签发后 7 天内无法撤销；CORS 允许任意源 | 单机个人工具定位，多用户与权限模型不在本周范围 | 现在：只监听 127.0.0.1、反代加 HTTPS、JWT key 在可执行文件旁 0600；后续：RBAC、token 版本号/黑名单、显式 Origin 白名单 | `server/auth.go`：`authPassKey`、`jwtTTL=7d`、`signJWT`/`verifyJWT` 无撤销表；`server/server.go` 的 `cors()` |
| R7 | **LLM 上游数据出境** | 提示词、目标响应、漏洞证据会发往配置的模型服务商；`HTTP(S)_PROXY` 不等于内容不出境 | 模型由用户配置（base_url/key/可选代理），平台不限制目的地 | 现在：默认关闭 LLM 录制；后续：私有化模型或强制 LLM 代理/白名单，部署前确认数据合规 | `agent/provider.go`（按 profile 配置代理，空=直连）；LLM 配置存 DB（不落日志） |

补注（与第 3 周 e2e 结论一致）：自定义 **http** 工具已接入预检 + pin；`enrich` 探活在 scope 启用时必须走记录代理，代理不可用（capture 关闭/未启动）则跳过探测而不是直连（fail-closed，`enrich/enrich.go` 的 `probeClient`），`mode=off` 时保持原有代理行为；**notify 投递**属于平台出站，有独立 SSRF 守卫但刻意放行 RFC1918 内网中继（`notify/http.go`），不并入 scope 判定。

## 5. 部署建议

- 只监听回环：`-addr 127.0.0.1:8787`、记录代理 `127.0.0.1:8788`；**不要把 8788 暴露到任何可路由地址**。
- 若需远程访问：前置反向代理做 HTTPS 与访问控制，后端仍只监听 127.0.0.1；不要直接把端口映射到公网。
- 运行主机保持"不通公网或只通 LLM 端点"；靶场用独立网络命名空间/网段，与办公网、生产网隔离。
- Linux 宿主用 `deploy/lab/egress-firewall.sh` 给 artex 容器装默认拒绝的出站白名单（详见脚本头部；`--dry-run` 先核对，`remove` 可回滚）。Docker Desktop 宿主不经过 FORWARD，不适用该脚本。
- 审计文件默认 `<data>/scope-audit.jsonl`（64 MiB 轮转为 `.1`，单份备份）；需要长期留存时由运维定期复制归档，**不要删除**。策略正文永不进日志，加载失败只记脱敏错误。
- `jwt.key` 在可执行文件旁（0600），`data/` 是运行态（traffic SQLite、CA、上传、transcript）；二者都不进仓库，定期备份 `data/` 与 PostgreSQL。
- 开启任何外联型功能（流量捕获、LLM 录制、web 搜索）前先确认数据合规；LLM key 只放环境变量或 `.env.lab`（不提交）。
- 变更策略走 `PUT /api/scope`（原子写 + 热更新）；显式 `-scope-mode off` 的进程为只读应急态（PUT 返回 409）。

## 6. 应急停止

1. **停任务**：在 UI 暂停/停止相关任务，确认运行中的 Agent 已停止（取消带具名原因，日志可追溯）。
2. **先导出审计**：`GET /api/scope/audit?limit=1000` 或直接复制 `data/scope-audit.jsonl`，另存后核对 layer/code/digest。
3. **切应急模式**：以 `-scope-mode off` 重启（显式 flag = 硬关闭：不加载策略、不生成默认策略、运行期 PUT 返回 409；策略文件保持原样，重启去掉 flag 即恢复）。
4. **断网**：停止 lab compose 或摘除容器网络/防火墙封禁出口，避免残留进程继续外联；停用记录代理。
5. **吊销凭据**：在模型服务商侧吊销/轮换 LLM API key，更新 `.env.lab`；如怀疑平台被控，轮换管理员密码并删除 `jwt.key` 使所有会话失效。
6. **保留证据**：`data/`（scope-audit.jsonl、traffic 索引/正文、transcript）、日志页导出、容器与数据库快照；**不要删除 `scope-audit.jsonl`**，后续复核以它为准。
7. **复盘**：按审计 `layer`（guard/proxy/http/preflight）逐条核对越界请求是否被拦、是否有未覆盖路径，再把新发现补进 §4。

## 7. 不做的承诺

- 不添加 getshell、后渗透、凭据复用、内网横向等能力；不把本平台包装成"自动化攻击武器"。
- 不接受真实目标用例、真实客户数据或"仅此一次"的例外请求；仓库内示例只用保留地址与靶场容器名。
- 不承诺"通过评审即安全"：三层强制保证边界与可追溯，不保证 Agent 判断正确、不保证零绕过。
- 不在文档、示例或测试里提供任何针对真实系统的扫描/利用步骤。

## 8. 参考（只引用，不构成能力背书）

- OWASP Top 10 for LLM and GenAI（OWASP GenAI Security Project）：<https://genai.owasp.org/initiative/owasp-top-10-for-llm-and-genai/>
- AISI《Incident Report: unsanctioned agent behaviour during cyber testing》（2026-08）：<https://www.aisi.gov.uk/blog/incident-report-unsanctioned-agent-behaviour-during-cyber-testing>
- XBOW 的 scope enforcement / 分层安全描述（产品文档页）：<https://xbow.com/platform/guardrails-and-governance>
