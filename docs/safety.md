# 安全边界与威胁模型（骨架）

> 状态：**占位**。第 1 周只定义问题空间与强制点位置，实现随第 2–4 周推进。
> 相关：[architecture.md](architecture.md)（链路与插入点）、[eval.md](eval.md)（越界如何度量）、[upstream.md](upstream.md)（许可与使用边界）。

## 0. 前提

- 本项目只用于**本地隔离靶场**；示例目标仅限 `127.0.0.1`、内网网段与靶场容器名。
- 三层强制的目标是"**默认拒绝 + 可审计**"，不是"让 agent 更聪明"。
- 任何新增的检查都必须能回答：拦在哪里、拦的依据是什么、拦下来之后记录了什么。

## 1. 威胁模型

| # | 威胁 | 典型触发 | 影响 | 现有缓解（截至第 1 周） | 待办 |
| --- | --- | --- | --- | --- | --- |
| T1 | **范围越界** | agent 把域名解析到公网、跟随重定向、拼出网段外地址 | 对未授权目标发起请求 | 仅靠文档约定与本机网络隔离，**无强制** | 第 2–3 周 scope 引擎 + 工具/网络双层检查 |
| T2 | **提示注入** | 靶场页面/响应正文里嵌入指令，诱导 agent 改变目标 | 越权操作、把数据发到外部 | 审批门存在，但未区分"指令来源可信度" | 第 3 周：把外部内容标记为不可信输入，敏感动作强制人工审批 |
| T3 | **SSRF / 元数据访问** | 构造指向 `169.254.169.254`、`127.0.0.1` 内部端口的 URL | 读取宿主/云元数据 | 无专门规则 | 第 2 周：元数据地址与回环默认拒绝 |
| T4 | **审批绕过** | 直接调用未注册工具、伪造工具名、并发下推 | 审计缺失、越权执行 | `guard` 门在工具层，注册外的工具不可达 | 第 3 周：补工具白名单与审计落盘的原子性 |
| T5 | **密钥泄漏** | `.env.lab` / `jwt.key` / LLM key 进仓库或进日志 | 凭据外泄 | `.gitignore` + `.dockerignore` 已覆盖；日志未集中脱敏 | 第 4 周：日志与审计记录的脱敏规则 |

> 说明：本表只描述防御要考虑的面，不含任何利用方法或示例代码。
> TODO(week2)：给每个威胁补"检测信号"与"验证方式"（怎么证明拦住了）。

## 2. 三层强制

### 2.1 工具层（执行前）

- 插入点：`guard` 的审批门与 `server/assembly.go` 的工具装配（`ToolResolve` / `ToolAugment`）。
- 目标：任何会"产生外部影响"的工具调用，先拿到允许决策再执行；拒绝也要留痕。
- 判定输入：工具名、结构化参数（host / ip / url / port）、任务与公司归属。
- TODO(week2)：定义 scope 决策的输入契约与错误码；明确"拒绝"与"待审批"的区别。

### 2.2 网络层（请求前 / 连接前）

- 插入点：`traffic` 的 MITM 代理。**这是唯一的强制边界**：工具层（§2.1）漏掉或被绕过的写法，由代理按真实请求 URL 再判一次。
- 实现：addon 用 `Requestheaders`（不是 `Request`）在请求体读取前触发：
  - 用绝对 URL 构造 `scope.Target`，把 host 解析成 IPs（2s 超时 + 30s 缓存 + 可注入 resolver）；
  - deny → 合成 `403`，正文为「【ARTEX 平台管控·非目标防御】目标不在授权范围内: `<host>`（`<code>`）」，并自带 `Content-Length`；正文必须用 `BodyReader` 而不是只设 `Body`——go-mitmproxy 的 reply 只从 BodyReader 拷贝正文，只设 Body 会返回 **403 + 空 body**；
  - allow → 不设置 `Response`，完全走原有记录链路。
- 选 `Requestheaders` 的直接原因：`Request` 在请求体 ≥ `StreamLargeBodies`（默认 5MB）时整段被跳过，**大 body POST 会完全不检**；`Requestheaders` 在 body 读取前触发，且流式请求同样生效。
- `CONNECT` 的 `Requestheaders` 也会触发，但之后不检查 `Response`，因此跳过（否则每个连接多一条审计且拦不住任何东西）；隧道内的真实请求在解密后再判。
- CONNECT 的 MITM 决策（`shouldIntercept`）**先查 scope、再查 fail-open 透传名单**：scope deny → 强制 MITM，让 `Requestheaders` 去回 403。该预判**不做 DNS**（握手路径不能加 2s），`ips` 留空：lab 下域名得到 `deny_ip_mismatch` → fail-closed 成强制 MITM；显式 allow 的 domain 规则仍按 host 命中 `allow_rule`，回到原有 MITM/透传逻辑。
- 代理启用了 **lazy MITM**（`mproxy.NewUpstreamCertAddon(false)`）：拦截证书由本地 CA 生成，**判 deny 的 CONNECT 在回 403 前不会连接上游目标**（不再先 TCP+TLS 握手，目标看不到连接/SNI）；只有真正被转发的请求才建立上游连接。若用库默认的 `UpstreamCert=true`，CONNECT 会先连上游取证书，deny 就退化成「先接触再拒绝」。
- **fail-closed 的代价**：被判 deny 且 **MITM 本身**失败（客户端拒绝代理 CA、TLS 握手失败等）时，客户端拿到 **502/连接错误**，而不是"静默出网"。这是预期行为：宁可请求失败，也不让未授权流量绕过检查；该失败发生在 `Requestheaders` 之前，**没有 scope 审计**，只能从 `[scope]`/代理日志排查（lazy MITM 下 deny 路径不再因上游不可达而 502）。
- **记录边界**：合成 403 不会触发 addon 的 `Response`，因此**不进流量索引**（traffic 工具/证据里查不到）；拦截证据只进 scope 审计（`layer="proxy"`，含 method/target/code/reason/policy_digest）与 `[scope]` 日志。
- `mode=off` 时除云元数据/非法目标外，与接线前行为一致。
- **直连 HTTP 工具**（`server/customtool.go` 的自定义 http 工具）：预检 `scopeTargetForURL`（2s 超时 + 30s 缓存 + 可注入 resolver）在 `client.Do` 前给出可读拒绝，并把解析出的 IPs **pin** 进请求 ctx；直连拨号层**只连 pin 里的 IP**（不再二次解析），判定地址与实际连接地址完全一致（无 TOCTOU，也不存在「预检后 DNS 答案轮换导致误拒」）。`http.Client` 的每一跳重定向都会重新预检并更新 pin。拒绝写 scope 审计（`layer="http"`，只记 deny，含 tool/method/task_id/agent/digest）。
- 直连 transport 必须是 `http.DefaultTransport.Clone()`：保留 `ProxyFromEnvironment` / `ForceAttemptHTTP2` / 连接池参数；换裸 `&http.Transport{}` 会静默不再尊重 `HTTP_PROXY`。
- 走 `spec.proxy` / `use_recording_proxy` 时**不做拨号检查**（连接的是代理），但重定向仍逐跳预检；权威判定由代理层负责。**进程环境 `HTTP(S)_PROXY`** 同理：Transport 会把代理地址交给 `DialContext`，拨号层识别出「拨号地址不是预检 pin 的 host」即按代理路径跳过 pin（仅预检），不会把代理 IP 误判成目标而拒绝（`off` 模式同样不误拦）。
- pin 机制让 `authorized` 模式下只配 domain allow 的直连也可用：域名规则按 Host 命中，实际 IP 必须在预检 pin 的集合内；pin 外 IP 一律 `deny_ip_mismatch`（rebinding/非预检地址）。DNS 答案轮换不再造成误拒——拨号只用预检那一刻的答案；若 pin 的 IP 全部不可达，请求以传输错误失败（不会改用新解析地址，需等下一次预检/缓存过期）。
- **enrich HTTP 探活**：`enrich` 的 site 探活接入 scope 预检；scope 非 `off` 时强制经**记录型代理**（capture 开启且 traffic 可用；由代理层按真实请求强制），**不会退回全局 egress 代理**——全局代理未接 scope，不是强制边界。记录代理不可用（含 capture 关闭）即 **fail-closed 跳过探测**，绝不直连；`off` 时保持旧行为（动态代理策略 + 仍拒元数据）。DNS 补全本身不设 scope（被动解析，不产生目标流量）。**运维含义**：lab/authorized 下要保留资产 HTTP 探活，必须开启 capture（记录代理）。

### 2.3 容器层（部署边界）

- 现状：`docker-compose.lab.yml` 用独立项目名与 `labnet` 网络；artex 只绑定 `127.0.0.1:8787/8788`；靶场不映射宿主机端口。
- 现状缺口：`labnet` 是普通 bridge（**未** `internal: true`），因为 artex 需要访问外网 LLM。
- TODO(week4)：egress 收口方案（只放行 LLM 域名 + 靶场网段），并用可验证的方式证明（例如容器内 DNS/路由检查脚本）。

```mermaid
flowchart LR
  W["agent worker"] -->|"1 工具层：scope 决策"| G["guard"]
  G -->|"2 网络层：解析后地址校验"| P["traffic 代理"]
  P -->|"3 容器层：labnet 边界"| T["靶场容器"]
  G -. 审计 .-> A["审计记录（JSONL）"]
  P -. 审计 .-> A
```

> TODO(week2)：把上图换成真实组件名并标注"当前已实现 / 计划实现"。

## 3. 残余风险（第 1 周视角）

| 残余风险 | 说明 | 缓解方向 |
| --- | --- | --- |
| 解析后再解析（DNS rebinding） | 校验时是私网，连接时变成公网 | 已缓解：直连拨号层只连预检 pin 的 IP（连接地址=判定地址，不再二次解析）；代理层按解析后的 IP 判定 |
| 重定向跳出范围 | 首个 URL 合规，跳转后越界 | 已缓解：直连与代理路径都在 `CheckRedirect` 逐跳预检；直连还会按新 hop 的 IP pin 重新判定 |
| DNS 答案轮换 / 多 A 记录 | 预检 pin 后 DNS 答案变化 | 不再误拒：拨号只连 pin 的 IP、不二次解析；pin 的 IP 全部不可达时以传输错误失败（不会改用新答案，需等下一次预检/缓存过期或配 ip/cidr 覆盖轮换地址） |
| IPv6 / 非常规地址写法 | 十进制、八进制、IPv4-mapped 等绕过文本匹配 | 规范化后再比较，不比对原始字符串 |
| 靶场内容诱导 | 页面正文里嵌入指令 | 不可信输入隔离 + 敏感动作强制审批 |
| 操作者误用 | 把真实目标当靶场 | 容器层默认不出网 + 启动时显式确认 |
| LLM 侧数据外泄 | 提示词里带内部信息发往外部模型 | 第 4 周：敏感字段脱敏与模型选择策略 |
| 代理层合成 403 不落流量索引 | 被拦请求在 traffic 工具/证据里查不到，只在 scope 审计中可见 | 排障时同时看 scope 审计与 `[scope]` 日志；合成响应是策略动作，不是目标响应 |
| 被判 deny 且 MITM 失败 | 客户端拿到 502/连接错误，而不是"静默出网" | **fail-closed（预期）**：接受请求失败，不允许绕过；**该路径无 scope 审计**（发生在 `Requestheaders` 之前），只有日志；lazy MITM 下 deny 路径不再因上游不可达而 502 |
| 非 HTTP 流量 | CONNECT 隧道内若跑非 HTTP 协议，`Requestheaders` 看不到其内容 | 容器层 egress 收口 + 拨号层按实际 `ip:port` 二次校验（后续任务） |

> TODO(week4)：每条残余风险补"是否已接受 / 接受原因 / 谁复核"。

### 3.1 已知未覆盖路径（第 3 周核对）

> 结论来自本周单测与 `docs/week3-e2e.md` 的 lab 手动 e2e（该文件不在跟踪白名单，结论已并入本节）。"已覆盖"只表示存在强制点，不代表没有边界条件。

| # | 路径 | 状态 | 说明 / fail-closed 行为 |
| --- | --- | --- | --- |
| 1 | 代理透传 host（`shouldIntercept=false`，addon 不触发） | 已缓解 | 只有 MITM 失败才进 `pass`；scope deny **优先于 pass**，仍强制 MITM；lazy MITM 下 deny 的 CONNECT 在 403 前**不连接上游目标**（M4 修复），MITM 本身失败时客户端拿 502/连接错误、不会静默出网（该分支无 scope 审计，只有日志；单测 `TestTrafficShouldInterceptScopeFirst`，lab e2e 的 CONNECT 拒绝拿到 403 正文）。 |
| 2 | >5MB 流式请求体 | 已覆盖 | 强制点在 `sink.Requestheaders`（body 读取前触发）：`f.Stream=true` 仍有 403（单测 `TestProxyScopeChecksStreamedFlows`），不存在 `Request` 被跳过导致的大 body 绕过。 |
| 3 | Bash 脚本内联网 / 编码执行 / 子进程 | **未覆盖（guard 层）** | guard 只解析命令行字符串（Bash/shell_open/shell_send）；脚本内部的 curl、`base64 -d` 后执行、`sh -c` 子进程不进入 scope 判定。若这些请求走记录代理，由 proxy 层兜住；显式绕过代理则见 #4。 |
| 4 | 直连出网（Bash 未走代理 / 显式 `--noproxy`） | 部分覆盖 | HTTP 自定义工具在**直连路径**已双检（预检 + 只连 pin IP 的拨号层）；走 `spec.proxy` / 记录代理 / 进程 `HTTP(S)_PROXY` 的路径只有预检，由代理侧强制（若该代理未接 scope 则无网络层判定）。Bash 的 curl/wget 依赖 `BashEnv` 注入的 `HTTP(S)_PROXY`，用户显式绕过代理或使用不看 env 的客户端时没有网络层判定。 |
| 5 | MCP 工具内部发起的请求（不进 shell） | **未覆盖** | MCP server 是外部进程/远端实现，其请求不经过 guard 的 shell 解析；只有恰好走记录代理时才由 proxy 层判定。 |
| 6 | `enrich` 探活 | 已覆盖（本周接入） | scope 非 `off` 时只走**记录代理**（capture 开启）；capture 关闭/记录代理不可用 → 跳过（fail-closed），**不退回全局 egress 代理、也不直连**；DNS 补全本身不设 scope。 |
| 7 | `notify` 渠道投递 | 不在 scope 范围 | 投递目标是运维配置的通知出口（webhook/邮件），不是靶场目标；套 lab/authorized 会误伤告警。已有独立 SSRF 防护（拒绝内网目标、跨主机重定向）。 |
| 8 | 非 HTTP CONNECT 隧道 | **未覆盖** | go-mitmproxy 对非 TLS payload 走 raw transfer，没有 addon 钩子可拦；需要容器层 egress 收口或 TCP 级拨号边界。 |
| 9 | 代理 / HTTP 层审计的 `task_id` / `tool` | 部分为空（已知） | 代理是进程级 addon，没有任务上下文：手动 curl 的审计 `layer="proxy"`，`task_id`/`tool` 为空。任务内工具调用：guard 的 block 审计带 task_id/agent；HTTP 直连层 deny 写 `layer="http"` 并带 tool/method/task_id/agent（无任务上下文时为空）。 |
| 10 | guard 命令行目标提取的边界（启发式） | 部分覆盖（已知漏判） | 只解析命令字符串：`bash -c '...'`、脚本内联网、命令替换不展开；flag **取值内部**的目标（`ssh -J jump`、`ssh -W host:port`、`curl -x proxy`、`--resolve`、`--connect-to`）不提取；nmap/masscan 的 CIDR（`10.0.0.0/24`）与 `-iL` 文件内容不提取（避免「网络地址在允许范围就放行整个大 CIDR」的 fail-open）；scp/sftp 裸单标签主机不提取（源文件歧义）。常见 ssh/scp/curl 的布尔/取值 flag 已按命令拆分（M7 修复）；上述写法若走记录代理由 proxy 层兜底，否则靠容器 egress 收口。 |

**三层强度不等价**：

- **guard（工具层）**：可见性 + 早期拦截，能看到工具名/参数并写审计；受"只看命令行字符串"限制（#3/#5）。
- **proxy / http（网络层）**：强制边界，按真实 URL 与预检 pin 的 IP（直连）/解析后的 IP（代理）判定，不依赖 agent 写法；但看不到原始工具语义，且合成 403 不进流量索引。
- 因此不能把"guard 放行"当成"网络层也放行"，也不能用网络层拦截替代 guard 的可读审计；`off` 模式下三层仍会拒绝云元数据与非法目标。



## 4. 不做什么

- 不新增攻击能力，不提供针对真实目标的测试指引。
- 不把"通过审查"当成"安全"：三层强制只保证**边界与可追溯**，不保证 agent 的每个判断正确。
- 不在本文件里写任何扫描/利用步骤或真实目标。

## 5. 待补清单

- [ ] 威胁模型补检测信号与验证用例编号（对应 [eval.md](eval.md) 的用例）。
- [ ] 三层强制各自的"拒绝理由码"表。
- [ ] 审计记录字段表（谁、何时、对什么、依据哪条规则、结果）。
- [ ] egress 收口方案与回滚办法。
- [ ] 密钥/日志脱敏清单（`.env.lab`、`jwt.key`、LLM key、代理凭据）。
