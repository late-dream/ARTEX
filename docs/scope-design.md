# 授权范围（RoE / scope）判定语义

> 本文件是 `scope` 决策层的唯一语义来源：输入**已解析**的目标，输出可解释的放行/拒绝与审计记录。
> 只做决策——不发网络请求、不做 DNS 解析、不做计数、不写数据库。示例目标只使用回环、私网、文档网段（如 `192.0.2.0/24`）与云元数据地址；规则里的 `vulnlab`、`*.lab.internal` 只是靶场示例域名，与真实目标无关。不含任何真实目标。

## 1. 目标与非目标

**目标**：把"这次操作是否落在授权范围内"收敛成纯函数 `Evaluate(policy, target, now) → Decision`，让工具审批、记录代理、HTTP 直连与 HTTP API 共用同一套判定、同一批错误码与同一条审计格式。**判断"是否真实目标"不在本层**——只按规则判定，靶场边界由部署与操作者保证，代码不做情报猜测。

| 非目标 | 为什么 |
| --- | --- |
| DNS 解析 / 发请求 / 跟随重定向 | 本层不碰网络：解析、连接、跳转都由调用方负责（要缓存、超时、可注入）；自己解析会让单测必须联网，"判定时解析、连接时再解析"的不一致也更难解释；能发请求就无法自证没越界 |
| 限流与计数 | `budget` 只承载字段、由执行层消费；本层计数会让同一策略在重启或多实例下给出不同答案，破坏纯函数与可复现 |
| 依赖 `guard`/`traffic`/`server` | 依赖只能单向（接入层 → 本层）；反向依赖会成环，包也无法单独测试 |

**运行时容器（`Runtime`）不属于决策语义。** `scope.Runtime` 只承载「当前策略版本 + 审计出口」的配对（`atomic.Pointer[Policy]` + `*Recorder`），让工具层/代理层/HTTP 层共享同一份策略与同一条审计。它不做 DNS 解析、不发请求、不计数、不访问数据库，因此不违反本节任何一条非目标；DNS 与连接仍由接入层完成并各自限时。它也不提供「`mode == off` 就跳过判定」的快捷路径——`off` 仍拒绝元数据与非法目标（§2/§4），跳过会把这条保护关掉。

## 2. 数据模型

JSON 键用下划线，Go 字段用小驼峰。**未知字段一律报错**：拼错字段会让策略静默失效，比启动失败危险得多。缺省 `version`/`mode` 由加载器回填；`nil` 策略等价 `off`（未配置策略时的兼容行为；除元数据、非法目标与非法策略外放行），接入层不得把读取/解析失败降级为 `nil`，热更新指针不得为 `nil`。

| 对象 | 字段 | 类型 | 取值 | 缺省 |
| --- | --- | --- | --- | --- |
| Policy | `version` | int | ≥1（显式 0/负数报错；`null` 等同未写） | `1`（未写时回填） |
| Policy | `mode` | string | `off`/`lab`/`authorized` | `off` |
| Policy | `allow` / `deny` | []Rule | 各 ≤256 条 | `[]` |
| Policy | `budget` | Budget | 结构，全 `0`=不限制 | 全 `0` |
| Policy | `window` | Window? | 结构 | `null`=不限制 |
| Rule | `type` | string | `cidr`/`ip`/`domain`/`port`（`port` 仅限 deny；大小写不敏感，Normalize 归一为小写） | 必填 |
| Rule | `value` | string | 见 §3 | 必填 |
| Rule | `note` | string | 自由文本 | `""` |
| Target | `scheme` | string | `http`/`https`/空 | `""` |
| Target | `host` | string | 主机名或 IP 字面量（已归一小写、去末尾点与首尾空白） | 必填 |
| Target | `port` | int | 1–65535 | http 80 / https 443 |
| Target | `ips` | []IP | 解析结果，可为空 | `[]` |
| Decision | `allow` | bool | 真=放行 | — |
| Decision | `code` | string | §6 任一 | — |
| Decision | `reason` | string | 中文，含模式、命中分支、解析到的 IP | — |
| Decision | `rule` | Rule? | 命中的规则 | `null`=默认分支 |

`Budget`：`max_requests_per_target`（次）、`max_concurrent_per_target`（个）、`max_duration_seconds`（秒），int，`0`=不限制。`Window`：`start`、`end`，RFC3339，要求 `start < end`。

为什么这样切：`ips` 由调用方填充，本层才敢承诺"不做 DNS"。Target 另有 `method`/`url` 两个仅审计字段（缺省 `""`），决策只看 scheme/host/port/ips——避免制造"路径/方法级授权"的错觉，也让审计目标剥掉 query 再落盘。`reason`/`rule` 是唯一能回答"为什么"的字段，只给 code 的审计无法复核。**Entry**（审计记录）的字段与缺省见 §7。

## 3. 匹配语义

- **cidr**：规则编译成前缀，`Target.ips` 中**任一**地址落入即命中；`ips` 为空 → 不命中（本层不猜解析结果，"未解析"由 §4/§5 分支处理；字面量 Host 需调用方先回填 `ips`，见 §9）。
- **ip**：精确相等；比较前对两侧 `Unmap()`，让 `::ffff:127.0.0.1` 与 `127.0.0.1` 等价——否则换个写法就能绕过文本匹配。
- **domain**：先归一 Host（小写、去末尾点）再比。精确规则只匹配该主机名；`*.lab.internal` 匹配**任意一级或多级**子域，但**不含 apex**（`lab.internal` 本身不命中）；除前缀 `*.` 外不允许出现 `*`；Host 是 IP 字面量时 domain 规则不适用，交给 `cidr`/`ip`。
- **port**：与 `Target.port` 比较，单值或闭区间 `起-止`，区间两端都包含；编译期校验 1–65535 且 `起 ≤ 止`。**只允许出现在 deny**：规则是扁平 OR，allow 里一条 `port` 等于放行全网该端口，Validate 直接报字段错误。数值按十进制解析：接受前导零、正号与区间两端空白（`08080`、`+8080` 视为 8080），属有意的宽松度。

下表就是测试用例清单，其余例子不得另造写法：

| 规则 | Target | 结果 |
| --- | --- | --- |
| `cidr 172.16.0.0/12` | `ips=[172.18.0.10]` | 命中 |
| `cidr 172.16.0.0/12` | `ips=[192.0.2.10]` | 不命中（公网文档网段） |
| `ip 127.0.0.1` | `ips=[::ffff:127.0.0.1]` | 命中（Unmap 后相等） |
| `domain api.vulnlab` | `host=API.VULNLAB.` | 命中（归一后相等） |
| `domain *.lab.internal` | `host=a.b.lab.internal` | 命中（多级子域） |
| `domain *.lab.internal` | `host=lab.internal` | 不命中（不含 apex） |
| `port 8000-8100` | `port=8080` | 命中（闭区间） |
| `port 8000-8100` | `port=8101` | 不命中 |
| `cidr 10.0.0.0/8` | `ips=[]` | 不命中（空 IP 不猜） |

## 4. 决策优先级

1. **目标字段非法**（策略自身合法时；策略非法先 fail-closed，见本节末） → `deny_invalid_target`：Host 为空、Port 不在 1–65535、scheme 既非空也非 http/https。此时谈授权没有意义，先暴露调用方 bug。
2. **时间窗口**（`off` 除外）→ `deny_time_window`：`window` 非空且 `now` 不在 `[start, end]`。窗口是"策略此刻是否生效"的总开关，必须排在规则前，否则 allow 规则会把暂停期绕过去。
3. **deny 规则**（`off` 除外）→ `deny_rule`：按输入顺序取第一条命中。deny 高于 allow，因为"明确禁止"比"明确允许"更具体、更不该被覆盖。
4. **allow 规则** → `allow_rule`：按输入顺序取第一条命中。`off` 下也评估，但只用于第 5 步的放行例外（它只放行、不新增拒绝，不违背"关闭"的承诺）。
5. **元数据地址** → `deny_metadata`：`ips` 任一（或等价 IP 字面量 Host）落在 `169.254.169.254/32`、`169.254.170.2/32`、`100.100.100.200/32`、`fd00:ec2::254/128`，且未命中 allow。放在 allow 之后以保留"显式 allow 可放行"（allow 按 `ips` 匹配：字面量 Host 需调用方先回填 `ips`，否则无法覆盖兜底）；默认拒绝是因为云元数据天然不属于任何授权目标。
6. **模式默认**：`off` → `allow_rule`（reason 注明"scope 已关闭"）；`lab` → 见 §5；`authorized` → `deny_not_in_allowlist`。

时间窗口是**闭区间** `[start, end]`：`now == start`、`now == end` 都算窗口内。操作者手写结束时刻，直觉就是"到这一刻为止"；相邻窗口共用边界不漏空洞，重叠一秒只多放行一秒、不会扩到窗口外。窗口字符串解析失败按窗口外处理（fail-closed），code 仍为 `deny_time_window`，reason 说明格式非法。**策略自身非法**（未知 mode、规则编译失败）在任何模式（含 `off`）都先于目标字段校验与时间窗口判定、fail-closed 到 `deny_not_in_allowlist`；`off` 只跳过时间窗口与 deny 的求值，不跳过策略有效性校验。

## 5. 三种模式的行为表

下表是**无任何规则命中**时的默认分支；命中 allow 恒为 `allow_rule`，命中 deny 恒为 `deny_rule`（`off` 不评估 deny）。

| 目标 | `off` | `lab` | `authorized` |
| --- | --- | --- | --- |
| 私网/回环/链路本地（含解析到这些地址的域名） | 放行 `allow_rule` | 放行 `allow_lab_default` | 拒绝 `deny_not_in_allowlist` |
| 公网 IP 或解析到公网的域名 | 放行 `allow_rule` | 拒绝 `deny_public_egress` | 拒绝 `deny_not_in_allowlist` |
| 未解析（`ips` 空、Host 非 IP 字面量） | 放行 `allow_rule` | 拒绝 `deny_ip_mismatch` | 拒绝 `deny_not_in_allowlist` |
| 元数据地址（§4 第 5 步） | 拒绝 `deny_metadata` | 拒绝 `deny_metadata` | 拒绝 `deny_metadata` |

`lab` 要求 `ips` **全部**满足 `IsLoopback`/`IsPrivate`/`IsLinkLocalUnicast`，混入一个公网地址就按 `deny_public_egress`（fail-closed：混合结果通常意味着解析被污染或负载均衡跨网）；Host 是私网 IP 字面量而 `ips` 为空时同样放行，字面量本身就是可信落点；在无规则命中的默认分支里，Host 是公网字面量时直接拒绝——即使调用方回填了私网 `ips`；若命中显式 allow 则按 §4 返回 `allow_rule`（显式规则优先于模式默认）。

## 6. 错误码

| code | 含义 | 典型原因 | 可重试 |
| --- | --- | --- | --- |
| `allow_rule` | 命中 allow 规则，或 `off` 模式放行 | 规则命中；scope 已关闭 | — |
| `allow_lab_default` | `lab` 下目标全部落在私网 | 靶场容器/本机地址 | — |
| `deny_rule` | 命中 deny 规则 | 明确禁止的地址 | 否（需改策略） |
| `deny_metadata` | 云元数据地址 | SSRF 指向 169.254.169.254 等 | 否 |
| `deny_time_window` | 当前不处于授权窗口；窗口格式非法也归此码（按窗口外处理） | 策略尚未生效/已过期 | 是（窗口内重试） |
| `deny_invalid_target` | 目标字段非法 | Host 空、Port 0 或越界、scheme 非 http(s) | 否（调用方改参数） |
| `deny_public_egress` | `lab` 下目标含公网地址 | 域名解析到公网、直连公网 IP | 否（需显式 allow） |
| `deny_ip_mismatch` | 无法确认落点（`ips` 为空） | 未解析或解析失败 | 可能（解析成功后再试） |
| `deny_not_in_allowlist` | `authorized` 下无规则命中；或策略非法时 fail-closed（任何模式，含 `off`） | 默认拒绝模式未加规则；未知 mode、规则编译失败 | 否（需改策略） |

`deny_port`、`deny_budget` 保留在契约里、本层不产生（端口由规则判定，预算由执行层计数）：调用方因此能按同一张表解释未来的拒绝，不用再发明第二套词汇。

## 7. 审计格式

```json
{"ts":"2026-01-02T03:04:05Z","task_id":"t-1024","agent":"worker","layer":"proxy","tool":"WebFetch","method":"GET","target":"http://192.0.2.10:8080/","decision":"deny","code":"deny_public_egress","reason":"lab 模式：解析到 192.0.2.10（公网），不在允许范围","policy_digest":"3f2a9c1d4e5b6a7c"}
```

| 字段 | 类型 | 缺省 | 含义 |
| --- | --- | --- | --- |
| `ts` | string | — | 判定时刻，RFC3339 UTC（允许亚秒） |
| `task_id` / `agent` | string | `""` | 谁在做；非任务上下文留空 |
| `layer` | string | — | `guard`/`proxy`/`http`/`preflight`，用来定位"看似拦了、其实放过去了"的路径 |
| `tool` / `method` | string | `""` | 用什么手段 |
| `target` | string | `""` | 原始 URL 或 `host:port`；http(s) URL 落盘前剥掉 userinfo/query/fragment（避免凭据进审计），`host:port` 原样保留；解析失败时退化为按首个 `?`/`#` 截断（尽力而为） |
| `decision` / `code` / `reason` | string | — | 结论与依据 |
| `policy_digest` | string | — | 判定时策略的 sha256 前 16 位，回答"当时按哪一版判的"并做热更新判重 |

只记六要素（何时、谁、在哪层、对什么、依据哪条、哪版策略）就够复原一次决策；请求头与正文不进审计，避免审计本身成为泄漏面。**Entry** 即这一行对应的 Go 结构体。

`Recorder` 的运行时语义：`Append` 不做 fsync、不重试，正常路径微秒级；极端慢 I/O 下可能短暂阻塞；写盘失败只记 `LastError`、不丢内存记录；`Close` 后 `Append` 静默丢弃（不 panic）；`Recent` 返回副本，`Stats` 是累计值（不随环形缓冲覆盖而减少）。

`Recorder` 的落盘支持**单文件轮转**（`NewRotatingRecorder`，由 `ARTEX_SCOPE_AUDIT_MAX_BYTES` 控制，默认 64 MiB，`0` 关闭）：当前 JSONL 写到上限时先 `Sync`、关闭并改名为 `<path>.1`，再从空文件继续写；只保留一份备份，磁盘占用约 2×上限。轮转只影响磁盘文件，不改变 `Entry` 格式，也不影响内存环形缓冲与 `Recent`/`Stats`（审计页仍能看到最近 2000 条）；重启后按已有文件大小继续计算阈值。轮转失败不中断审计：继续写原文件并关闭本进程的轮转，错误记入 `LastError`。需要长期归档时由运维定期采集文件，不依赖记录器无限保留——`off` 模式下轮转同样生效，避免审计文件吃满磁盘。

`policy_digest` 必须与判定取自**同一次策略快照**：`Runtime.Evaluate` 返回 `(Decision, digest)`，调用方用同一个 digest 写 `Entry.PolicyDigest`；禁止先 `Evaluate` 再另读 `Policy().Digest()`——热更新可能插在两次读之间，审计会记成另一版策略。

**多目标工具调用**：一次工具调用（如一条 Bash 命令带多个 URL）可能产生**多条 `Entry`**，每个被判定目标一条（单次调用最多判定 8 个目标）；`ts`/`task_id`/`tool` 相同的连续条目即同一次调用，按这三个字段即可聚合出调用级视图，记录器不额外生成调用 ID。未被提取到目标、或不属于目标类工具（如 `Read`）的调用不产生 scope `Entry`；提取阶段被文件扩展名/参数位规则排除的 token 也不产生 `Entry`——它们是"没被认定为目标"，而不是"判过了但没记"。

## 8. 已知限制

> 状态更新（第 3–4 周）：第 2 周列出的限制里，**DNS 重绑定**与**代理层判定/连接不一致**已在接入层解决（直连拨号 pin、代理上游 pin）；其余为决策层有意保留的语义或尚未实现的能力，逐条标注如下。

- **DNS 重绑定（部分解决）**：直连 HTTP 工具预检后把解析结果 pin 进请求 ctx，拨号层只连 pin 的 IP（`server/scoped_dialer.go`）；记录代理在 `Requestheaders` 判定后把 IP 写入 pin 表，上游经进程内 pin 代理只连这些 IP（`traffic/pinproxy.go`），判定与连接使用同一组地址。**仍存在**：全局出口为 socks5 时无法改写 CONNECT 目标，回退为库原生拨号并告警；工具层与网络层各自解析一次（权威判定在网络层，工具层拦截只是早期提示）；IDNA 未做 ASCII 转换，非 ASCII 域名按原文比较，可能不命中（fail-closed 而非放行）；本层仍信任调用方传入的 `ips`，不做任何解析。
- **MITM 失败后的透传（仍存在）**：go-mitmproxy 对"代理自身/协议原因"失败的 host 改为透明隧道，隧道内的请求不再经过 addon，因此没有逐请求的 scope 判定与流量记录；scope deny 的 CONNECT 会强制重新 MITM（拒绝优先于透传名单），但透传中的目标无法逐请求复核（详见 [safety.md](safety.md) R2）。
- **Budget 未计数（仍存在）**：字段只承载、不读取；限流由执行层消费，本层结论里不会出现 `deny_budget`。第 4 周仍未把预算接入执行层。
- **规则是扁平 OR（仍存在）**：规则之间没有 AND，所以 `port` 规则被限制为只出现在 deny（allow 中出现即 Validate 报错，否则等于放行全网该端口）。
- **判定粒度与写法（仍存在）**：只看 host/port，路径、方法、请求头不参与（"范围允许"不等于"该路径合法"）；`*.` 匹配多级，不要按 TLS 证书的单级通配理解；`192.0.2.1-192.0.2.9` 这类 IP 范围需写成 CIDR，只有端口支持 `起-止`；在策略语义内，元数据是 `off` 仍拒绝的例外；目标/策略非法仍会拒绝。
- **单次判定约 1–2µs（仍存在/未变）**：规则在每次 `Evaluate` 时重新编译、不做缓存，5 条规则的策略实测约 1.3–1.7µs（随机器与负载变化）；工具调用路径可忽略，若将来需要高频判定再加预编译 `Evaluator`。接入层的 DNS 缓存/超时与 pin 不改变本层耗时。

## 9. 与接入层的接口

- **依赖方向**：接入层 → 本层。本包只 import 标准库、不引入第三方依赖，也不反向引用业务包，既能单独测试也不会成环。
- **工具审批（guard 的 PreToolUse）**：`TargetFromURL`/`TargetFromHostPort` → 带 2s 超时解析并回填 `ips` → `EvaluateAt(now)`；拒绝时走既有 block 语义并 `Append(layer="guard")`，放行后继续既有审批规则——scope 与审批是**串联**，不是二选一。IP 字面量 Host 必须由调用方回填其自身 `ips`，否则 cidr/ip 规则（含 deny）不生效、lab 默认仍按私网字面量放行；`TargetFromURL` 在无 scheme 时按 http 解析、未知 scheme 不补端口，非法目标统一由决策层判 `deny_invalid_target`。
- **记录代理（traffic）与 HTTP 直连**：同一流程。代理拒绝时合成 403 且不转发；直连在请求前预检（快速失败、错误可读），预检把解析结果 pin 进 ctx，拨号层**只连 pin 的 IP**（不再二次解析）并按 host+`ip:port` 再判定；进程环境 `HTTP(S)_PROXY` / `spec.proxy` 路径只有预检（连接的是代理，由代理层强制）。拒绝分别记 `layer="proxy"`、`layer="http"`（只记 deny；http 条目含 tool/method/task_id/agent/digest，target 由 Recorder 脱敏）。
- **HTTP API**（`server/scope_api.go`）：策略只存文件、不写数据库；请求路径不加锁；全部端点都由全局 `cors(requireAuth(...))` 包住（未登录 401），错误统一 `{"error":"..."}`。**与资产侧区分**：`GET /api/tasks/{id}/scope`、`POST /api/companies/{id}/scope` 管的是「资产范围/覆盖度」；本组接口管的是「授权范围（RoE）」，不要混用。
  | 方法 / 路径 | 作用 | 成功响应 |
  | --- | --- | --- |
  | `GET /api/scope` | 当前策略、digest、审计计数、策略文件路径、是否处于应急停止只读态 | `{mode, digest, policy, stats:{allow,deny}, path, disabled}` |
  | `PUT /api/scope` | body `{"policy":{...}}`：`ParsePolicy`（Normalize+Validate）→ 原子写文件 → 热替换；digest 不变时不写盘；显式 `-scope-mode off` 的进程返回 409 且不写盘 | `{digest, mode, changed}` |
  | `GET /api/scope/audit` | 最近审计条目（新→旧）；query：`limit`（默认 200，1..1000）、`decision=allow\|deny`、`layer=guard\|proxy\|http\|preflight` | `{entries, total, allow, deny}` |
  | `POST /api/scope/check` | body `{"url":...}` 或 `{"host":...,"port":...}`：只判定 | `{allow, code, reason, digest, target:{host,port,ips}}` |
  | `POST /api/scope/validate` | body 为策略 JSON 本身：只 `ParsePolicy`（Normalize+Validate），不写文件、不换指针、不写审计 | `{ok:true, digest, diff?}`（与当前策略不同时给 diff 摘要） |
  | `GET /api/scope/preset/lab` | 返回 `DefaultLabPolicy()`，供页面"恢复默认 lab 策略"预填编辑器 | Policy JSON |
  - `check` 会解析域名（2s 预算，仅为判定回填 `ips`），但**不发目标请求、不写审计、不计数**；`url` 与 `host+port` 只能二选一。`lab` 下未解析域名的结果仍是 `deny_ip_mismatch`（fail-closed）。
  - audit 的过滤在 Handler 层对 `Recorder.Recent(limit*2)` 做（环形缓冲 2000 条，本周不做游标分页）；`total` 是扫描窗口内命中过滤条件的条数（可能大于 `entries` 长度），`allow`/`deny` 是命中条目的判定计数，不是进程累计值（累计值在 `GET /api/scope` 的 `stats`）。
  - `validate` 的 body 是策略 JSON 本身（不包 `{"policy":...}`），只解析/归一/校验：用于页面保存前预检，不落盘、不换 Runtime 指针、不写审计；非法输入返回 400 且带字段定位。`preset/lab` 只读无副作用。
  - PUT 的顺序是「先解析校验 → 再原子写文件（同目录临时文件 + rename）→ 最后换 Runtime 指针」：非法策略/半截 JSON/未知字段返回 400，内存与文件都保持旧版；策略正文可能含客户域名，**永不进日志**（只记 digest/mode），也从不写数据库。
  - 应急停止（显式 `-scope-mode off` 启动）：该进程不加载策略文件、不生成默认策略，`PUT /api/scope` 返回 409（`ErrScopeDisabled`）且不写盘，`GET /api/scope` 返回 `disabled:true`；`check`/`audit` 仍可用（只读诊断）。它是**单向**的：重启去掉 flag 即恢复原策略文件，不存在"保存一下就把拦截重新打开"的路径。
  - 默认策略生成（`cmd/artex`）：只在 `-scope-mode lab` 且策略文件不存在时写一份默认 lab 策略；`authorized` 不生成文件——空 authorized 策略即"默认拒绝"，生成 lab 策略反而会把用户显式选择的严格模式降级。
  - 任务创建预检（`POST /api/tasks` 的可选 `targets` 字段）：只判请求里显式列出的 URL / IP / 域名 / host:port，**不扫描** description/goal 自由文本；判定复用本节的 `check` 链路。`mode=off` 或策略未加载直接跳过；DNS 解析失败、格式不支持、网段近似只回 `warnings`，不阻止创建；明确越界返回 400 并在错误里列出 host 与 code，同时写一条 `layer="preflight"` 的 deny 审计（allow、格式不支持、DNS 失败不写）。CIDR 按掩码后起始地址、未写端口按 http/80 近似判定。`targets` 不参与执行，也不改变 Agent 的探索目标。
  - 热更新：`Runtime` 对象本身不变，内部策略指针 `atomic.Pointer` 换版；工具层/代理层/HTTP 层共享同一实例，**不遍历任务、不推送**（任务创建与遍历无同步，推送必然漏掉新建任务）。`Runtime.Evaluate` 返回 `(Decision, digest)`，判定与审计必须取同一次快照（§7）。
  - 示例（仅本机；`TOKEN` 为登录后的 JWT）：
    ```bash
    curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/scope
    curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -X PUT \
      http://127.0.0.1:8787/api/scope \
      -d '{"policy":{"version":1,"mode":"lab","allow":[{"type":"cidr","value":"127.0.0.0/8"}]}}'
    curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:8787/api/scope/audit?limit=20&decision=deny&layer=proxy'
    curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -X POST \
      http://127.0.0.1:8787/api/scope/check -d '{"host":"127.0.0.1","port":8080}'
    curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -X POST \
      http://127.0.0.1:8787/api/scope/validate \
      -d '{"version":1,"mode":"lab","allow":[{"type":"cidr","value":"127.0.0.0/8"}]}'
    curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/scope/preset/lab
    ```
  - UI（第 4 周）：`/system/scope` 页面提供当前状态（mode/digest/统计/策略路径）、策略 JSON 编辑 + 校验 + 保存确认 + 恢复默认 lab、快速 check、审计表格（decision/layer 过滤，可选 10s 自动刷新）；全局 LAB/AUTHORIZED 横幅在布局顶部提示当前模式。页面只调用本节 API，不引入额外后端能力。

## 10. 待定语义

无。窗口边界、混合 IP 判定、未解析域名的 code、审计格式、元数据地址表均已定稿，结论见 §2–§7；后续若需调整，先改本文档、再改代码与用例。
