// guard 的授权范围（RoE）判定：在 PreToolUse（工具层）把工具入参里的目标
// 抽出来交给 scope.Runtime 判定。
//
// 分层边界（docs/scope-design.md §1/§9）：
//   - 本文件只做「提取目标 + 解析 DNS + 调用决策层」；判定语义完全在 scope 包；
//   - DNS 必须可注入（scopeResolve），测试不打真 DNS；
//   - 提取是启发式的，但一旦认定为目标就**确定性 fail-closed**：DNS 解析失败
//     只会让 IPs 为空，由决策层按模式拒绝（lab/authorized），不存在"解析失败就
//     当作没看见"的灰色路径。文件名/版本号之类靠文件扩展名黑名单与参数位规则
//     排除，而不是靠 DNS 成败来决定是否判定。
package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/scope"
)

const (
	// scopeMaxTargetsPerCall bounds the targets judged per tool call. A shell
	// one-liner can carry dozens of URLs; judging all of them would make one
	// model turn pay N judgments and N possible DNS lookups.
	scopeMaxTargetsPerCall = 8
	// scopeResolveBudget is the TOTAL DNS budget for one tool call, not per
	// target: N × 2s would stall the model turn, and off/lab semantics already
	// fail closed on unresolved hosts where it matters.
	scopeResolveBudget = 2 * time.Second
	// scopeResolvePerHost caps a single hostname lookup, so one slow/dead
	// resolver cannot eat the whole per-call budget. The 2s call budget remains
	// the absolute cap when several different hosts are slow.
	scopeResolvePerHost = 500 * time.Millisecond
	// scopeDNSCacheTTL caches successful lookups briefly, so repeated tool calls
	// against the same host do not re-resolve (and a rebinding answer cannot flip
	// a verdict between two calls in the same action sequence).
	scopeDNSCacheTTL = 30 * time.Second
	// scopeDNSNegativeTTL caches failures briefly. A failing hostname is usually
	// a heuristic false positive (a file name, a version string); retrying it on
	// every tool call would burn the 2s budget and hammer the resolver.
	scopeDNSNegativeTTL = 5 * time.Second
	// scopeDNSCacheMaxEntries bounds the cache; expired entries are swept on miss.
	scopeDNSCacheMaxEntries = 512
)

// scopeResolve is the injectable host resolver. Tests replace it with a fake so
// they never touch real DNS; production uses the system resolver.
var scopeResolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

type scopeDNSCacheEntry struct {
	addrs   []netip.Addr
	err     error
	expires time.Time
}

// scopeDNSFlight merges concurrent lookups of the same host: hook goroutines from
// several agents may ask for one hostname at the same time, and without this each
// would spend its own DNS latency (and the resolver would see a burst).
type scopeDNSFlight struct {
	done  chan struct{}
	addrs []netip.Addr
	err   error
}

var (
	scopeDNSCacheMu  sync.Mutex
	scopeDNSCache    = map[string]scopeDNSCacheEntry{}
	scopeDNSInflight = map[string]*scopeDNSFlight{}
)

// resetScopeDNSCache clears the cache and in-flight table. Only tests call it;
// production relies on TTL expiry + the size sweep below.
func resetScopeDNSCache() {
	scopeDNSCacheMu.Lock()
	scopeDNSCache = map[string]scopeDNSCacheEntry{}
	scopeDNSInflight = map[string]*scopeDNSFlight{}
	scopeDNSCacheMu.Unlock()
}

// lookupScopeHost resolves host through scopeResolve, with a small TTL cache
// (success 30s / failure 5s) and single-flight merging. Failures caused by the
// caller's context (deadline) are not cached: they say nothing about the host.
func lookupScopeHost(ctx context.Context, host string) ([]netip.Addr, error) {
	now := time.Now()
	scopeDNSCacheMu.Lock()
	if entry, ok := scopeDNSCache[host]; ok {
		if now.Before(entry.expires) {
			addrs := append([]netip.Addr(nil), entry.addrs...)
			scopeDNSCacheMu.Unlock()
			return addrs, entry.err
		}
		delete(scopeDNSCache, host)
	}
	// Sweep expired entries before the map can grow without bound. If every entry
	// is still fresh, reset the whole map — correctness only needs the TTL, not
	// long-term caching.
	if len(scopeDNSCache) >= scopeDNSCacheMaxEntries {
		for h, entry := range scopeDNSCache {
			if now.After(entry.expires) {
				delete(scopeDNSCache, h)
			}
		}
		if len(scopeDNSCache) >= scopeDNSCacheMaxEntries {
			scopeDNSCache = map[string]scopeDNSCacheEntry{}
		}
	}
	if flight, ok := scopeDNSInflight[host]; ok {
		scopeDNSCacheMu.Unlock()
		select {
		case <-flight.done:
			return append([]netip.Addr(nil), flight.addrs...), flight.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	flight := &scopeDNSFlight{done: make(chan struct{})}
	scopeDNSInflight[host] = flight
	scopeDNSCacheMu.Unlock()

	addrs, err := scopeResolve(ctx, host)

	scopeDNSCacheMu.Lock()
	switch {
	case err == nil:
		scopeDNSCache[host] = scopeDNSCacheEntry{
			addrs:   append([]netip.Addr(nil), addrs...),
			expires: now.Add(scopeDNSCacheTTL),
		}
	case !errors.Is(err, context.Canceled):
		// 真正失败（含单 host 超时）缓存 5s：慢解析重复发生时不会再各等 500ms。
		// 只排除调用方取消——任务被中止与 host 本身无关，不该把 host 记成坏名字。
		scopeDNSCache[host] = scopeDNSCacheEntry{err: err, expires: now.Add(scopeDNSNegativeTTL)}
	}
	flight.addrs = append([]netip.Addr(nil), addrs...)
	flight.err = err
	delete(scopeDNSInflight, host)
	close(flight.done)
	scopeDNSCacheMu.Unlock()
	return addrs, err
}

// checkScope judges every target found in one tool call and returns the first
// denying decision; nil means "all allowed / no target / no runtime attached".
//
// Audit uses the digest returned by the same Runtime.Evaluate call that produced
// the decision (docs §7) — never Policy().Digest() afterwards, which could observe
// a hot-swapped policy.
func (g *Guard) checkScope(ctx context.Context, toolName string, input json.RawMessage) *scope.Decision {
	decision, _ := g.checkScopeTarget(ctx, toolName, input)
	return decision
}

// checkScopeTarget is checkScope plus the offending target, so preToolUse can put
// the host into the model-facing block message without re-parsing the input.
func (g *Guard) checkScopeTarget(ctx context.Context, toolName string, input json.RawMessage) (*scope.Decision, scope.Target) {
	rt := g.Scope()
	if rt == nil {
		// 未接入 runtime 是唯一允许跳过判定的短路条件；不得按 mode==off 跳过。
		return nil, scope.Target{}
	}
	targets := extractTargets(toolName, input)
	if len(targets) == 0 {
		return nil, scope.Target{}
	}

	// One shared deadline for the whole call; each lookup additionally gets
	// scopeResolvePerHost so one slow host cannot consume it all. DNS failures
	// leave IPs empty — the decision layer then fails closed where required.
	resolveCtx, cancel := context.WithTimeout(ctx, scopeResolveBudget)
	defer cancel()
	now := time.Now()
	for _, target := range targets {
		resolved := resolveScopeTarget(resolveCtx, target)
		decision, digest := rt.Evaluate(resolved, now)
		g.appendScopeEntry(ctx, rt, toolName, resolved, decision, digest)
		if !decision.Allow {
			return &decision, resolved
		}
	}
	return nil, scope.Target{}
}

// appendScopeEntry writes one scope audit row (docs §7). A nil Recorder only
// skips the audit write — never the judgment.
//
// 粒度是「每个被判定目标一条」：一次命令带多个目标时审计能逐条解释每个
// host/port 的结论（docs §7 的「多目标工具调用」一段）。需要按调用聚合时用
// ts/task_id/tool 组合即可，不在记录器里另造调用 ID。
func (g *Guard) appendScopeEntry(ctx context.Context, rt *scope.Runtime, toolName string, target scope.Target, decision scope.Decision, digest string) {
	rec := rt.Recorder()
	if rec == nil {
		return
	}
	taskID, agent := intercept.TaskInfoFromContext(ctx)
	verdict := scope.DecisionDeny
	if decision.Allow {
		verdict = scope.DecisionAllow
	}
	rec.Append(scope.Entry{
		TaskID:       taskID,
		Agent:        agent,
		Layer:        scope.LayerGuard,
		Tool:         toolName,
		Target:       target.URL,
		Decision:     verdict,
		Code:         decision.Code,
		Reason:       decision.Reason,
		PolicyDigest: digest,
	})
}

// resolveScopeTarget fills Target.IPs.
//
// An IP-literal Host must carry its own ips (docs §9): cidr/ip rules and the
// metadata deny-list match on IPs, so leaving them empty would silently skip
// those rules. Other hosts are resolved with a per-host timeout inside the
// caller's 2s budget; a failure leaves IPs empty and the decision layer fails
// closed (lab/authorized) or allows (off) deterministically.
func resolveScopeTarget(ctx context.Context, target scope.Target) scope.Target {
	if len(target.IPs) > 0 || target.Host == "" {
		return target
	}
	if addr, err := netip.ParseAddr(target.Host); err == nil {
		target.IPs = []netip.Addr{addr.Unmap()}
		return target
	}
	hostCtx, cancel := context.WithTimeout(ctx, scopeResolvePerHost)
	ips, err := lookupScopeHost(hostCtx, target.Host)
	cancel()
	if err != nil {
		return target
	}
	target.IPs = ips
	return target
}

// scopeBlockMessage builds the raw reason (systemBlockMessage adds the
// "平台管控·非目标防御" framing). Host is empty only for malformed targets; fall
// back to the raw token so the agent still sees what was judged.
func scopeBlockMessage(decision *scope.Decision, target scope.Target) string {
	host := target.Host
	if host == "" {
		host = target.URL
	}
	if host == "" {
		host = "未知目标"
	}
	return fmt.Sprintf("目标不在授权范围内: %s（%s）", host, decision.Code)
}

// extractTargets pulls targets out of one tool call. Field names are fixed by the
// tool catalog: WebFetch has a single `url` (norma tool/webfetch.go:51/59);
// Bash/shell_open use `command` and shell_send uses `text`. Every other tool has
// no parsable network target and is not checked here.
func extractTargets(toolName string, input json.RawMessage) []scope.Target {
	switch toolName {
	case "WebFetch":
		var in struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(input, &in)
		// 空 url 也按非法目标处理（fail-closed）：WebFetch 只会 http(s)，
		// 没有目标等于调用本身不合法，不应静默放行。
		return capScopeTargets([]scope.Target{targetFromURLString(in.URL)})
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(input, &in)
		return capScopeTargets(extractCommandTargets(in.Command))
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(input, &in)
		return capScopeTargets(extractCommandTargets(in.Text))
	default:
		return nil
	}
}

func capScopeTargets(targets []scope.Target) []scope.Target {
	if len(targets) <= scopeMaxTargetsPerCall {
		return targets
	}
	return targets[:scopeMaxTargetsPerCall]
}

// targetFromURLString parses a URL supplied directly by a tool (WebFetch). A
// parse failure yields an empty Target so the decision layer reports
// deny_invalid_target instead of us silently skipping the call.
func targetFromURLString(raw string) scope.Target {
	target, err := scope.TargetFromURL(raw)
	if err != nil {
		return scope.Target{URL: raw}
	}
	return target
}

// scopeNetworkCommands are the command names whose argument slots may carry a
// bare IP/hostname. This allow-list is what keeps `echo version 1.2.3.4` from
// being treated as a target while `curl 10.0.0.5` still is.
var scopeNetworkCommands = map[string]struct{}{
	"curl": {}, "wget": {}, "nc": {}, "ncat": {}, "netcat": {},
	"nmap": {}, "masscan": {}, "ssh": {}, "scp": {}, "sftp": {},
	"telnet": {}, "ftp": {}, "msfconsole": {}, "msf": {},
	"msfvenom": {}, "socat": {}, "ping": {}, "dig": {},
	"nslookup": {}, "host": {}, "openssl": {}, "http": {}, "https": {}, "httpx": {},
}

// scopeMultiHostCommands accept several positional host arguments, so a hostname
// after the first positional is still a target (nmap host1 host2).
var scopeMultiHostCommands = map[string]struct{}{"nmap": {}, "masscan": {}}

// scopeCommandDefaultPort supplies the port for a bare host token where the
// command's own default is well known (curl/wget→80, ssh→22, …). Commands that
// take a port argument (nc, nmap -p) override it. This is a documented heuristic:
// the command text does not always carry a port, and port-based deny rules want
// the command's real default rather than a universal placeholder.
var scopeCommandDefaultPort = map[string]int{
	"curl": 80, "wget": 80, "http": 80, "https": 443, "httpx": 443,
	"ssh": 22, "scp": 22, "sftp": 22, "telnet": 23, "ftp": 21,
	"nc": 80, "ncat": 80, "netcat": 80,
	"nmap": 80, "masscan": 80, "msfconsole": 80, "msf": 80, "msfvenom": 80,
	"ping": 80, "dig": 53, "nslookup": 53, "host": 53, "openssl": 443, "socat": 80,
}

// scopeValueFlags is the fallback table of flags whose NEXT token is a value
// (output file, header, timeout, …). Without skipping them, `nmap -oN out.txt` /
// `curl -o out.json` would treat the file name as a host candidate and spend DNS
// budget.
//
// 它只是兜底：同一个字母在不同工具里语义相反（`curl -T` 是上传文件取值、
// `ssh -T` 是"不要分配 TTY"布尔；`curl -r` 是 range 取值、`scp -r` 是递归
// 布尔；`curl -O` 是 remote-name 布尔、`wget -O` 是输出文件取值）。用一张
// 全局表必然把一侧的目标吞掉，所以先查 scopeCommandBoolFlags /
// scopeCommandValueFlags，再退回这里。
//
// --url 刻意不在表里：它的值本身就是目标（`curl --url http://x/`），按取值
// flag 跳过就等于漏判这个 URL。
var scopeValueFlags = map[string]struct{}{
	"-o": {}, "--output": {}, "--output-document": {}, "-O": {},
	"-H": {}, "--header": {}, "-d": {}, "--data": {}, "--data-raw": {}, "--data-binary": {},
	"-F": {}, "--form": {}, "-T": {}, "--upload-file": {},
	"-X": {}, "--request": {}, "-A": {}, "--user-agent": {}, "-U": {}, "--proxy-user": {},
	"-u": {}, "--user": {}, "-e": {}, "--referer": {}, "-b": {}, "--cookie": {},
	"-c": {}, "--cookie-jar": {}, "-x": {}, "--proxy": {}, "-w": {}, "--write-out": {},
	"-p": {}, "-P": {}, "-l": {}, "-J": {}, "-S": {}, "-K": {}, "-C": {}, "-r": {}, "-m": {},
	"-Q": {}, "-B": {}, "-t": {}, "-Y": {}, "-y": {}, "-D": {}, "-E": {},
	"--resolve": {}, "--connect-to": {}, "--cert": {}, "--key": {},
	"--max-time": {}, "--retry": {}, "--timeout": {}, "--tries": {}, "--wait": {},
	"--directory-prefix": {}, "--input-file": {}, "--exclude": {}, "--excludefile": {},
	"--ports": {}, "--script": {}, "-iL": {}, "-oN": {}, "-oX": {}, "-oG": {}, "-oA": {},
}

// scopeCommandBoolFlags are command-specific boolean flags: they must NOT consume
// the next token. Only flags that the fallback table (or the command's own value
// table) would otherwise treat as value-taking need an entry, but the common set
// is listed whole so the per-command semantics stay auditable.
var scopeCommandBoolFlags = map[string]map[string]struct{}{
	"ssh": {
		"-4": {}, "-6": {}, "-A": {}, "-C": {}, "-g": {}, "-k": {},
		"-N": {}, "-n": {}, "-q": {}, "-T": {}, "-v": {}, "-X": {},
	},
	"scp": {
		"-3": {}, "-4": {}, "-6": {}, "-B": {}, "-C": {}, "-p": {}, "-q": {},
		"-r": {}, "-T": {}, "-v": {},
	},
	"sftp": {
		"-3": {}, "-4": {}, "-6": {}, "-a": {}, "-C": {}, "-p": {}, "-q": {},
		"-r": {}, "-T": {}, "-v": {},
	},
	// curl 的 -O（remote-name）在全局表是取值（ssh -O / wget -O 确实取值），
	// 其他是刷新/输出类布尔；-i/-I 是 include 头，不是 input 文件。
	"curl": {
		"-4": {}, "-6": {}, "-B": {}, "-f": {}, "-g": {}, "-i": {}, "-I": {},
		"-j": {}, "-J": {}, "-k": {}, "-L": {}, "-N": {}, "-O": {}, "-q": {},
		"-s": {}, "-S": {}, "-v": {},
	},
	// wget 的 -c（continue）在全局表是 curl 风格的 cookie-jar 取值；-r 是
	// 递归而不是 range；-p 是 page-requisites 而不是 preserve。
	"wget": {
		"-4": {}, "-6": {}, "-c": {}, "-F": {}, "-k": {}, "-K": {}, "-N": {},
		"-p": {}, "-q": {}, "-r": {}, "-S": {}, "-v": {},
	},
	// nmap -O（OS 探测）/-r（随机主机序）在全局表被当成取值，会把主机吞掉。
	"nmap": {
		"-4": {}, "-6": {}, "-n": {}, "-O": {}, "-r": {}, "-v": {},
	},
	"masscan": {
		"-6": {}, "-v": {},
	},
	"nc": {
		"-4": {}, "-6": {}, "-C": {}, "-d": {}, "-k": {}, "-l": {}, "-n": {},
		"-u": {}, "-v": {}, "-z": {},
	},
	"ncat": {
		"-4": {}, "-6": {}, "-C": {}, "-d": {}, "-k": {}, "-l": {}, "-n": {},
		"-u": {}, "-v": {}, "-z": {},
	},
	"netcat": {
		"-4": {}, "-6": {}, "-C": {}, "-d": {}, "-k": {}, "-l": {}, "-n": {},
		"-u": {}, "-v": {}, "-z": {},
	},
	// ping -A（adaptive）/-D（时间戳）在全局表是取值。
	"ping": {
		"-4": {}, "-6": {}, "-A": {}, "-D": {}, "-a": {}, "-f": {}, "-n": {},
		"-q": {}, "-v": {},
	},
}

// scopeCommandValueFlags are command-specific "takes a value" flags, consulted
// before the fallback table. ssh/scp/sftp 的取值 flag 大多不在 curl 风格的
// 全局表里（-i/-L/-o/-l/-F/-J…），它们的值（密钥路径、转发地址、K=V）既不
// 是主机，也不能占掉「首个位置参数」槽位，必须显式跳过。
var scopeCommandValueFlags = map[string]map[string]struct{}{
	"ssh": {
		"-b": {}, "-c": {}, "-D": {}, "-E": {}, "-e": {}, "-F": {}, "-I": {},
		"-i": {}, "-J": {}, "-L": {}, "-l": {}, "-m": {}, "-O": {}, "-o": {},
		"-p": {}, "-Q": {}, "-R": {}, "-S": {}, "-W": {}, "-w": {},
	},
	"scp": {
		"-c": {}, "-D": {}, "-F": {}, "-i": {}, "-J": {}, "-l": {}, "-o": {},
		"-P": {}, "-S": {},
	},
	"sftp": {
		"-B": {}, "-b": {}, "-c": {}, "-D": {}, "-F": {}, "-i": {}, "-J": {},
		"-l": {}, "-o": {}, "-P": {}, "-R": {}, "-S": {}, "-s": {},
	},
	"wget": {
		"-A": {}, "-B": {}, "-D": {}, "-e": {}, "-i": {}, "-I": {}, "-l": {},
		"-O": {}, "-o": {}, "-P": {}, "-Q": {}, "-R": {}, "-t": {}, "-T": {},
		"-U": {}, "-w": {}, "-X": {}, "-a": {},
	},
	"nc":     {"-i": {}, "-p": {}, "-q": {}, "-s": {}, "-w": {}, "-x": {}, "-X": {}},
	"ncat":   {"-i": {}, "-p": {}, "-q": {}, "-s": {}, "-w": {}, "-x": {}, "-X": {}},
	"netcat": {"-i": {}, "-p": {}, "-q": {}, "-s": {}, "-w": {}, "-x": {}, "-X": {}},
	"ping":   {"-c": {}, "-i": {}, "-s": {}, "-W": {}},
}

// scopeSingleLabelHostCommands are the commands whose positional host slot may
// hold a single-label name (lab service names like `vulnlab`, /etc/hosts
// aliases). scp/sftp are deliberately absent: their first positional argument
// may be a local source file, so only the explicit `host:/path` form is accepted
// there. dig/nslookup/host are absent too: `dig A example.com` would otherwise
// read the record type "A" as a host name.
var scopeSingleLabelHostCommands = map[string]struct{}{
	"ssh": {}, "nc": {}, "ncat": {}, "netcat": {},
	"ping": {}, "telnet": {}, "ftp": {},
	"http": {}, "https": {}, "httpx": {},
	"nmap": {}, "masscan": {},
}

// scopeFileExtensions are common file extensions that make a dotted token look
// like a file name rather than a host (docs §9 heuristic boundary). Colliding
// with a real gTLD (e.g. .sh / .zip) is accepted: missing a rare host is better
// than treating `run.sh` as a hostname whenever a search domain resolves it.
var scopeFileExtensions = map[string]struct{}{
	"txt": {}, "pdf": {}, "json": {}, "xml": {}, "yaml": {}, "yml": {}, "md": {}, "nse": {},
	"conf": {}, "config": {}, "log": {}, "csv": {}, "html": {}, "htm": {}, "png": {}, "jpg": {},
	"jpeg": {}, "gif": {}, "svg": {}, "zip": {}, "tar": {}, "gz": {}, "tgz": {}, "bz2": {},
	"xz": {}, "py": {}, "sh": {}, "ps1": {}, "bat": {}, "go": {}, "js": {}, "ts": {}, "php": {},
	"rb": {}, "pl": {}, "java": {}, "c": {}, "cpp": {}, "h": {}, "rs": {}, "doc": {}, "docx": {},
	"xls": {}, "xlsx": {}, "ppt": {}, "pptx": {}, "bin": {}, "exe": {}, "dll": {}, "so": {},
	"o": {}, "out": {}, "bak": {}, "tmp": {}, "lst": {}, "ini": {}, "toml": {}, "db": {},
	"sqlite": {}, "sql": {}, "pem": {}, "crt": {}, "key": {}, "pub": {}, "asc": {}, "gpg": {},
	"iso": {}, "img": {}, "rpm": {}, "deb": {}, "apk": {}, "jar": {},
}

// shellWord is one token of a shell command. sep marks a pipeline/list/redirect
// separator; extraction resets its per-command state on it.
type shellWord struct {
	text string
	sep  bool
}

// tokenizeShell splits a command into words while respecting single/double
// quotes and backslash escapes: `curl 'http://x/a?b=1&c=2'` keeps the query
// intact instead of stopping at `&`. It is still not a shell parser — command
// substitution, variables and heredocs are treated as literal text, which is why
// extraction stays heuristic (docs §9).
func tokenizeShell(command string) []shellWord {
	var words []shellWord
	var buf strings.Builder
	inWord := false
	flush := func() {
		if inWord {
			words = append(words, shellWord{text: buf.String()})
			buf.Reset()
			inWord = false
		}
	}
	i := 0
	for i < len(command) {
		switch c := command[i]; c {
		case ' ', '\t':
			flush()
			i++
		case '\'', '"':
			quote := c
			inWord = true
			i++
			for i < len(command) {
				if quote == '"' && command[i] == '\\' && i+1 < len(command) {
					buf.WriteByte(command[i+1])
					i += 2
					continue
				}
				ch := command[i]
				i++
				if ch == quote {
					break
				}
				buf.WriteByte(ch)
			}
		case '\\':
			inWord = true
			if i+1 < len(command) {
				buf.WriteByte(command[i+1])
				i += 2
			} else {
				buf.WriteByte(c)
				i++
			}
		case '|', ';', '&', '\n', '\r', '(', ')', '<', '>':
			// 重定向目标（/dev/null、out.txt）不是主机，按分隔符处理即可。
			flush()
			words = append(words, shellWord{sep: true})
			i++
		default:
			inWord = true
			buf.WriteByte(c)
			i++
		}
	}
	flush()
	return words
}

func networkCommandName(token string) (string, bool) {
	name := token
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.ToLower(name)
	_, ok := scopeNetworkCommands[name]
	return name, ok
}

func isHTTPURLToken(token string) bool {
	lower := strings.ToLower(token)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

// extractCommandTargets scans shell command text for http(s) URLs and IP/host
// literals.
//
// Rules (deliberately conservative, false positives are worse than misses):
//   - URL tokens must be http(s) with "://";
//   - IP:port is accepted anywhere; a bare IP only as an argument of a known
//     network command (keeps `echo version 1.2.3.4` from matching);
//   - inside a network command, `user@host`, `domain:port`, explicit port
//     arguments (nc host port / nmap -p / ssh -p / scp -P), scp/sftp
//     `host:/path`, and flag values are parsed with per-command semantics: the
//     same letter may be boolean for one tool and value-taking for another
//     (`ssh -T` vs `curl -T`, `scp -r` vs `curl -r`, `curl -O` vs `wget -O`);
//   - a bare hostname is accepted only in a positional host slot (first
//     positional, or any positional for nmap/masscan), must not look like a
//     file name, and once accepted is judged deterministically: DNS failure
//     means fail-closed, never "silently ignore". A single-label name is only
//     accepted for commands whose host slot is unambiguous (see
//     scopeSingleLabelHostCommands).
//
// Not covered on purpose: nmap/masscan CIDR targets (`10.0.0.0/24`) are not
// extracted this round. Turning the network address into a target would let a
// policy that allows the containing range allow an arbitrarily large CIDR
// (fail-open); the gap is documented in docs/safety.md, and CIDR tokens are
// rejected by the hostname rules today.
func extractCommandTargets(command string) []scope.Target {
	if strings.TrimSpace(command) == "" {
		return nil
	}
	var out []scope.Target
	seen := make(map[string]struct{})
	add := func(target scope.Target) {
		key := target.Scheme + "|" + target.Host + "|" + strconv.Itoa(target.Port)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, target)
	}

	words := tokenizeShell(command)
	inNetwork := false
	cmdName := ""
	portHint := 0
	seenPositional := false
	for i := 0; i < len(words); i++ {
		word := words[i]
		if word.sep {
			inNetwork = false
			cmdName = ""
			portHint = 0
			seenPositional = false
			continue
		}
		token := word.text
		if token == "" {
			continue
		}
		if !inNetwork {
			if name, ok := networkCommandName(token); ok {
				inNetwork = true
				cmdName = name
				continue
			}
			// 非联网命令只认 IP:port（spec：URL 只认 ://；裸 IP 只在联网参数位）。
			if target, ok := targetFromIPToken(token, 0); ok {
				add(target)
			}
			continue
		}

		// nmap/masscan 的端口参数（-p80 / -p 80 / -p80,443）对整段生效。
		if cmdName == "nmap" || cmdName == "masscan" {
			if token == "-p" || token == "--ports" {
				if i+1 < len(words) && !words[i+1].sep {
					if port, ok := parsePortSpec(words[i+1].text); ok {
						portHint = port
						i++
					}
				}
				continue
			}
			if strings.HasPrefix(token, "-p") {
				if port, ok := parsePortSpec(strings.TrimPrefix(token, "-p")); ok {
					portHint = port
				}
				continue
			}
		}
		// 端口参数按命令分开：ssh 是 -p 的值，scp/sftp 是 -P 的值（它们的
		// -p 是 preserve 布尔）。混用会把 `scp -p host:/path` 的下一 token
		// 当成端口吞掉。
		if (cmdName == "ssh" && token == "-p") || ((cmdName == "scp" || cmdName == "sftp") && token == "-P") {
			if i+1 < len(words) && !words[i+1].sep {
				if port, ok := parsePort(words[i+1].text); ok {
					portHint = port
					i++
				}
			}
			continue
		}

		port := scopeCommandDefaultPort[cmdName]
		if portHint > 0 {
			port = portHint
		}
		_, allowSingleLabel := scopeSingleLabelHostCommands[cmdName]

		if strings.HasPrefix(token, "-") || strings.HasPrefix(token, "+") {
			// curl 的 --url 等号形式：值本身就是目标，不能因为 token 以 "-"
			// 开头就整段跳过（空格形式由下一 token 的 URL 分支处理）。
			if cmdName == "curl" && strings.HasPrefix(token, "--url=") {
				add(targetFromURLString(strings.TrimPrefix(token, "--url=")))
				seenPositional = true
				continue
			}
			// 布尔 flag 先判：`ssh -T` / `scp -r` / `curl -O` 不吃下一个 token，
			// 而它们在别的命令（curl -T / curl -r / wget -O）里是取值语义。
			if scopeCommandBoolFlag(cmdName, token) {
				continue
			}
			// 值型 flag 的下一个 token 是参数（输出文件、header、密钥、转发
			// 地址…），不是主机。
			if scopeFlagTakesValue(cmdName, token) && i+1 < len(words) && !words[i+1].sep {
				i++
			}
			continue
		}
		if strings.HasPrefix(token, "@") {
			// dig @resolver：解析服务器不是被扫描目标，也不占用"首个位置参数"。
			continue
		}
		if isHTTPURLToken(token) {
			add(targetFromURLString(token))
			seenPositional = true
			continue
		}

		// nc 系列：`nc host 3000` / `nc 10.0.0.5 3000` 的端口是下一个独立
		// 参数。必须在裸 IP/域名分支之前处理：裸 IP 会先被默认端口（80）命中，
		// lookahead 永远走不到（旧实现的死代码）。
		if isNetcatCommand(cmdName) && i+1 < len(words) && !words[i+1].sep {
			if nextPort, ok := parsePort(words[i+1].text); ok {
				if target, ok := targetFromUserAtHost(token, nextPort, allowSingleLabel); ok {
					add(target)
					i++
					seenPositional = true
					continue
				}
				if target, ok := targetFromIPToken(token, nextPort); ok {
					add(target)
					i++
					seenPositional = true
					continue
				}
				if host, ok := hostnameCandidate(token, allowSingleLabel); ok {
					add(scope.Target{Scheme: "", Host: host, Port: nextPort, URL: token})
					i++
					seenPositional = true
					continue
				}
			}
		}

		if target, ok := targetFromUserAtHost(token, port, allowSingleLabel); ok {
			add(target)
			seenPositional = true
			continue
		}
		if target, ok := targetFromIPToken(token, port); ok {
			add(target)
			seenPositional = true
			continue
		}
		if target, ok := targetFromDomainPort(token, allowSingleLabel); ok {
			add(target)
			seenPositional = true
			continue
		}
		// scp/sftp 的远端 `host:/path`（含单标签主机）：冒号+路径消掉了「本地
		// 源文件」歧义，因此这里允许单标签；裸单标签仍然不提取。
		if cmdName == "scp" || cmdName == "sftp" {
			if target, ok := targetFromHostPath(token, port); ok {
				add(target)
				seenPositional = true
				continue
			}
		}
		// 裸主机名只接受"位置参数位"，且排除文件名形状：`ping out.txt` 不会
		// 变成 DNS 查询，`ping example.com` 会确定性判定（解析失败即 fail-closed）。
		// 只有真正提取成目标才置位 seenPositional：未知取值 flag 的值（key.pem、
		// 8080:localhost:80）不该占掉主机槽位。
		if _, multiHost := scopeMultiHostCommands[cmdName]; !seenPositional || multiHost {
			if host, ok := hostnameCandidate(token, allowSingleLabel); ok {
				add(scope.Target{Scheme: "", Host: host, Port: port, URL: token})
				seenPositional = true
			}
		}
	}
	return out
}

// scopeCommandBoolFlag reports whether flag is a boolean flag for this command.
func scopeCommandBoolFlag(cmdName, flag string) bool {
	if flags, ok := scopeCommandBoolFlags[cmdName]; ok {
		if _, ok := flags[flag]; ok {
			return true
		}
	}
	return false
}

// scopeFlagTakesValue reports whether flag consumes the next token: the command's
// own value table wins over the curl-flavoured fallback table.
func scopeFlagTakesValue(cmdName, flag string) bool {
	if flags, ok := scopeCommandValueFlags[cmdName]; ok {
		if _, ok := flags[flag]; ok {
			return true
		}
	}
	_, ok := scopeValueFlags[flag]
	return ok
}

// targetFromIPToken parses `IP:port` (including `[IPv6]:port`) and, when
// defaultPort > 0, a bare IP (used only inside network-command argument slots).
// Domain:port is intentionally NOT accepted here: domains must arrive as URLs,
// and treating arbitrary `name:port` tokens as targets would misfire.
func targetFromIPToken(token string, defaultPort int) (scope.Target, bool) {
	if host, portStr, err := net.SplitHostPort(token); err == nil {
		host = strings.Trim(host, "[]")
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return scope.Target{}, false
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return scope.Target{}, false
		}
		a := addr.Unmap()
		return scope.Target{
			Host: a.String(),
			Port: port,
			IPs:  []netip.Addr{a},
			URL:  token,
		}, true
	}
	if defaultPort < 1 {
		return scope.Target{}, false
	}
	addr, err := netip.ParseAddr(strings.Trim(token, "[]"))
	if err != nil {
		return scope.Target{}, false
	}
	a := addr.Unmap()
	return scope.Target{
		Scheme: "http",
		Host:   a.String(),
		Port:   defaultPort,
		IPs:    []netip.Addr{a},
		URL:    token,
	}, true
}

// targetFromDomainPort accepts `domain:port` (explicit port = strong signal).
// Single-label names are allowed only for commands whose host slot is
// unambiguous (allowSingleLabel), same policy as bare positional hosts.
func targetFromDomainPort(token string, allowSingleLabel bool) (scope.Target, bool) {
	host, portStr, err := net.SplitHostPort(token)
	if err != nil {
		return scope.Target{}, false
	}
	host = strings.Trim(host, "[]")
	if _, err := netip.ParseAddr(host); err == nil {
		return scope.Target{}, false // IP 由 targetFromIPToken 处理
	}
	normalized, ok := hostnameCandidate(host, allowSingleLabel)
	if !ok {
		return scope.Target{}, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return scope.Target{}, false
	}
	return scope.Target{Scheme: "", Host: normalized, Port: port, URL: token}, true
}

// targetFromHostPath accepts scp/sftp remote path syntax `host:/path` (the host
// part may also be an IP literal). Colon+path is the signal that separates a
// remote host from a local source file — that is why single-label hosts are
// allowed here while a bare `scp vulnlab` stays undecided (it may be a local
// file). `user@host:/path` is handled by targetFromUserAtHost.
func targetFromHostPath(token string, defaultPort int) (scope.Target, bool) {
	hostPart, pathPart, ok := splitHostPath(token)
	if !ok || hostPart == "" || pathPart == "" {
		return scope.Target{}, false
	}
	if strings.Contains(hostPart, "@") {
		return scope.Target{}, false // user@host:/path 归 targetFromUserAtHost
	}
	if _, err := strconv.Atoi(pathPart); err == nil {
		return scope.Target{}, false // host:port 归 targetFromIPToken/targetFromDomainPort
	}
	if addr, err := netip.ParseAddr(strings.Trim(hostPart, "[]")); err == nil {
		a := addr.Unmap()
		return scope.Target{Scheme: "", Host: a.String(), Port: defaultPort, IPs: []netip.Addr{a}, URL: token}, true
	}
	host, ok := hostnameCandidate(hostPart, true)
	if !ok {
		return scope.Target{}, false
	}
	return scope.Target{Scheme: "", Host: host, Port: defaultPort, URL: token}, true
}

// splitHostPath splits `host:path` / `[::1]:path` into host and path. The path
// part is returned verbatim (without the colon); numeric paths are left to the
// host:port parsers.
func splitHostPath(token string) (host, path string, ok bool) {
	if strings.HasPrefix(token, "[") {
		end := strings.IndexByte(token, ']')
		if end < 0 || end+1 >= len(token) || token[end+1] != ':' {
			return "", "", false
		}
		return token[1:end], token[end+2:], true
	}
	idx := strings.IndexByte(token, ':')
	if idx <= 0 || idx == len(token)-1 {
		return "", "", false
	}
	return token[:idx], token[idx+1:], true
}

// targetFromUserAtHost accepts ssh/scp style `user@host` and `user@host:/path`.
func targetFromUserAtHost(token string, defaultPort int, allowSingleLabel bool) (scope.Target, bool) {
	at := strings.LastIndexByte(token, '@')
	if at <= 0 || at == len(token)-1 {
		return scope.Target{}, false
	}
	hostPart := token[at+1:]
	// scp 的 user@host:/path：冒号后不是纯数字端口就按路径截断。显式的远端
	// 路径语法也消掉了「本地源文件」歧义，所以此时允许单标签主机名。
	explicitRemotePath := false
	if idx := strings.IndexByte(hostPart, ':'); idx >= 0 {
		if _, err := strconv.Atoi(hostPart[idx+1:]); err != nil {
			hostPart = hostPart[:idx]
			explicitRemotePath = true
		}
	}
	if addr, err := netip.ParseAddr(hostPart); err == nil {
		a := addr.Unmap()
		return scope.Target{Host: a.String(), Port: defaultPort, IPs: []netip.Addr{a}, URL: token}, true
	}
	host, ok := hostnameCandidate(hostPart, allowSingleLabel || explicitRemotePath)
	if !ok {
		return scope.Target{}, false
	}
	return scope.Target{Host: host, Port: defaultPort, URL: token}, true
}

func isNetcatCommand(name string) bool {
	switch name {
	case "nc", "ncat", "netcat":
		return true
	}
	return false
}

// hostnameCandidate validates a domain-looking token. It deliberately rejects
// non-ASCII and file-name-shaped tokens: scope rules are written for ASCII hosts,
// guessing IDNA here would be worse than missing the target (docs §8), and
// treating `out.txt` as a hostname makes a search domain turn a file name into a
// false target.
//
// Single-label names (except localhost) are rejected unless allowSingleLabel is
// set, and callers may only set it when the token is in an unambiguous host slot
// (scopeSingleLabelHostCommands / targetFromHostPath): a lab service name
// (`vulnlab`) is a target for ssh/nc/ping, while bare scp arguments and dig
// record types must stay undecided.
func hostnameCandidate(token string, allowSingleLabel bool) (string, bool) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(token)), ".")
	if host == "" || len(host) > 253 || strings.ContainsAny(host, "/:@[]\\ \t") {
		return "", false
	}
	if host == "localhost" {
		return host, true
	}
	if !strings.Contains(host, ".") {
		if !allowSingleLabel || !singleLabelHostCandidate(host) {
			return "", false
		}
		return host, true
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !validHostLabel(label) {
			return "", false
		}
	}
	// 末级标签至少 2 个字符：过滤掉 v1.2.3.4、1.2.3 这类版本号形状。
	last := labels[len(labels)-1]
	if len(last) < 2 {
		return "", false
	}
	if _, file := scopeFileExtensions[last]; file {
		return "", false
	}
	return host, true
}

func validHostLabel(label string) bool {
	if label == "" || len(label) > 63 {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return label[0] != '-' && label[len(label)-1] != '-'
}

// singleLabelHostCandidate validates a bare single-label host: 2..63 chars of
// [a-z0-9_-], not all digits (a bare number is a port/argument, not a host) and
// not an HTTP method word (`dig A example.com`, `curl GET`-style tokens must not
// become hosts). A file-extension shape (`out`) is not specially excluded here:
// in the commands that allow single labels the token is already in a host slot.
func singleLabelHostCandidate(host string) bool {
	if len(host) < 2 || len(host) > 63 {
		return false
	}
	allDigits := true
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			if c < '0' || c > '9' {
				allDigits = false
			}
			continue
		}
		return false
	}
	if allDigits || host[0] == '-' || host[len(host)-1] == '-' {
		return false
	}
	switch host {
	case "get", "post", "put", "delete", "head", "options", "patch":
		return false
	}
	return true
}

func parsePortSpec(spec string) (int, bool) {
	spec = strings.TrimSpace(spec)
	if i := strings.IndexAny(spec, ",-"); i > 0 {
		spec = spec[:i]
	}
	return parsePort(spec)
}

func parsePort(raw string) (int, bool) {
	port, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}
