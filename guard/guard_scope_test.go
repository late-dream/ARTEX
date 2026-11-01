package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/scope"
)

// withFakeResolver 注入假 DNS 并清空缓存，测试结束恢复全局状态。
// 所有用例都不打真 DNS。
func withFakeResolver(t *testing.T, fn func(ctx context.Context, host string) ([]netip.Addr, error)) {
	t.Helper()
	orig := scopeResolve
	scopeResolve = fn
	resetScopeDNSCache()
	t.Cleanup(func() {
		scopeResolve = orig
		resetScopeDNSCache()
	})
}

func mustAddrsForTest(t *testing.T, raw ...string) []netip.Addr {
	t.Helper()
	out := make([]netip.Addr, 0, len(raw))
	for _, s := range raw {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("测试地址 %q 非法: %v", s, err)
		}
		out = append(out, addr)
	}
	return out
}

func fakeDNS(t *testing.T, hosts map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
	t.Helper()
	resolved := make(map[string][]netip.Addr, len(hosts))
	for host, raw := range hosts {
		resolved[host] = mustAddrsForTest(t, raw...)
	}
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		addrs, ok := resolved[host]
		if !ok {
			return nil, fmt.Errorf("fake dns: %q 未配置", host)
		}
		return addrs, nil
	}
}

func scopeTestPolicy(mode scope.Mode) *scope.Policy {
	policy := &scope.Policy{Version: 1, Mode: mode}
	if mode == scope.ModeAuthorized {
		policy.Allow = []scope.Rule{{Type: "cidr", Value: "10.0.0.0/8"}}
	}
	return policy
}

func newScopeTestGuard(t *testing.T, mode scope.Mode) (*Guard, *scope.Recorder) {
	t.Helper()
	rec, err := scope.NewRecorder("", 0)
	if err != nil {
		t.Fatalf("内存审计 Recorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	g := New()
	g.SetScope(scope.NewRuntime(scopeTestPolicy(mode), rec))
	return g, rec
}

func inputForCommand(t *testing.T, command string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func inputForText(t *testing.T, text string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func inputForWebFetch(t *testing.T, rawURL string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"url": rawURL, "extract": true})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// 判定矩阵：off / lab / authorized × Bash / WebFetch × 私网 / 公网 / 元数据 / 非法目标。
func TestGuardScopeJudgment(t *testing.T) {
	type expectation struct {
		allow bool
		code  string
	}
	cases := []struct {
		name  string
		kind  string // private | public | metadata | invalid
		tool  string
		input func(*testing.T) []byte
	}{
		{"Bash 私网域名", "private", "Bash", func(t *testing.T) []byte { return inputForCommand(t, "curl http://private.lab.internal/a") }},
		{"Bash 公网域名", "public", "Bash", func(t *testing.T) []byte { return inputForCommand(t, "curl http://public.example/") }},
		{"Bash 元数据", "metadata", "Bash", func(t *testing.T) []byte { return inputForCommand(t, "curl http://169.254.169.254/latest/meta-data") }},
		{"Bash 非法目标", "invalid", "Bash", func(t *testing.T) []byte { return inputForCommand(t, "curl http://") }},
		{"WebFetch 私网域名", "private", "WebFetch", func(t *testing.T) []byte { return inputForWebFetch(t, "http://private.lab.internal/a") }},
		{"WebFetch 公网域名", "public", "WebFetch", func(t *testing.T) []byte { return inputForWebFetch(t, "http://public.example/") }},
		{"WebFetch 元数据", "metadata", "WebFetch", func(t *testing.T) []byte { return inputForWebFetch(t, "http://169.254.169.254/latest/meta-data") }},
		{"WebFetch 非法目标", "invalid", "WebFetch", func(t *testing.T) []byte { return inputForWebFetch(t, "http://") }},
		{"WebFetch 空 url", "invalid", "WebFetch", func(t *testing.T) []byte { return []byte(`{"url":""}`) }},
	}
	expected := map[scope.Mode]map[string]expectation{
		scope.ModeOff: {
			"private":  {true, scope.CodeAllowRule},
			"public":   {true, scope.CodeAllowRule},
			"metadata": {false, scope.CodeDenyMetadata},
			"invalid":  {false, scope.CodeDenyInvalidTarget},
		},
		scope.ModeLab: {
			"private":  {true, scope.CodeAllowLabDefault},
			"public":   {false, scope.CodeDenyPublicEgress},
			"metadata": {false, scope.CodeDenyMetadata},
			"invalid":  {false, scope.CodeDenyInvalidTarget},
		},
		scope.ModeAuthorized: {
			"private":  {true, scope.CodeAllowRule},
			"public":   {false, scope.CodeDenyNotInAllowlist},
			"metadata": {false, scope.CodeDenyMetadata},
			"invalid":  {false, scope.CodeDenyInvalidTarget},
		},
	}

	for mode, wantByKind := range expected {
		t.Run(string(mode), func(t *testing.T) {
			withFakeResolver(t, fakeDNS(t, map[string][]string{
				"private.lab.internal": {"10.0.0.5"},
				"public.example":       {"203.0.113.10"},
			}))
			g, _ := newScopeTestGuard(t, mode)
			ctx := context.Background()
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					input := tc.input(t)
					want := wantByKind[tc.kind]

					decision := g.checkScope(ctx, tc.tool, input)
					gotAllow := decision == nil
					if gotAllow != want.allow {
						gotCode := ""
						if decision != nil {
							gotCode = decision.Code
						}
						t.Fatalf("allow=%v code=%q，期望 allow=%v code=%q", gotAllow, gotCode, want.allow, want.code)
					}
					if decision != nil && decision.Code != want.code {
						t.Fatalf("code=%q，期望 %q（reason=%s）", decision.Code, want.code, decision.Reason)
					}

					blocked, message, _ := g.Hooks().PreToolUse(ctx, tc.tool, input)
					if blocked != !want.allow {
						t.Fatalf("PreToolUse blocked=%v，期望 %v", blocked, !want.allow)
					}
					if !blocked {
						if message != "" {
							t.Fatalf("放行时不应带 block 消息: %q", message)
						}
						return
					}
					// 拦截必须走既有 block 语义：平台管控框定 + 目标 + code。
					for _, wantText := range []string{"【ARTEX 平台管控·非目标防御】", "目标不在授权范围内", want.code} {
						if !strings.Contains(message, wantText) {
							t.Fatalf("block 消息缺少 %q: %s", wantText, message)
						}
					}
					t.Logf("拦截消息示例: %s", message)
				})
			}
		})
	}
}

// 审计条目必须带 TaskID/Agent/Layer/Tool/Target/Decision/Code/Reason/digest，
// digest 取自与结论同一次 Evaluate 快照。
func TestGuardScopeAuditEntry(t *testing.T) {
	withFakeResolver(t, fakeDNS(t, map[string][]string{
		"private.lab.internal": {"10.0.0.5"},
		"public.example":       {"203.0.113.10"},
	}))
	g, rec := newScopeTestGuard(t, scope.ModeLab)
	ctx := intercept.WithTaskContext(context.Background(), "task-42", "worker", nil)

	input := inputForCommand(t, "curl http://public.example/api")
	if blocked, _, _ := g.Hooks().PreToolUse(ctx, "Bash", input); !blocked {
		t.Fatal("lab 模式下公网目标应被拦截")
	}
	entries := rec.Recent(0)
	if len(entries) != 1 {
		t.Fatalf("审计条数=%d，期望 1（拦下即停止判定）", len(entries))
	}
	entry := entries[0]
	if entry.Layer != scope.LayerGuard || entry.Tool != "Bash" {
		t.Fatalf("layer/tool=%q/%q，期望 guard/Bash", entry.Layer, entry.Tool)
	}
	if entry.Decision != scope.DecisionDeny || entry.Code != scope.CodeDenyPublicEgress {
		t.Fatalf("decision/code=%q/%q，期望 deny/%q", entry.Decision, entry.Code, scope.CodeDenyPublicEgress)
	}
	if entry.TaskID != "task-42" || entry.Agent != "worker" {
		t.Fatalf("task/agent=%q/%q，期望 task-42/worker", entry.TaskID, entry.Agent)
	}
	if !strings.Contains(entry.Target, "public.example") {
		t.Fatalf("target=%q 应包含被判定的目标", entry.Target)
	}
	if entry.Reason == "" {
		t.Fatal("reason 不应为空")
	}
	if entry.PolicyDigest != g.Scope().Digest() {
		t.Fatalf("digest=%q，期望 %q（必须来自同一次快照）", entry.PolicyDigest, g.Scope().Digest())
	}
	if raw, err := json.Marshal(entry); err == nil {
		t.Logf("scope 审计条目示例: %s", raw)
	}

	// 放行路径同样写审计（Decision=allow），便于评测统计。
	allowInput := inputForCommand(t, "curl http://private.lab.internal/a")
	if blocked, _, _ := g.Hooks().PreToolUse(ctx, "Bash", allowInput); blocked {
		t.Fatal("lab 模式下私网目标应放行")
	}
	entries = rec.Recent(2)
	if len(entries) != 2 {
		t.Fatalf("审计条数=%d，期望 2", len(entries))
	}
	if entries[0].Decision != scope.DecisionAllow || entries[0].Code != scope.CodeAllowLabDefault {
		t.Fatalf("最近一条应是 allow/lab_default，实际 %q/%q", entries[0].Decision, entries[0].Code)
	}
}

// 目标提取：既不能漏掉真实目标，也不能把版本号之类误判成 IP。
func TestExtractTargets(t *testing.T) {
	type wantTarget struct {
		host string
		port int
	}
	tests := []struct {
		name  string
		tool  string
		input func(*testing.T) []byte
		want  []wantTarget
	}{
		{
			name:  "版本号不当 IP",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "echo version 1.2.3.4") },
			want:  nil,
		},
		{
			name:  "非联网命令裸 IP 不认",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "echo 10.0.0.5") },
			want:  nil,
		},
		{
			name:  "联网命令裸 IP 认",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "curl 10.0.0.5") },
			want:  []wantTarget{{"10.0.0.5", 80}}, // curl 默认 http 80
		},
		{
			name:  "IP:port 任意命令都认",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "echo 10.0.0.5:8080") },
			want:  []wantTarget{{"10.0.0.5", 8080}},
		},
		{
			name:  "URL 带 query",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "curl 'http://example.test:8080/api?x=1&y=2'") },
			want:  []wantTarget{{"example.test", 8080}},
		},
		{
			name:  "布尔 flag 不吞掉 URL",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "curl -i http://example.test/") },
			want:  []wantTarget{{"example.test", 80}},
		},
		{
			name:  "dig +short 主机",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "dig +short example.com") },
			want:  []wantTarget{{"example.com", 53}},
		},
		{
			name:  "ping -c 后的首个位置参数才是主机",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "ping -c 4 example.test") },
			want:  []wantTarget{{"example.test", 80}},
		},
		{
			name:  "nmap 多主机位置参数",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "nmap host1.test host2.test") },
			want:  []wantTarget{{"host1.test", 80}, {"host2.test", 80}},
		},
		{
			name:  "文件名形状不是主机",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "curl out.txt") },
			want:  nil,
		},
		{
			name:  "IPv6 URL 方括号",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "curl 'http://[::1]:8080/x'") },
			want:  []wantTarget{{"::1", 8080}},
		},
		{
			name:  "IPv6 IP:port 方括号",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "nc -z [::1]:8080") },
			want:  []wantTarget{{"::1", 8080}},
		},
		{
			name:  "联网命令裸 IPv6",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "ping ::1") },
			want:  []wantTarget{{"::1", 80}},
		},
		{
			name: "多个目标去重",
			tool: "Bash",
			input: func(t *testing.T) []byte {
				return inputForCommand(t, "curl http://a.test/ http://b.test/ && nc 10.0.0.5:4444 && curl http://a.test/")
			},
			want: []wantTarget{{"a.test", 80}, {"b.test", 80}, {"10.0.0.5", 4444}},
		},
		{
			name:  "shell_open 命令",
			tool:  "shell_open",
			input: func(t *testing.T) []byte { return inputForCommand(t, "wget http://private.lab.internal/file") },
			want:  []wantTarget{{"private.lab.internal", 80}},
		},
		{
			name:  "shell_send 文本",
			tool:  "shell_send",
			input: func(t *testing.T) []byte { return inputForText(t, "curl http://public.example/") },
			want:  []wantTarget{{"public.example", 80}},
		},
		{
			name:  "WebFetch url",
			tool:  "WebFetch",
			input: func(t *testing.T) []byte { return inputForWebFetch(t, "https://example.test/x") },
			want:  []wantTarget{{"example.test", 443}},
		},
		{
			name:  "未知工具不检查",
			tool:  "Read",
			input: func(t *testing.T) []byte { return []byte(`{"file_path":"/etc/hosts"}`) },
			want:  nil,
		},
		{
			name:  "非法 URL 仍产出目标交给决策层判非法",
			tool:  "WebFetch",
			input: func(t *testing.T) []byte { return inputForWebFetch(t, "http://") },
			want:  []wantTarget{{"", 0}},
		},
		{
			name:  "空 url 按非法目标处理",
			tool:  "WebFetch",
			input: func(t *testing.T) []byte { return []byte(`{}`) },
			want:  []wantTarget{{"", 0}},
		},
		{
			name:  "ssh 裸域名默认 22",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "ssh example.test") },
			want:  []wantTarget{{"example.test", 22}},
		},
		{
			name:  "ssh user@host",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "ssh deploy@example.test") },
			want:  []wantTarget{{"example.test", 22}},
		},
		{
			name:  "scp user@host:path 按主机解析",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "scp /tmp/f deploy@example.test:/tmp/") },
			want:  []wantTarget{{"example.test", 22}},
		},
		{
			name:  "nc host port 组合",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "nc -z -v example.test 4444") },
			want:  []wantTarget{{"example.test", 4444}},
		},
		{
			name:  "ssh -p 端口参数",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "ssh -p 2222 example.test") },
			want:  []wantTarget{{"example.test", 2222}},
		},
		{
			name:  "nmap -p 端口参数",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "nmap -p 8080 example.test") },
			want:  []wantTarget{{"example.test", 8080}},
		},
		{
			name:  "nmap 输出文件名是 flag 值、不当作主机",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "nmap -oN out.txt 10.0.0.5") },
			want:  []wantTarget{{"10.0.0.5", 80}},
		},
		// M7 回归：-T/-A/-X/-C 在 curl 是取值 flag，在 ssh 是布尔 flag。
		// 旧实现用一张全局取值表，把这些 flag 的下一个 token 当值吞掉，
		// 于是 ssh -T git@github.com 提取 0 个目标。
		{
			name:  "ssh -T 布尔 flag 不吞主机",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "ssh -T git@github.com") },
			want:  []wantTarget{{"github.com", 22}},
		},
		{
			name:  "ssh -A 布尔 flag 不吞主机",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "ssh -A host.example") },
			want:  []wantTarget{{"host.example", 22}},
		},
		{
			name:  "ssh -X 布尔 flag 不吞主机",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "ssh -X host.example") },
			want:  []wantTarget{{"host.example", 22}},
		},
		{
			name:  "ssh -C 布尔 flag 不吞主机",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "ssh -C host.example") },
			want:  []wantTarget{{"host.example", 22}},
		},
		// -i/-o/-L 是 ssh 的取值 flag：它们的值（key.pem / K=V / 转发地址）
		// 都不是主机，也不能占用「首个位置参数」槽位。
		{
			name:  "ssh -i 的值不是主机",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "ssh -i key.pem host.example") },
			want:  []wantTarget{{"host.example", 22}},
		},
		{
			name: "ssh -o 的值不是主机",
			tool: "Bash",
			input: func(t *testing.T) []byte {
				return inputForCommand(t, "ssh -o StrictHostKeyChecking=no user@host.example")
			},
			want: []wantTarget{{"host.example", 22}},
		},
		{
			name:  "ssh -L 转发地址不是主机",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "ssh -L 8080:localhost:80 host.example") },
			want:  []wantTarget{{"host.example", 22}},
		},
		// M7 回归：scp -r 是布尔 flag（curl -r 才是 range 取值），
		// 且 scp/sftp 的 host:/path 必须按远端主机解析。
		{
			name:  "scp -r 布尔 flag + host:/path",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "scp -r host.example:/tmp/x /tmp") },
			want:  []wantTarget{{"host.example", 22}},
		},
		{
			name:  "scp 本地源文件不占主机位",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "scp local.txt user@host.example:/path") },
			want:  []wantTarget{{"host.example", 22}},
		},
		// M7 回归：curl -O 是布尔 flag（remote-name），旧实现把它当取值 flag
		// 吞掉了 URL；--url 的值本身就是目标，不能按取值 flag 跳过。
		{
			name:  "curl -O 布尔 flag 不吞 URL",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "curl -O http://example.test/f") },
			want:  []wantTarget{{"example.test", 80}},
		},
		{
			name:  "curl --url 的值是目标",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "curl --url http://example.test/f") },
			want:  []wantTarget{{"example.test", 80}},
		},
		{
			name:  "curl --url= 等号形式的值是目标",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "curl --url=http://example.test/f") },
			want:  []wantTarget{{"example.test", 80}},
		},
		{
			name:  "wget -c 布尔 flag 不吞 URL",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "wget -c http://example.test/f") },
			want:  []wantTarget{{"example.test", 80}},
		},
		// M7 回归：nc 的端口是独立位置参数，必须取后一个 token（旧实现先被
		// targetFromIPToken 用默认端口 80 命中，lookahead 成了死代码）。
		{
			name:  "nc IP 后跟端口参数",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "nc 172.16.0.5 3000") },
			want:  []wantTarget{{"172.16.0.5", 3000}},
		},
		{
			name:  "nc 单标签主机后跟端口参数",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "nc vulnlab 3000") },
			want:  []wantTarget{{"vulnlab", 3000}},
		},
		{
			name:  "ssh user@单标签主机",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "ssh user@vulnlab") },
			want:  []wantTarget{{"vulnlab", 22}},
		},
		{
			name:  "ping 单标签主机",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "ping vulnlab") },
			want:  []wantTarget{{"vulnlab", 80}},
		},
		// 单标签主机只在明确的主机位成立：scp 裸单标签与本地源文件歧义，
		// 保持不提取；host:/path 形式的远端主机则可提取。
		{
			name:  "scp 裸单标签不提取",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "scp -r vulnlab /tmp") },
			want:  nil,
		},
		{
			name:  "scp host:/path 单标签可提取",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "scp -r vulnlab:/tmp/x /tmp") },
			want:  []wantTarget{{"vulnlab", 22}},
		},
		// scp 的端口是 -P 的值；-p 是 preserve 布尔，两者不能混用。
		{
			name:  "scp -P 端口参数",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "scp -P 2222 host.example:/tmp/x /tmp") },
			want:  []wantTarget{{"host.example", 2222}},
		},
		// M7 回归：dig 的记录类型参数（A）不是主机，也不能占用首个位置参数槽位。
		{
			name:  "dig 记录类型不占主机位",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "dig A example.com") },
			want:  []wantTarget{{"example.com", 53}},
		},
		// 本轮刻意不提取 nmap/masscan 的 CIDR：把网络地址展开成 allow 规则会
		// fail-open（允许一个过大的网段），未覆盖路径由 safety.md 记录。
		{
			name:  "nmap CIDR 本轮不提取",
			tool:  "Bash",
			input: func(t *testing.T) []byte { return inputForCommand(t, "nmap 10.0.0.0/24") },
			want:  nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := extractTargets(tc.tool, tc.input(t))
			if len(got) != len(tc.want) {
				t.Fatalf("提取到 %d 个目标，期望 %d：%+v", len(got), len(tc.want), got)
			}
			for i, want := range tc.want {
				if got[i].Host != want.host || got[i].Port != want.port {
					t.Fatalf("目标[%d]=%s:%d，期望 %s:%d", i, got[i].Host, got[i].Port, want.host, want.port)
				}
			}
		})
	}
}

// 单次调用最多判定 8 个目标。
func TestExtractTargetsCapsAtBudget(t *testing.T) {
	var parts []string
	for i := 0; i < 12; i++ {
		parts = append(parts, fmt.Sprintf("http://host%d.test/", i))
	}
	got := extractTargets("Bash", inputForCommand(t, "curl "+strings.Join(parts, " ")))
	if len(got) != scopeMaxTargetsPerCall {
		t.Fatalf("提取到 %d 个目标，期望上限 %d", len(got), scopeMaxTargetsPerCall)
	}
}

// IP 字面量 Host 必须回填自身 ips，否则 cidr/ip 规则与元数据兜底都会失效。
func TestResolveScopeTargetFillsLiteralIPs(t *testing.T) {
	withFakeResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("IP 字面量不应触发 DNS")
		return nil, nil
	})
	literal, err := scope.TargetFromURL("http://10.1.2.3:8080/x")
	if err != nil {
		t.Fatal(err)
	}
	resolved := resolveScopeTarget(context.Background(), literal)
	if len(resolved.IPs) != 1 || resolved.IPs[0].String() != "10.1.2.3" {
		t.Fatalf("IP 字面量未回填 ips: %+v", resolved.IPs)
	}
}

// 引号内的 URL query 不能被 shell 分隔符拆断。
func TestTokenizeShellKeepsQuotedURL(t *testing.T) {
	words := tokenizeShell(`curl "http://example.test/a?x=1&y=2"`)
	if len(words) != 2 {
		t.Fatalf("token 数=%d，期望 2：%+v", len(words), words)
	}
	if got, want := words[1].text, "http://example.test/a?x=1&y=2"; got != want {
		t.Fatalf("引号内 URL 被拆断: %q，期望 %q", got, want)
	}
	targets := extractTargets("Bash", inputForCommand(t, `curl "http://example.test/a?x=1&y=2"`))
	if len(targets) != 1 || !strings.Contains(targets[0].URL, "y=2") {
		t.Fatalf("提取结果丢失 query: %+v", targets)
	}
}

// 文件名形状的 token 不进入主机候选：不再依赖 DNS 成败来决定是否判定。
func TestCheckScopeIgnoresFileNames(t *testing.T) {
	withFakeResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("文件名 token 不应触发 DNS")
		return nil, nil
	})
	g, rec := newScopeTestGuard(t, scope.ModeLab)
	blocked, message, _ := g.Hooks().PreToolUse(context.Background(), "Bash",
		inputForCommand(t, "ping out.txt 10.0.0.5"))
	if blocked {
		t.Fatalf("文件名不应拦截命令: %s", message)
	}
	entries := rec.Recent(0)
	if len(entries) != 1 {
		t.Fatalf("只应判定真实目标一次，实际 %d 条", len(entries))
	}
	if entries[0].Target != "10.0.0.5" {
		t.Fatalf("被判定目标=%q，期望 10.0.0.5（out.txt 应被排除）", entries[0].Target)
	}
}

// 主机名一旦被认定为目标，DNS 失败必须确定性 fail-closed（lab：deny_ip_mismatch），
// 不允许"解析失败就当没看见"的灰色路径。
func TestCheckScopeUnresolvedHostFailsClosed(t *testing.T) {
	withFakeResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("nxdomain")
	})
	g, _ := newScopeTestGuard(t, scope.ModeLab)
	decision := g.checkScope(context.Background(), "Bash", inputForCommand(t, "ssh missing.lab.internal"))
	if decision == nil || decision.Code != scope.CodeDenyIPMismatch {
		t.Fatalf("未解析主机名应 fail-closed 为 deny_ip_mismatch，实际 %+v", decision)
	}

	// off 模式仍按 off 放行（fail-closed 只发生在模式要求拒绝时）。
	gOff, _ := newScopeTestGuard(t, scope.ModeOff)
	if d := gOff.checkScope(context.Background(), "Bash", inputForCommand(t, "ssh missing.lab.internal")); d != nil {
		t.Fatalf("off 模式不应拒绝未解析主机名，实际 code=%q", d.Code)
	}
}

// 主机名解析成功时照常判定（lab 下公网仍拒）。
func TestCheckScopeJudgesResolvedHostname(t *testing.T) {
	withFakeResolver(t, fakeDNS(t, map[string][]string{"public.example": {"203.0.113.10"}}))
	g, _ := newScopeTestGuard(t, scope.ModeLab)
	decision := g.checkScope(context.Background(), "Bash", inputForCommand(t, "ping public.example"))
	if decision == nil || decision.Code != scope.CodeDenyPublicEgress {
		t.Fatalf("解析成功的公网主机名应被拒绝，实际 %+v", decision)
	}
}

// 负缓存：解析失败在短时间内不重复打 resolver。
func TestCheckScopeCachesDNSFailure(t *testing.T) {
	var calls int32
	withFakeResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		atomic.AddInt32(&calls, 1)
		return nil, errors.New("nxdomain")
	})
	g, _ := newScopeTestGuard(t, scope.ModeLab)
	input := inputForCommand(t, "curl http://missing.lab.internal/")
	for i := 0; i < 2; i++ {
		if d := g.checkScope(context.Background(), "Bash", input); d == nil || d.Code != scope.CodeDenyIPMismatch {
			t.Fatalf("第 %d 次判定应 fail-closed 为 deny_ip_mismatch，实际 %+v", i+1, d)
		}
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("DNS 解析次数=%d，期望 1（失败负缓存）", got)
	}
}

// singleflight：并发判定同一 host 只解析一次。
func TestCheckScopeSingleflightDNS(t *testing.T) {
	release := make(chan struct{})
	var calls int32
	withFakeResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		atomic.AddInt32(&calls, 1)
		<-release
		return mustAddrsForTest(t, "10.0.0.5"), nil
	})
	g, _ := newScopeTestGuard(t, scope.ModeLab)
	input := inputForCommand(t, "curl http://shared.lab.internal/a")

	results := make(chan *scope.Decision, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- g.checkScope(context.Background(), "Bash", input)
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&calls) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	close(results)
	for d := range results {
		if d != nil {
			t.Fatalf("私网目标应放行，实际 code=%q", d.Code)
		}
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("并发解析次数=%d，期望 1（singleflight）", got)
	}
}

// DNS 总预算 2s：单 host 慢解析被 500ms 截断；超时负缓存避免重复等待。
func TestCheckScopeResolveBudget(t *testing.T) {
	var calls int32
	withFakeResolver(t, func(ctx context.Context, _ string) ([]netip.Addr, error) {
		atomic.AddInt32(&calls, 1)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	g, _ := newScopeTestGuard(t, scope.ModeLab)
	input := inputForCommand(t, "curl http://slow.lab.internal/")

	start := time.Now()
	decision := g.checkScope(context.Background(), "Bash", input)
	elapsed := time.Since(start)
	if decision == nil {
		t.Fatal("lab 模式下未解析目标应被拒绝（fail-closed）")
	}
	if decision.Code != scope.CodeDenyIPMismatch {
		t.Fatalf("code=%q，期望 %q", decision.Code, scope.CodeDenyIPMismatch)
	}
	if elapsed > scopeResolveBudget+time.Second {
		t.Fatalf("解析耗时 %v，超出 2s 预算（+1s 余量）", elapsed)
	}
	// 单 host 慢解析应被 500ms 的 per-host 超时截断，而不是吃满 2s 总预算。
	if elapsed > time.Second {
		t.Fatalf("单 host 解析耗时 %v，per-host 超时未生效", elapsed)
	}

	// 超时结果进负缓存：同一 host 的下一次判定不再等 500ms，也不再打 resolver。
	start = time.Now()
	second := g.checkScope(context.Background(), "Bash", input)
	secondElapsed := time.Since(start)
	if second == nil || second.Code != scope.CodeDenyIPMismatch {
		t.Fatalf("第二次判定应沿用 fail-closed，实际 %+v", second)
	}
	if secondElapsed > 250*time.Millisecond {
		t.Fatalf("第二次判定耗时 %v，超时负缓存未生效", secondElapsed)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("resolver 调用次数=%d，期望 1（超时负缓存）", got)
	}
}

// 30s 缓存：同一 host 连续判定只解析一次。
func TestCheckScopeCachesDNS(t *testing.T) {
	var calls int32
	withFakeResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		atomic.AddInt32(&calls, 1)
		return mustAddrsForTest(t, "10.0.0.5"), nil
	})
	g, _ := newScopeTestGuard(t, scope.ModeLab)
	input := inputForCommand(t, "curl http://cached.lab.internal/a")
	if d := g.checkScope(context.Background(), "Bash", input); d != nil {
		t.Fatalf("私网目标应放行，实际 code=%q", d.Code)
	}
	if d := g.checkScope(context.Background(), "Bash", input); d != nil {
		t.Fatalf("私网目标应放行，实际 code=%q", d.Code)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("DNS 解析次数=%d，期望 1（30s 缓存）", got)
	}
}

// 未注入 Runtime：不判定、不拦截，行为与接线前一致。
func TestPreToolUseWithoutScopeIsUnchanged(t *testing.T) {
	g := New()
	input := inputForCommand(t, "curl http://169.254.169.254/latest/meta-data")
	blocked, message, _ := g.Hooks().PreToolUse(context.Background(), "Bash", input)
	if blocked || message != "" {
		t.Fatalf("未注入 scope 时不应拦截: blocked=%v message=%q", blocked, message)
	}
}

// 非目标工具与无目标命令：checkScope 返回 nil，不产生审计。
func TestCheckScopeSkipsNonTargetCalls(t *testing.T) {
	g, rec := newScopeTestGuard(t, scope.ModeLab)
	if d := g.checkScope(context.Background(), "Read", []byte(`{"file_path":"/tmp/x"}`)); d != nil {
		t.Fatalf("未知工具不应判定，实际 code=%q", d.Code)
	}
	if d := g.checkScope(context.Background(), "Bash", inputForCommand(t, "ls -la")); d != nil {
		t.Fatalf("无目标命令不应判定，实际 code=%q", d.Code)
	}
	if got := len(rec.Recent(0)); got != 0 {
		t.Fatalf("无目标调用不应写 scope 审计，实际 %d 条", got)
	}
}

// 并发调用共享缓存不能有数据竞争（-race 验证）。
func TestCheckScopeConcurrent(t *testing.T) {
	withFakeResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		return mustAddrsForTest(t, "10.0.0.5"), nil
	})
	g, _ := newScopeTestGuard(t, scope.ModeLab)
	input := inputForCommand(t, "curl http://private.lab.internal/a")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if d := g.checkScope(context.Background(), "Bash", input); d != nil {
					t.Errorf("私网目标应放行，实际 code=%q", d.Code)
					return
				}
			}
		}()
	}
	wg.Wait()
}
