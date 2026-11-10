package traffic

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/scope"
)

// startEchoServer 起一个回显 TCP 服务，返回监听地址（测试清理时关闭）。
func startEchoServer(t *testing.T) (host string, port int, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动回显服务失败: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	n, _ := strconv.Atoi(p)
	// 只关监听；已接受的连接由测试自己关闭（客户端 cleanup），这里不能 Wait，
	// 否则 stop() 会等一个还在 relay 的连接而永远不返回。
	return h, n, func() { _ = ln.Close() }
}

// newPinTestTraffic 打开一个只用于 pin 代理测试的 Traffic（不启动记录代理监听）。
func newPinTestTraffic(t *testing.T) *Traffic {
	t.Helper()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open traffic: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// connectPinProxy 向 pin 代理发 CONNECT，返回连接和已解析的响应（调用方负责关闭）。
func connectPinProxy(t *testing.T, tr *Traffic, authority string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	u := tr.pinProxyURL.Load()
	if u == nil {
		t.Fatal("pin 代理未启动")
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatalf("连接 pin 代理失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority); err != nil {
		t.Fatalf("写 CONNECT 失败: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("读 CONNECT 响应失败: %v", err)
	}
	return conn, br, resp
}

// R3 核心：判定时 pin 的是 127.0.0.1，拨号时即使主机名无法解析也必须连到
// pin 的 IP（证明拨号不再做第二次 DNS 解析）。
func TestPinProxyDialsPinnedIPWithoutResolving(t *testing.T) {
	_, port, stop := startEchoServer(t)
	defer stop()
	tr := newPinTestTraffic(t)
	tr.pins.put("pin-only.invalid", port, []netip.Addr{netip.MustParseAddr("127.0.0.1")})

	conn, br, resp := connectPinProxy(t, tr, fmt.Sprintf("pin-only.invalid:%d", port))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT 应成功（只连 pin 的 IP），得到 %d", resp.StatusCode)
	}
	if _, err := io.WriteString(conn, "ping-pin\n"); err != nil {
		t.Fatalf("写 payload 失败: %v", err)
	}
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("读回显失败: %v", err)
	}
	if strings.TrimSpace(line) != "ping-pin" {
		t.Fatalf("回显内容 = %q，期望 ping-pin", strings.TrimSpace(line))
	}
}

// 无 pin（CONNECT 透传路径）：pin 代理自己解析并补一次 IP 级 scope 判定，
// 公网字面量在 lab 下应直接被拒，不发起拨号。
func TestPinProxyDeniesTunnelWithoutPin(t *testing.T) {
	tr := newPinTestTraffic(t)
	tr.SetScope(scope.NewRuntime(&scope.Policy{
		Version: 1,
		Mode:    scope.ModeLab,
		Allow:   []scope.Rule{{Type: "cidr", Value: "127.0.0.0/8"}},
	}, nil))

	_, _, resp := connectPinProxy(t, tr, "1.1.1.1:80")
	if resp.StatusCode == http.StatusOK {
		t.Fatal("lab 下公网目标的透传 CONNECT 不应放行")
	}
}

// 无 pin 但目标在范围内：解析 + 判定通过后按解析出的 IP 拨号，隧道可用。
func TestPinProxyAllowsTunnelTargetInScope(t *testing.T) {
	_, port, stop := startEchoServer(t)
	defer stop()
	tr := newPinTestTraffic(t)
	tr.SetScope(scope.NewRuntime(&scope.Policy{
		Version: 1,
		Mode:    scope.ModeLab,
		Allow:   []scope.Rule{{Type: "cidr", Value: "127.0.0.0/8"}},
	}, nil))

	conn, br, resp := connectPinProxy(t, tr, fmt.Sprintf("127.0.0.1:%d", port))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("范围内目标应放行，得到 %d", resp.StatusCode)
	}
	if _, err := io.WriteString(conn, "tunnel-ok\n"); err != nil {
		t.Fatalf("写 payload 失败: %v", err)
	}
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("读回显失败: %v", err)
	}
	if strings.TrimSpace(line) != "tunnel-ok" {
		t.Fatalf("回显内容 = %q，期望 tunnel-ok", strings.TrimSpace(line))
	}
}

// 全局 http 出口代理链式转发：出口代理看到的 CONNECT 目标必须是 pin 后的
// IP:port，而不是原始 hostname（否则出口代理会再解析一次）。
func TestPinProxyChainsToUpstreamProxyWithPinnedIP(t *testing.T) {
	_, port, stopEcho := startEchoServer(t)
	defer stopEcho()

	seen := make(chan string, 1)
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动假出口代理失败: %v", err)
	}
	defer proxyLn.Close()
	go func() {
		c, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		seen <- req.Host
		target, err := net.Dial("tcp", req.Host)
		if err != nil {
			return
		}
		defer target.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() { _, _ = io.Copy(target, br) }()
		_, _ = io.Copy(c, target)
	}()

	tr := newPinTestTraffic(t)
	if err := tr.SetUpstreamProxy("http://" + proxyLn.Addr().String()); err != nil {
		t.Fatalf("设置出口代理失败: %v", err)
	}
	tr.pins.put("chain.invalid", port, []netip.Addr{netip.MustParseAddr("127.0.0.1")})

	conn, br, resp := connectPinProxy(t, tr, fmt.Sprintf("chain.invalid:%d", port))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("链式 CONNECT 应成功，得到 %d", resp.StatusCode)
	}
	if _, err := io.WriteString(conn, "chain-ok\n"); err != nil {
		t.Fatalf("写 payload 失败: %v", err)
	}
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("读回显失败: %v", err)
	}
	if strings.TrimSpace(line) != "chain-ok" {
		t.Fatalf("回显内容 = %q，期望 chain-ok", strings.TrimSpace(line))
	}
	select {
	case got := <-seen:
		want := fmt.Sprintf("127.0.0.1:%d", port)
		if got != want {
			t.Fatalf("出口代理看到的 CONNECT 目标 = %q，期望 pin 后的 %q", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("出口代理没有收到 CONNECT")
	}
}
