package traffic

// 上游 pin 拨号：把「判定时解析到的 IP」固定到「真正拨号」这一步，消除
// 记录代理层的 DNS rebinding 窗口（docs/safety.md R3）。
//
// 背景：go-mitmproxy 判定完请求后，由库自己用 net.Dialer 拨目标 hostname，
// 这会**二次解析**；攻击者控制的 DNS 可以在两次解析之间把答案换成未授权 IP。
// 直连 HTTP 工具已经用"预检 + 只连 pin 的 IP"解决（server/scoped_dialer.go），
// 但记录代理没有等价的拨号钩子（库只暴露 upstream proxy 钩子）。
//
// 做法：进程内起一个只接受 CONNECT 的本地 HTTP 代理，把它作为 go-mitmproxy 的
// upstream proxy。所有上游连接都会先到它：
//   - sink.Requestheaders 判定通过后，把这次解析出的 IPs 存入 pin 表；
//   - pin 代理收到 CONNECT host:port 时优先使用 pin 表里的 IP，**不再解析**；
//   - 只有在没有 pin（CONNECT 透传，未经过 addon）时才解析，并补一次 IP 级判定
//     （fail-closed），然后同样拨解析出的 IP。
// 这样"判定用的 IP"与"连接用的 IP"在两条路径上都是同一组地址。
//
// 与全局出口代理的关系：本地 pin 代理负责 pin，出口代理负责出口；链式连接时
// 发给出口代理的 CONNECT 目标是**pin 后的 IP:port**（而不是原 hostname），
// 出口代理也就不会替我们再解析一次。socks5 出口无法这样改写，回退为库原生
// 拨号并明确告警（R3 的已知残余，见 docs/safety.md）。

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/scope"
)

const (
	// upstreamPinTTL 与 scope 的 DNS 缓存同一量级：同一个 host 的判定结果短时间
	// 内复用，避免每次请求都重新解析；TTL 到期后重新解析并重新判定。
	upstreamPinTTL = 60 * time.Second
	// upstreamPinMaxEntries 限制 pin 表规模；超限时清理过期项，仍然超限就整体重置
	// （正确性只依赖 TTL，不依赖长期保留）。
	upstreamPinMaxEntries = 4096
	// pinDialTimeout 是单次上游拨号（含链式出口代理握手）的超时。
	pinDialTimeout = 10 * time.Second
	// pinHandshakeTimeout 是 pin 代理读 CONNECT、解析、拨号的整体预算。
	pinHandshakeTimeout = 15 * time.Second
)

type upstreamPinEntry struct {
	ips     []netip.Addr
	expires time.Time
}

// upstreamPinStore 保存「host:port → 判定时解析出的 IP」，只增删、不参与判定。
type upstreamPinStore struct {
	mu sync.Mutex
	m  map[string]upstreamPinEntry
}

func newUpstreamPinStore() *upstreamPinStore {
	return &upstreamPinStore{m: make(map[string]upstreamPinEntry)}
}

// pinHostKey 统一 host:port 的键：小写、去尾点、IPv6 加方括号。
func pinHostKey(host string, port int) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func (s *upstreamPinStore) put(host string, port int, ips []netip.Addr) {
	if s == nil || len(ips) == 0 {
		return
	}
	key := pinHostKey(host, port)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.m) >= upstreamPinMaxEntries {
		for k, e := range s.m {
			if now.After(e.expires) {
				delete(s.m, k)
			}
		}
		if len(s.m) >= upstreamPinMaxEntries {
			s.m = make(map[string]upstreamPinEntry)
		}
	}
	cp := make([]netip.Addr, len(ips))
	copy(cp, ips)
	s.m[key] = upstreamPinEntry{ips: cp, expires: now.Add(upstreamPinTTL)}
}

func (s *upstreamPinStore) get(host string, port int) ([]netip.Addr, bool) {
	if s == nil {
		return nil, false
	}
	key := pinHostKey(host, port)
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[key]
	if !ok || time.Now().After(e.expires) {
		if ok {
			delete(s.m, key)
		}
		return nil, false
	}
	cp := make([]netip.Addr, len(e.ips))
	copy(cp, e.ips)
	return cp, true
}

// startUpstreamPinProxy 启动进程内 pin 代理；失败时回退为库原生拨号（功能可用，
// 但 R3 的 rebinding 窗口重新出现），并打一条明确告警。
func (t *Traffic) startUpstreamPinProxy() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Printf("[scope] 上游 pin 代理启动失败，记录代理回退为库原生拨号（判定与拨号间存在 DNS rebinding 窗口）：%v", err)
		return
	}
	t.pinLn = ln
	u := &url.URL{Scheme: "http", Host: ln.Addr().String()}
	t.pinProxyURL.Store(u)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return // listener closed on Traffic.Close
			}
			go t.servePinConn(c)
		}
	}()
}

// upsteamProxyForDialer 是 go-mitmproxy 的 upstream proxy 钩子：默认把所有上游
// 连接交给本地 pin 代理；socks5 出口回退为库原生拨号（无法改写 CONNECT 目标）。
func (t *Traffic) upstreamProxyForDialer(*http.Request) (*url.URL, error) {
	up := t.upstream.Load()
	if up != nil && strings.EqualFold(up.Scheme, "socks5") {
		t.pinSocksWarn.Do(func() {
			log.Printf("[scope] 全局出口代理是 socks5：该路径无法 pin 解析结果，代理层判定与拨号之间仍可能存在 DNS rebinding 窗口")
		})
		return up, nil
	}
	if pin := t.pinProxyURL.Load(); pin != nil {
		return pin, nil
	}
	return up, nil
}

// servePinConn 处理一条来自 go-mitmproxy 的 CONNECT：解析目标 → 找 pin/补判定 →
// 按 pin 的 IP 拨号 → 回 200 后原样中继字节。
func (t *Traffic) servePinConn(client net.Conn) {
	defer client.Close()
	_ = client.SetReadDeadline(time.Now().Add(pinHandshakeTimeout))
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if !strings.EqualFold(req.Method, http.MethodConnect) {
		pinProxyReply(client, http.StatusBadRequest, "pin proxy only accepts CONNECT")
		return
	}
	authority := req.Host
	if authority == "" && req.URL != nil {
		authority = req.URL.Host
		if authority == "" {
			authority = req.URL.Opaque
		}
	}
	host, portStr, err := net.SplitHostPort(authority)
	if err != nil {
		pinProxyReply(client, http.StatusBadRequest, "invalid CONNECT authority")
		return
	}
	host = strings.Trim(host, "[]")
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		pinProxyReply(client, http.StatusBadRequest, "invalid CONNECT port")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), pinHandshakeTimeout)
	defer cancel()
	ips, err := t.pinTargetIPs(ctx, host, port)
	if err != nil {
		log.Printf("[scope] 上游连接被拒绝 %s: %v", pinHostKey(host, port), err)
		pinProxyReply(client, http.StatusBadGateway, err.Error())
		return
	}
	upstream, err := t.dialPinnedIPs(ctx, ips, port)
	if err != nil {
		log.Printf("[scope] 上游拨号失败 %s（已 pin 的 IP: %v）: %v", pinHostKey(host, port), ips, err)
		pinProxyReply(client, http.StatusBadGateway, "upstream dial failed")
		return
	}
	defer upstream.Close()

	_ = client.SetReadDeadline(time.Time{})
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	// 双向中继：CONNECT 隧道里既有 TLS 握手也有 keep-alive 请求，任何一个方向
	// 关闭后给另一方向一个短暂宽限期再收尾。
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, br)
		closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

// pinTargetIPs 优先用 pin 表；没有 pin 时（CONNECT 透传路径）解析 + 补一次带 IP
// 的 scope 判定。任何 deny/解析失败都 fail-closed，不拨未判定的地址。
func (t *Traffic) pinTargetIPs(ctx context.Context, host string, port int) ([]netip.Addr, error) {
	if ips, ok := t.pins.get(host, port); ok {
		return ips, nil
	}
	target, err := scope.TargetFromHostPort(host, port)
	if err != nil {
		return nil, fmt.Errorf("目标不合法: %v", err)
	}
	resolved := t.resolveScopeTarget(ctx, target)
	if rt := t.Scope(); rt != nil {
		decision, digest := rt.Evaluate(resolved, time.Now())
		if !decision.Allow {
			if rec := rt.Recorder(); rec != nil {
				rec.Append(scope.Entry{
					Layer:        scope.LayerProxy,
					Method:       http.MethodConnect,
					Target:       pinHostKey(host, port),
					Decision:     scope.DecisionDeny,
					Code:         decision.Code,
					Reason:       decision.Reason,
					PolicyDigest: digest,
				})
			}
			return nil, fmt.Errorf("目标不在授权范围内: %s（%s）", host, decision.Code)
		}
	}
	if len(resolved.IPs) == 0 {
		return nil, fmt.Errorf("无法解析目标 %s", host)
	}
	// 透传路径的这次解析结果同样记入 pin，后续同一连接重用时不再重新解析。
	t.pins.put(host, port, resolved.IPs)
	return resolved.IPs, nil
}

// dialPinnedIPs 只拨传入的 IP（不再解析 hostname）；有全局 http(s) 出口代理时，
// 把 CONNECT 目标写成 IP:port 链式转发，让出口代理也无需解析。
func (t *Traffic) dialPinnedIPs(ctx context.Context, ips []netip.Addr, port int) (net.Conn, error) {
	up := t.upstream.Load()
	var lastErr error
	for _, ip := range ips {
		addr := net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(port))
		var conn net.Conn
		var err error
		if up == nil || strings.EqualFold(up.Scheme, "socks5") {
			d := &net.Dialer{Timeout: pinDialTimeout}
			conn, err = d.DialContext(ctx, "tcp", addr)
		} else {
			conn, err = dialViaUpstreamProxy(ctx, up, addr)
		}
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("没有可用的地址")
	}
	return nil, lastErr
}

// dialViaUpstreamProxy 通过全局 http(s) 出口代理连接 addr（addr 必须是 IP:port，
// 这样出口代理不会重新解析 hostname）。https 出口与 go-mitmproxy 自身行为一致：
// 上游代理证书不校验（MITM 场景已接受本地 CA 信任模型）。
func dialViaUpstreamProxy(ctx context.Context, proxyURL *url.URL, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: pinDialTimeout}
	conn, err := d.DialContext(ctx, "tcp", proxyURL.Host)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(proxyURL.Scheme, "https") {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         proxyURL.Hostname(),
			InsecureSkipVerify: true, // 与 proxy.Options.SslInsecure=true 一致
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		conn = tlsConn
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: addr},
		Host:   addr,
		Header: http.Header{},
	}
	if proxyURL.User != nil {
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(proxyURL.User.String())))
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("出口代理 CONNECT 返回 %s", resp.Status)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// bufferedConn 把 handshake 期间已读进 bufio 的字节保留下来（正常情况为空，
// 但出口代理行为不保证时不能丢字节）。
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// pinProxyReply 回一个最小 HTTP 错误响应（CONNECT 失败时客户端应看到明确失败，
// 而不是静默断连）。
func pinProxyReply(c net.Conn, status int, msg string) {
	body := fmt.Sprintf("%d %s\n", status, msg)
	_, _ = io.WriteString(c, fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body))
}

// closeWrite 只关闭写方向（TCP half-close），保证对端还能把剩余数据读完。
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
