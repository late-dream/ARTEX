package scope

import (
	"strings"
	"testing"
)

func TestTargetFromURL(t *testing.T) {
	tests := []struct {
		name       string
		raw        string
		wantScheme string
		wantHost   string
		wantPort   int
	}{
		{"http 缺省端口", "http://vulnlab/", "http", "vulnlab", 80},
		{"https 缺省端口", "https://vulnlab", "https", "vulnlab", 443},
		{"显式端口与路径", "http://vulnlab:3000/api/v1", "http", "vulnlab", 3000},
		{"不带 scheme 的 host:port", "vulnlab:3000", "http", "vulnlab", 3000},
		{"不带 scheme 的裸主机", "vulnlab", "http", "vulnlab", 80},
		{"协议相对 URL", "//vulnlab:3000/x", "http", "vulnlab", 3000},
		{"大小写与末尾点归一", "http://API.VULNLAB./x", "http", "api.vulnlab", 80},
		{"IPv6 字面量", "http://[::1]:8080/", "http", "::1", 8080},
		{"IPv6 缺省端口", "https://[fd00::1]/", "https", "fd00::1", 443},
		{"未知 scheme 不补端口", "ftp://vulnlab", "ftp", "vulnlab", 0},
		{"端口 0 不在此校验", "http://vulnlab:0", "http", "vulnlab", 0},
		{"端口越界不在此校验", "http://vulnlab:70000", "http", "vulnlab", 70000},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			target, err := TargetFromURL(tc.raw)
			if err != nil {
				t.Fatalf("TargetFromURL(%q) 报错: %v", tc.raw, err)
			}
			if target.Scheme != tc.wantScheme {
				t.Fatalf("scheme=%q，期望 %q", target.Scheme, tc.wantScheme)
			}
			if target.Host != tc.wantHost {
				t.Fatalf("host=%q，期望 %q", target.Host, tc.wantHost)
			}
			if target.Port != tc.wantPort {
				t.Fatalf("port=%d，期望 %d", target.Port, tc.wantPort)
			}
			if target.URL != tc.raw {
				t.Fatalf("url=%q，期望保留原始值 %q", target.URL, tc.raw)
			}
			if len(target.IPs) != 0 {
				t.Fatalf("IPs=%v，期望为空（本包不做 DNS，字面量也不填充）", target.IPs)
			}
		})
	}

	t.Run("IP 字面量也不填充 IPs", func(t *testing.T) {
		target, err := TargetFromURL("http://127.0.0.1:8080/")
		if err != nil {
			t.Fatalf("TargetFromURL 报错: %v", err)
		}
		if target.Host != "127.0.0.1" || target.Port != 8080 {
			t.Fatalf("target=%+v，期望 127.0.0.1:8080", target)
		}
		if len(target.IPs) != 0 {
			t.Fatalf("IPs=%v，期望为空：解析是调用方的职责", target.IPs)
		}
	})

	// 构造器刻意不校验端口范围与 scheme，非法组合要由决策层统一判
	// deny_invalid_target；这里验证这条兜底链路真的接上了。
	t.Run("构造结果交给决策层兜底", func(t *testing.T) {
		for _, raw := range []string{"ftp://vulnlab", "http://vulnlab:0", "http://vulnlab:70000"} {
			target, err := TargetFromURL(raw)
			if err != nil {
				t.Fatalf("TargetFromURL(%q) 报错: %v", raw, err)
			}
			d := testPolicy(ModeLab, nil, nil).EvaluateAt(target, fixedNow)
			if d.Code != CodeDenyInvalidTarget {
				t.Fatalf("%s: code=%q，期望 deny_invalid_target", raw, d.Code)
			}
		}
	})

	errTests := []struct {
		name string
		raw  string
		want string
	}{
		{"空 url", "", "为空"},
		{"缺少 host", "http://", "缺少 host"},
		{"非法端口", "http://vulnlab:abc", "解析 target url"},
		{"非法 URL", "http://[::1", "解析 target url"},
	}
	for _, tc := range errTests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := TargetFromURL(tc.raw)
			if err == nil {
				t.Fatalf("TargetFromURL(%q) 期望报错", tc.raw)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误信息 %q 未包含 %q", err.Error(), tc.want)
			}
		})
	}
}

func TestTargetFromHostPort(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		port     int
		wantHost string
		wantPort int
	}{
		{"普通主机归一", "VULNLAB.", 3000, "vulnlab", 3000},
		{"首尾空白归一", "  VULNLAB.  ", 3000, "vulnlab", 3000},
		{"IPv6 字面量", "::1", 80, "::1", 80},
		{"端口 0 不在此校验", "vulnlab", 0, "vulnlab", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			target, err := TargetFromHostPort(tc.host, tc.port)
			if err != nil {
				t.Fatalf("TargetFromHostPort(%q, %d) 报错: %v", tc.host, tc.port, err)
			}
			if target.Host != tc.wantHost || target.Port != tc.wantPort {
				t.Fatalf("target=%+v，期望 %s:%d", target, tc.wantHost, tc.wantPort)
			}
			if target.Scheme != "" || target.Method != "" || target.URL != "" {
				t.Fatalf("target=%+v，期望 scheme/method/url 均为空", target)
			}
			if len(target.IPs) != 0 {
				t.Fatalf("IPs=%v，期望为空", target.IPs)
			}
		})
	}

	t.Run("空 host 报错", func(t *testing.T) {
		_, err := TargetFromHostPort("", 80)
		if err == nil {
			t.Fatal("空 host 期望报错")
		}
		if !strings.Contains(err.Error(), "host 为空") {
			t.Fatalf("错误信息 %q 未包含 %q", err.Error(), "host 为空")
		}
	})
}
