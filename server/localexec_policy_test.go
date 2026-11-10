package server

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 本地可执行能力准入（R4）：Agent 创建默认拒绝、白名单解析、连接期校验。
func TestLocalExecPolicy(t *testing.T) {
	t.Run("默认禁止 Agent 创建本地可执行能力", func(t *testing.T) {
		t.Setenv(envAllowAgentLocalExec, "")
		t.Setenv(envMCPStdioAllowlist, "")
		if agentLocalExecAllowed() {
			t.Fatal("未设置 ARTEX_ALLOW_AGENT_LOCAL_EXEC 时应默认禁止")
		}
		err := checkAgentLocalExec()
		if err == nil || !strings.Contains(err.Error(), envAllowAgentLocalExec) {
			t.Fatalf("默认拒绝文案应提示开关名，得到: %v", err)
		}
	})

	t.Run("显式开启后允许", func(t *testing.T) {
		for _, v := range []string{"1", "true", "YES", "on"} {
			t.Run(v, func(t *testing.T) {
				t.Setenv(envAllowAgentLocalExec, v)
				if !agentLocalExecAllowed() {
					t.Fatalf("%q 应被识别为开启", v)
				}
				if err := checkAgentLocalExec(); err != nil {
					t.Fatalf("开启后不应拒绝: %v", err)
				}
			})
		}
	})

	t.Run("未配置白名单时命令不受限", func(t *testing.T) {
		t.Setenv(envMCPStdioAllowlist, "")
		if !mcpStdioCommandAllowed("/bin/sh") {
			t.Fatal("空白名单应允许所有命令")
		}
		if err := checkMCPStdioCommand("/bin/sh"); err != nil {
			t.Fatalf("空白名单不应报错: %v", err)
		}
	})

	t.Run("白名单按命令名或绝对路径匹配", func(t *testing.T) {
		t.Setenv(envMCPStdioAllowlist, " npx ; /usr/local/bin/uvx , node ")
		allowed := []string{"npx", "/usr/local/bin/npx", "/usr/local/bin/uvx", "NODE"}
		for _, cmd := range allowed {
			if !mcpStdioCommandAllowed(cmd) {
				t.Fatalf("%q 应命中白名单", cmd)
			}
		}
		for _, cmd := range []string{"sh", "/bin/bash", "python3", ""} {
			if mcpStdioCommandAllowed(cmd) {
				t.Fatalf("%q 不应命中白名单", cmd)
			}
		}
		if err := checkMCPStdioCommand("bash"); err == nil || !strings.Contains(err.Error(), envMCPStdioAllowlist) {
			t.Fatalf("白名单拒绝文案应包含变量名，得到: %v", err)
		}
	})

	t.Run("stdio 必须提供命令", func(t *testing.T) {
		t.Setenv(envMCPStdioAllowlist, "")
		if err := checkMCPSave("stdio", "  "); err == nil || !strings.Contains(err.Error(), "缺少命令") {
			t.Fatalf("stdio 空命令应报错，得到: %v", err)
		}
		if err := checkMCPSave("http", ""); err != nil {
			t.Fatalf("http 传输不应要求命令: %v", err)
		}
	})
}

// connectMCP 是执行期最后一道门：白名单外的 stdio 命令必须在 spawn 前被拒绝。
func TestConnectMCPStdioAllowlistBlocksSpawn(t *testing.T) {
	t.Setenv(envMCPStdioAllowlist, "npx")
	_, err := connectMCP(context.Background(), &db.MCPServer{
		Name: "blocked", Transport: "stdio", Command: "/bin/sh",
	})
	if err == nil {
		t.Fatal("白名单外的 stdio 命令不应被启动")
	}
	if !strings.Contains(err.Error(), "白名单") {
		t.Fatalf("错误应说明白名单拦截，得到: %v", err)
	}
}
