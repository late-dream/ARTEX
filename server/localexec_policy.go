package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// 本地可执行能力的准入策略（MCP stdio / 自定义 command、script 工具）。
//
// 威胁：MCP stdio 与自定义 command/script 工具等价于在平台进程所在环境执行任意
// 命令；编排 Agent 持有 create_mcp / create_custom_tool 等平台工具，提示注入
// 可以诱导模型创建并运行任意子进程，而 scope 只判网络目标、judge 看不到进程内容。
//
// 分层策略：
//   - 管理员通过 HTTP API/UI 修改的配置视为管理员可信操作（管理员本来就有宿主
//     权限），保持可用；
//   - **Agent 主动创建**本地可执行能力默认拒绝，必须显式设置
//     ARTEX_ALLOW_AGENT_LOCAL_EXEC=1（把"模型能不能拉起子进程"从隐式变成显式决定）；
//   - 可选的 ARTEX_MCP_STDIO_ALLOWLIST（逗号分隔命令名或绝对路径）对**所有**保存与
//     连接路径生效；设置后未命中白名单的 stdio 命令一律拒绝，适合强管控部署；
//   - 连接 MCP stdio 前再次校验（防止直接改库或旧数据绕过创建检查），
//     这是唯一能保证"数据库里有、但策略不允许"的命令不执行的路径。
const (
	envAllowAgentLocalExec = "ARTEX_ALLOW_AGENT_LOCAL_EXEC"
	envMCPStdioAllowlist   = "ARTEX_MCP_STDIO_ALLOWLIST"
)

// agentLocalExecDenied 是 Agent 创建本地可执行能力时返回的中文说明。
const agentLocalExecDenied = "平台默认禁止 Agent 创建可执行本机命令的能力（MCP stdio / 自定义 command、script 工具）；" +
	"如需启用，请管理员设置 ARTEX_ALLOW_AGENT_LOCAL_EXEC=1 后重启。HTTP 类自定义工具和 shell 声明不受影响。"

// envSwitchOn 解析常见的布尔环境变量写法。
func envSwitchOn(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// agentLocalExecAllowed 报告是否允许 Agent（模型侧平台工具）创建本地可执行能力。
func agentLocalExecAllowed() bool { return envSwitchOn(envAllowAgentLocalExec) }

// mcpStdioAllowlist 返回配置的 stdio 命令白名单；空表示不做命令级白名单。
func mcpStdioAllowlist() []string {
	raw := strings.TrimSpace(os.Getenv(envMCPStdioAllowlist))
	if raw == "" {
		return nil
	}
	out := make([]string, 0, 4)
	for _, item := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' }) {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// mcpStdioCommandAllowed 判断 stdio 命令是否命中白名单（空白名单 = 全部允许）。
// 同时接受命令名（npx）与绝对路径（/usr/local/bin/uvx），比较时忽略大小写。
func mcpStdioCommandAllowed(command string) bool {
	allow := mcpStdioAllowlist()
	if len(allow) == 0 {
		return true
	}
	cmd := strings.TrimSpace(command)
	if cmd == "" {
		return false
	}
	base := filepath.Base(cmd)
	for _, entry := range allow {
		if strings.EqualFold(entry, cmd) || strings.EqualFold(entry, base) {
			return true
		}
	}
	return false
}

// checkMCPStdioCommand 是保存与连接共用的命令白名单校验。
func checkMCPStdioCommand(command string) error {
	if err := validateMCPStdioTransport("stdio", command); err != nil {
		return err
	}
	if !mcpStdioCommandAllowed(command) {
		return fmt.Errorf("MCP stdio 命令 %q 不在白名单内（%s）", command, envMCPStdioAllowlist)
	}
	return nil
}

// checkMCPSave 在保存 MCP 配置时校验：仅 stdio 需要命令；命令必须命中白名单。
func checkMCPSave(transport, command string) error {
	if transport != "stdio" {
		return nil
	}
	return checkMCPStdioCommand(command)
}

// validateMCPStdioTransport 保证 transport=stdio 时必须给出命令（与连接期一致）。
func validateMCPStdioTransport(transport, command string) error {
	if transport != "stdio" {
		return nil
	}
	if strings.TrimSpace(command) == "" {
		return fmt.Errorf("stdio 传输缺少命令")
	}
	return nil
}

// checkAgentLocalExec 校验 Agent 发起的本地可执行能力创建请求。
func checkAgentLocalExec() error {
	if agentLocalExecAllowed() {
		return nil
	}
	return fmt.Errorf("%s", agentLocalExecDenied)
}
