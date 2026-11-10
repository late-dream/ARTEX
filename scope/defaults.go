package scope

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// 默认 lab 策略的执行层预算（docs/scope-design.md §2/§8）：单目标 500 次请求、
// 2 并发、最长 600 秒。本包只承载字段、不消费预算，但默认策略要能直接交给
// 执行层使用，所以这里给出与 deploy/lab/lab-policy.example.json 一致的数值。
const (
	defaultLabMaxRequestsPerTarget   = 500
	defaultLabMaxConcurrentPerTarget = 2
	defaultLabMaxDurationSeconds     = 600
)

// DefaultLabPolicy 返回首次 lab 启动时自动写入的默认授权范围策略。
//
// 规则集只服务"本地隔离靶场"这一种用途：
//   - allow 只列回环与 RFC1918 / IPv6 ULA 私网：lab 里容器名解析出的 172.x
//     地址要能正常访问；公网目标在 lab 模式的默认分支里本来就会被拒，显式
//     列出来是为了让操作者一眼看懂"到底允许了什么"；
//   - deny 显式列出云元数据地址：169.254.169.254 属于链路本地地址，未来的
//     模式调整可能把它划进默认放行，而 deny 优先级高于 allow，能保证它始终
//     被拒绝，并在审计里给出可解释的 deny_rule 命中。
//
// 每次调用返回全新对象（含新切片）：调用方可能"改一改再写盘"，共享同一份
// 规则切片会让两个调用方互相污染。
func DefaultLabPolicy() *Policy {
	return &Policy{
		Version: 1,
		Mode:    ModeLab,
		Allow: []Rule{
			{Type: "cidr", Value: "127.0.0.0/8", Note: "本机回环"},
			{Type: "cidr", Value: "10.0.0.0/8", Note: "RFC1918 私网"},
			{Type: "cidr", Value: "172.16.0.0/12", Note: "RFC1918 私网 / Docker 默认网段"},
			{Type: "cidr", Value: "192.168.0.0/16", Note: "RFC1918 私网"},
			{Type: "cidr", Value: "::1/128", Note: "IPv6 回环"},
			{Type: "cidr", Value: "fd00::/8", Note: "IPv6 ULA / 容器内网"},
		},
		Deny: []Rule{
			{Type: "cidr", Value: "169.254.169.254/32", Note: "云元数据地址（off 下也拒绝，这里显式列出便于审计）"},
			{Type: "cidr", Value: "fd00:ec2::254/128", Note: "AWS IPv6 元数据地址"},
		},
		Budget: Budget{
			MaxRequestsPerTarget:   defaultLabMaxRequestsPerTarget,
			MaxConcurrentPerTarget: defaultLabMaxConcurrentPerTarget,
			MaxDurationSeconds:     defaultLabMaxDurationSeconds,
		},
	}
}

// WritePolicyIfAbsent 在 path 不存在时原子写入一份策略，返回是否真的创建。
//
// 语义是"首次启动的默认值"，不是"保存策略"：
//   - 文件已存在时返回 (false, nil)，绝不覆盖——手改过的策略不能被一次重启
//     悄悄改回默认值（week4 T4.1 的核心约束）；
//   - 写盘前先深拷贝、Normalize、Validate：写出一份下次启动自己都读不回来
//     的策略，比不写更糟（加载失败会降级成 off，拦截能力静默消失）；
//   - 原子性与"不覆盖"由同一目录的临时文件 + 硬链接发布保证：硬链接在目标
//     已存在时原子失败（link(2) 语义），不存在"检查-再-改名"之间的竞态窗口。
//     不支持硬链接的文件系统（FAT/exFAT、部分网络盘）退回 O_CREATE|O_EXCL
//     直接写目标，同样由内核保证不覆盖；
//   - 临时文件与最终文件都是 0600：策略里可能有客户域名/CIDR，只给属主读写。
func WritePolicyIfAbsent(path string, p *Policy) (created bool, err error) {
	if strings.TrimSpace(path) == "" {
		return false, fmt.Errorf("scope 策略路径为空")
	}
	if p == nil {
		return false, fmt.Errorf("scope 策略为空")
	}

	// 深拷贝后再归一/校验：调用方保留的对象不被本函数修改。
	stored := clonePolicyForWrite(p)
	stored.Normalize()
	if err := stored.Validate(); err != nil {
		return false, fmt.Errorf("校验待写入的策略: %w", err)
	}

	data, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return false, fmt.Errorf("序列化策略: %w", err)
	}

	// 先看文件在不在，避免白写一份临时文件；真正的"不覆盖"由发布步骤保证。
	if _, statErr := os.Stat(path); statErr == nil {
		return false, nil
	} else if !errors.Is(statErr, fs.ErrNotExist) {
		return false, fmt.Errorf("检查策略文件 %s: %w", path, statErr)
	}

	return writeScopeFileAtomically(path, data, 0o600)
}

// clonePolicyForWrite 深拷贝策略里会被 Normalize 改到的部分（切片与 Window）。
func clonePolicyForWrite(p *Policy) *Policy {
	cp := *p
	cp.Allow = append([]Rule{}, p.Allow...)
	cp.Deny = append([]Rule{}, p.Deny...)
	if p.Window != nil {
		window := *p.Window
		cp.Window = &window
	}
	return &cp
}

// writeScopeFileAtomically 把 data 写成 path，且绝不覆盖已存在的 path。
// created=false 表示发布时发现文件已经存在（并发进程抢先创建），此时临时文件
// 已清理、path 保持原样。
func writeScopeFileAtomically(path string, data []byte, perm os.FileMode) (created bool, err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, fmt.Errorf("创建策略目录 %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".scope-policy-*.tmp")
	if err != nil {
		return false, fmt.Errorf("创建策略临时文件: %w", err)
	}
	tmpName := tmp.Name()
	// CreateTemp 建出来就是 0600；显式 Chmod 是为了不依赖平台/umask 的默认值。
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return false, fmt.Errorf("设置策略文件权限 %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return false, fmt.Errorf("写入策略临时文件 %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return false, fmt.Errorf("关闭策略临时文件 %s: %w", tmpName, err)
	}
	return publishScopeFile(tmpName, path)
}

// publishScopeFile 用硬链接发布临时文件：link(2) 在目标已存在时原子失败，
// 因此不存在"检查-再-改名"之间覆盖用户文件的窗口。
//
// 不支持硬链接的文件系统（FAT/exFAT、部分网络盘）退回 O_CREATE|O_EXCL 直接
// 写目标：内核保证"仅在目标不存在时创建"，同样不会覆盖用户策略；代价是写入
// 过程中崩溃可能留下半截文件——但那是"默认策略写坏"，下次启动加载失败会按 off
// 运行，不会覆盖用户数据。这里不用"再 Stat 一次 + rename"，因为 Stat 与 rename
// 之间的窗口足以让并发启动的另一个进程覆盖刚创建的策略。
func publishScopeFile(tmpName, path string) (created bool, err error) {
	switch linkErr := os.Link(tmpName, path); {
	case linkErr == nil:
		// 硬链接成功：目标与临时文件是同一 inode，删掉临时名即可（nlink 降为 1）。
		_ = os.Remove(tmpName)
		return true, nil
	case errors.Is(linkErr, fs.ErrExist):
		_ = os.Remove(tmpName)
		return false, nil
	}
	// 硬链接不可用（或失败原因未知）：读回已写完的临时内容，用 O_EXCL 重新发布。
	data, readErr := os.ReadFile(tmpName)
	_ = os.Remove(tmpName)
	if readErr != nil {
		return false, fmt.Errorf("读取策略临时文件 %s: %w", tmpName, readErr)
	}
	return writePolicyFileExclusive(path, data)
}

// writePolicyFileExclusive 以 O_CREATE|O_EXCL 创建 path：目标已存在时返回
// (false, nil)，绝不覆盖；写入/同步失败会清理半截文件。
func writePolicyFileExclusive(path string, data []byte) (created bool, err error) {
	f, openErr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(openErr, fs.ErrExist) {
		return false, nil
	}
	if openErr != nil {
		return false, fmt.Errorf("创建策略文件 %s: %w", path, openErr)
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return false, fmt.Errorf("写入策略文件 %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return false, fmt.Errorf("同步策略文件 %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return false, fmt.Errorf("关闭策略文件 %s: %w", path, err)
	}
	ok = true
	return true, nil
}
