package selfupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Repo 是发布源，格式 owner/repo，由构建时注入：
//
//	go build -ldflags "-X github.com/Autumn-27/artex/selfupdate.Repo=owner/repo"
//
// 仍然刻意不做成运行时可改的配置项：更新源可配等于给任何能改配置的人一条远程
// 代码执行通道，对一个渗透测试平台来说这个口子开不得。留空表示本构建没有注入
// 更新源，一键更新整体禁用——而不是去请求一个我们不控制的仓库（上游仓库已下线，
// 请求它只会拿到 404，用户看到的却是"检查失败"）。
var Repo = ""

// ErrNoRepo 是本构建未配置更新源时的统一错误，供 HTTP 层原样透出。
var ErrNoRepo = errors.New("未配置更新源：本构建没有通过 -ldflags 注入 selfupdate.Repo，一键更新已禁用")

// repoPattern 限定 owner/repo 的形状。GitHub 的用户名与仓库名只允许这些字符，
// 顺便挡住 ../、空白、协议前缀之类的注入尝试。
var repoPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// Configured 报告本构建是否配置了更新源。
func Configured() bool { return strings.TrimSpace(Repo) != "" }

// LatestURL 校验 owner/repo 并拼出 GitHub 的"最新正式版"接口地址。
// 它会自动跳过 prerelease 和 draft。
//
// repo 走参数而不是直接读 Repo：单测要覆盖注入路径，又不该依赖构建标志。
func LatestURL(repo string) (string, error) {
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return "", ErrNoRepo
	}
	if !repoPattern.MatchString(repo) {
		return "", fmt.Errorf("更新源 %q 不是 owner/repo 形式", repo)
	}
	// 常见误注入：把 git clone 地址或 origin 原样塞进来（带 .git 后缀）。
	// GitHub API 的路径里不能带它，否则一定 404，所以在配置期就拒掉。
	if strings.HasSuffix(strings.ToLower(repo), ".git") {
		return "", fmt.Errorf("更新源 %q 不应带 .git 后缀，请写成 owner/repo", repo)
	}
	return "https://api.github.com/repos/" + repo + "/releases/latest", nil
}

// allowedHosts 限定升级链路能访问的域名。配合下面的 checkRedirect，
// 任何一跳被重定向到名单外的主机都会直接失败——这是防止 DNS 污染 / 中间人
// 把二进制换掉的第一道闸门，第二道是 SHA256SUMS 比对。
var allowedHosts = map[string]bool{
	"api.github.com":                       true,
	"github.com":                           true,
	"objects.githubusercontent.com":        true, // release 资产实际落地的对象存储
	"release-assets.githubusercontent.com": true,
	"raw.githubusercontent.com":            true,
}

// Release 是 GitHub Release 里我们关心的字段。
type Release struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	HTMLURL     string    `json:"html_url"`
	Assets      []Asset   `json:"assets"`
}

// Asset 是 Release 上挂的一个文件。
type Asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

// NewClient 构造一个只认 GitHub 域名的 HTTP 客户端。proxy 为空则直连。
//
// 刻意不复用默认 Transport：升级链路必须强制走 TLS 且校验证书，不能被别处
// 设置的 InsecureSkipVerify 之类影响到。
func NewClient(proxy string) *http.Client {
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	if p := strings.TrimSpace(proxy); p != "" {
		if pu, err := url.Parse(p); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   30 * time.Minute, // 下载整包，不能按请求级超时卡死
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("重定向次数过多")
			}
			return checkURL(req.URL)
		},
	}
}

// checkURL 强制 https + 域名白名单。
func checkURL(u *url.URL) error {
	if u.Scheme != "https" {
		return fmt.Errorf("拒绝非 HTTPS 地址: %s", u.Scheme+"://"+u.Host)
	}
	if !allowedHosts[strings.ToLower(u.Hostname())] {
		return fmt.Errorf("拒绝非 GitHub 域名: %s", u.Hostname())
	}
	return nil
}

// FetchLatest 查询最新正式版。
func FetchLatest(ctx context.Context, c *http.Client) (*Release, error) {
	repo := strings.TrimSpace(Repo)
	apiURL, err := LatestURL(repo)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	if err := checkURL(req.URL); err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "artex-selfupdate")

	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("访问 GitHub 失败（可在系统设置里配置全局代理）: %w", err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusForbidden, resp.StatusCode == http.StatusTooManyRequests:
		// 未认证的 GitHub API 是每 IP 每小时 60 次，共用出口 IP 时很容易撞上。
		return nil, fmt.Errorf("GitHub 接口限流（每小时 60 次），请稍后再试")
	case resp.StatusCode == http.StatusNotFound:
		// 未认证客户端访问私有仓库同样得到 404，所以这里要把两种情况都说清楚，
		// 否则用户会以为是"还没发版"。
		return nil, fmt.Errorf("仓库 %s 不可访问或尚未发布正式版（私有仓库需公开后才能使用一键更新）", repo)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("GitHub 返回 %d", resp.StatusCode)
	}

	var rel Release
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, fmt.Errorf("解析 Release 失败: %w", err)
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return nil, fmt.Errorf("Release 缺少 tag")
	}
	return &rel, nil
}

// AssetName 返回当前平台对应的发布包名，与 build.sh 的 package_binary 保持一致：
// artex-<版本>-<os>-<arch>.zip（版本号不带 v 前缀）。
func AssetName(tag, goos, goarch string) string {
	return fmt.Sprintf("artex-%s-%s-%s.zip", strings.TrimPrefix(tag, "v"), goos, goarch)
}

// FindAsset 在 Release 里按名字找资产。
func (r *Release) FindAsset(name string) (Asset, bool) {
	for _, a := range r.Assets {
		if strings.EqualFold(a.Name, name) {
			return a, true
		}
	}
	return Asset{}, false
}
