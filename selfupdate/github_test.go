package selfupdate

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// TestUpdateRepoInjection 覆盖"构建期注入 owner/repo"这条路径：注入值经 LatestURL
// 变成真实请求地址。参数注入而不是读构建标志，所以不依赖 -ldflags 也能断言。
func TestUpdateRepoInjection(t *testing.T) {
	cases := []struct {
		repo string
		want string
	}{
		{"late-dream/ARTEX", "https://api.github.com/repos/late-dream/ARTEX/releases/latest"},
		{"owner/repo", "https://api.github.com/repos/owner/repo/releases/latest"},
		{"owner/repo.name", "https://api.github.com/repos/owner/repo.name/releases/latest"},
	}
	for _, c := range cases {
		got, err := LatestURL(c.repo)
		if err != nil {
			t.Fatalf("LatestURL(%q): %v", c.repo, err)
		}
		if got != c.want {
			t.Errorf("LatestURL(%q) = %q, want %q", c.repo, got, c.want)
		}
	}
}

func TestLatestURLRejectsInvalidRepo(t *testing.T) {
	bad := []string{
		"", "   ", "no-slash", "a/b/c", "../etc/passwd", "owner/../repo",
		"own er/repo", "https://github.com/owner/repo", "owner/repo.git",
		"owner\\repo", "owner/repo?x=1",
	}
	for _, in := range bad {
		if _, err := LatestURL(in); err == nil {
			t.Errorf("LatestURL(%q) 应当被拒绝", in)
		}
	}
}

func TestLatestURLEmptyRepoIsConfigError(t *testing.T) {
	_, err := LatestURL("")
	if !errors.Is(err, ErrNoRepo) {
		t.Fatalf("空更新源应返回 ErrNoRepo，got %v", err)
	}
}

// failingRoundTripper 一旦被调用就判定失败：未配置更新源时不允许发起网络请求。
type failingRoundTripper struct{ t *testing.T }

func (f failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	f.t.Fatalf("未配置更新源时不应发起任何网络请求")
	return nil, nil
}

func TestFetchLatestWithoutRepoSkipsNetwork(t *testing.T) {
	old := Repo
	Repo = ""
	t.Cleanup(func() { Repo = old })

	c := &http.Client{Transport: failingRoundTripper{t: t}}
	if _, err := FetchLatest(context.Background(), c); !errors.Is(err, ErrNoRepo) {
		t.Fatalf("应当直接返回 ErrNoRepo，got %v", err)
	}
}

func TestConfiguredFollowsRepo(t *testing.T) {
	old := Repo
	t.Cleanup(func() { Repo = old })

	Repo = ""
	if Configured() {
		t.Fatal("Repo 为空时 Configured 应为 false")
	}
	Repo = "late-dream/ARTEX"
	if !Configured() {
		t.Fatal("Repo 非空时 Configured 应为 true")
	}
}
