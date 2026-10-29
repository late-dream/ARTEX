package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// 分类目录、伴生文档、隐藏临时目录都不应该变成一个 skill。
func TestWalkSkillDirsDiscoversNestedLayout(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "flat-skill", "SKILL.md"), "---\nname: flat-skill\n---\nbody")
	writeFile(t, filepath.Join(root, "渗透测试", "nested-skill", "SKILL.md"), "---\nname: nested-skill\n---\nbody")
	writeFile(t, filepath.Join(root, "渗透测试", "README.md"), "# 分类说明")
	writeFile(t, filepath.Join(root, "with-companion", "SKILL.md"), "---\nname: with-companion\n---\nbody")
	writeFile(t, filepath.Join(root, "with-companion", "SCENARIOS.md"), "# 伴生文档，不是 skill")
	writeFile(t, filepath.Join(root, ".upload-123", "SKILL.md"), "---\nname: tmp\n---\nbody")
	if err := os.MkdirAll(filepath.Join(root, "empty-category"), 0o755); err != nil {
		t.Fatal(err)
	}

	entries, err := walkSkillDirs(root)
	if err != nil {
		t.Fatalf("walkSkillDirs: %v", err)
	}
	got := make([]string, 0, len(entries))
	for _, e := range entries {
		got = append(got, e.Name)
	}
	want := []string{"flat-skill", "nested-skill", "with-companion"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("names = %v, want %v", got, want)
	}
}

func TestLoadSkillsParsesOnlySkillMD(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "渗透测试", "sqli", "SKILL.md"), `---
name: sqli
description: >-
  SQL 注入 playbook，
  带折行的描述。
mcps: browser, nmap
---
SQL 正文`)
	writeFile(t, filepath.Join(root, "渗透测试", "sqli", "SCENARIOS.md"), "# 伴生文档")
	writeFile(t, filepath.Join(root, "工具", "no-name", "SKILL.md"), "没有 frontmatter 的正文")

	reg, err := loadSkills(root)
	if err != nil {
		t.Fatalf("loadSkills: %v", err)
	}
	list := reg.List()
	if len(list) != 2 {
		t.Fatalf("loaded %d skills, want 2: %+v", len(list), list)
	}
	sqli, ok := reg.Get("sqli")
	if !ok {
		t.Fatalf("sqli not loaded: %+v", list)
	}
	if !strings.Contains(sqli.Description, "带折行的描述") {
		t.Fatalf("folded description not parsed: %q", sqli.Description)
	}
	if strings.Join(sqli.MCPs, ",") != "browser,nmap" {
		t.Fatalf("mcps = %v", sqli.MCPs)
	}
	if sqli.Instructions != "SQL 正文" {
		t.Fatalf("instructions = %q", sqli.Instructions)
	}
	if filepath.Base(sqli.Dir) != "sqli" || filepath.Base(filepath.Dir(sqli.Dir)) != "渗透测试" {
		t.Fatalf("nested Dir not preserved: %q", sqli.Dir)
	}
	// 没有 name 的 SKILL.md 退回目录名（与 norma LoadDir 一致）。
	if _, ok := reg.Get("no-name"); !ok {
		t.Fatalf("name fallback failed: %+v", list)
	}
	if _, ok := reg.Get("SCENARIOS"); ok {
		t.Fatal("companion SCENARIOS.md must not become a skill")
	}
}

func TestParseSkillMD(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		want    string
		bodyHas string
	}{
		{
			name:    "quoted colon description",
			src:     "---\nname: a\ndescription: \"ship it: fast\"\n---\nBody",
			want:    "a",
			bodyHas: "Body",
		},
		{
			name:    "when_to_use fallback",
			src:     "---\nname: b\nwhen_to_use: legacy field\n---\nBody",
			want:    "b",
			bodyHas: "Body",
		},
		{
			name:    "malformed frontmatter keeps body",
			src:     "---\n: : : not valid\n\t- bad indent\n---\nStill loads.",
			bodyHas: "Still loads.",
		},
		{
			name:    "no frontmatter at all",
			src:     "Plain markdown instructions.",
			bodyHas: "Plain markdown",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sk := parseSkillMD(tc.src)
			if sk.Name != tc.want {
				t.Fatalf("name = %q, want %q", sk.Name, tc.want)
			}
			if !strings.Contains(sk.Instructions, tc.bodyHas) {
				t.Fatalf("body = %q, want contains %q", sk.Instructions, tc.bodyHas)
			}
		})
	}
}

func TestResolveSkillDirAndPrune(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "渗透测试", "漏洞挖掘", "hunt-sqli")
	writeFile(t, filepath.Join(nested, "SKILL.md"), "---\nname: hunt-sqli\n---\nbody")

	s := &Server{skillDir: root}
	got, ok := s.resolveSkillDir("hunt-sqli")
	if !ok || filepath.Clean(got) != filepath.Clean(nested) {
		t.Fatalf("resolveSkillDir = %q, %v", got, ok)
	}
	if _, ok := s.resolveSkillDir("渗透测试"); ok {
		t.Fatal("category directory must not resolve as a skill")
	}
	if _, ok := s.resolveSkillDir("nope"); ok {
		t.Fatal("unknown skill should not resolve")
	}

	if err := os.RemoveAll(nested); err != nil {
		t.Fatal(err)
	}
	pruneEmptySkillParents(root, nested)
	for _, rel := range []string{"渗透测试/漏洞挖掘", "渗透测试"} {
		if _, err := os.Stat(filepath.Join(root, rel)); !os.IsNotExist(err) {
			t.Fatalf("empty category %s should be pruned (err=%v)", rel, err)
		}
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatalf("skill root must survive pruning: %v", err)
	}
}

func TestSkillCategory(t *testing.T) {
	root := filepath.Join("D:", "repo", "skills")
	cases := map[string]string{
		filepath.Join(root, "flat-skill"):                "",
		filepath.Join(root, "渗透测试", "漏洞挖掘", "hunt-sqli"): "渗透测试/漏洞挖掘",
		filepath.Join(root, "逆向", "android-reverse"):     "逆向",
	}
	for dir, want := range cases {
		if got := skillCategory(root, dir); got != want {
			t.Fatalf("skillCategory(%q) = %q, want %q", dir, got, want)
		}
	}
}

func TestPruneKeepsNonEmptyCategory(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "逆向", "keep", "SKILL.md"), "---\nname: keep\n---\nbody")
	removed := filepath.Join(root, "逆向", "gone")
	writeFile(t, filepath.Join(removed, "SKILL.md"), "---\nname: gone\n---\nbody")
	if err := os.RemoveAll(removed); err != nil {
		t.Fatal(err)
	}
	pruneEmptySkillParents(root, removed)
	if _, err := os.Stat(filepath.Join(root, "逆向")); err != nil {
		t.Fatalf("non-empty category must not be pruned: %v", err)
	}
}
