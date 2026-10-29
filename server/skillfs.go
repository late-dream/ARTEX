package server

// 多级 skill 目录支持。
//
// ARTEX 的 skill 目录约定放宽为「任意深度」：skills/<skill>/SKILL.md 与
// skills/<分类>/<skill>/SKILL.md 都算数，分类目录只用于组织文件，不是 skill。
//
// 这里没有复用 norma 的 skill.LoadDir，原因有两个：
//  1. LoadDir 只扫一层，嵌套的 skill 会被漏掉；
//  2. LoadDir 会把被扫目录下的所有 *.md 都当成 skill，于是 skill 目录里的
//     README.md / SCENARIOS.md / 漏洞等级标准.md 会变成假 skill。实测我们这批
//     skill 里有十几个带同类伴生文档，必须只解析 SKILL.md。
//
// 解析逻辑刻意与 norma 的 frontmatter 语义保持一致（name/description/license/
// compatibility/whenToUse/mcps，坏 YAML 只丢字段不丢正文），这样换回扁平目录时
// 行为不变。可见性键仍然是 skill 目录的 basename，与 agent_skill_visibility
// 表一致。

import (
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Autumn-27/norma/skill"
	"gopkg.in/yaml.v3"
)

// skillDirEntry 是磁盘上的一个 skill 目录（直接包含 SKILL.md 的目录）。
type skillDirEntry struct {
	Name string // 目录名，也是可见性键（agent_skill_visibility.skill_name）
	Dir  string // 目录路径
}

// walkSkillDirs 递归找出 root 下所有直接包含 SKILL.md 的目录，按目录名排序。
// 命中一个 skill 后不再下钻：skill 内部的 artifacts/、topics/、scripts/ 不是
// 独立 skill。隐藏目录（上传临时目录 .upload-*、.git 等）整棵跳过。
func walkSkillDirs(root string) ([]skillDirEntry, error) {
	var out []skillDirEntry
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // 跳过不可读项，不因为一个坏目录拖垮整张列表
		}
		if !d.IsDir() {
			return nil
		}
		if p != root {
			if strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			if _, statErr := os.Stat(filepath.Join(p, "SKILL.md")); statErr == nil {
				out = append(out, skillDirEntry{Name: d.Name(), Dir: p})
				return filepath.SkipDir
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	// 目录名就是 skill 的身份（可见性表、API 路径都用它）。不同分类下出现重名时
	// 只保留排序后的第一个：否则同名 skill 的可见性/删除会指向不确定的一个。
	deduped := out[:0]
	for i, e := range out {
		if i > 0 && e.Name == out[i-1].Name {
			log.Printf("[skills] 同名 skill %q 重复（忽略 %s）", e.Name, e.Dir)
			continue
		}
		deduped = append(deduped, e)
	}
	return deduped, nil
}

// loadSkills 加载 skillDir 下的全部 skill（支持分类子目录），返回 norma registry。
func loadSkills(root string) (*skill.Registry, error) {
	entries, err := walkSkillDirs(root)
	if err != nil {
		return nil, err
	}
	reg := skill.NewRegistry()
	for _, e := range entries {
		data, rerr := os.ReadFile(filepath.Join(e.Dir, "SKILL.md"))
		if rerr != nil {
			continue
		}
		sk := parseSkillMD(string(data))
		if sk.Name == "" {
			sk.Name = e.Name // 与 LoadDir 一致：没有 name 时退回目录/文件名
		}
		sk.Dir = e.Dir
		reg.Add(sk)
	}
	return reg, nil
}

// resolveSkillDir 把 skill 名（目录 basename）解析成磁盘目录。
// 分类目录名不参与匹配，因此分类可以随便重命名/移动，不影响 API 与可见性。
func (s *Server) resolveSkillDir(name string) (string, bool) {
	entries, err := walkSkillDirs(s.skillDir)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		if e.Name == name {
			return e.Dir, true
		}
	}
	return "", false
}

// skillCategory 返回 skill 相对技能根目录的父级分类路径（斜杠分隔），根目录下
// 的 skill 返回 ""。Web 端据此把技能列表按功能文件夹分组展示；分类只是组织方
// 式，不参与加载与可见性。
func skillCategory(root, dir string) string {
	rel, err := filepath.Rel(root, filepath.Dir(dir))
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return ""
	}
	return filepath.ToSlash(rel)
}

// pruneEmptySkillParents 在删除 skill 后清理被删空的分类目录（最多清到 root 的
// 下一层）。删除失败或目录非空就停，属于尽力而为。
func pruneEmptySkillParents(root, dir string) {
	root = filepath.Clean(root)
	for {
		parent := filepath.Dir(dir)
		if parent == root || !strings.HasPrefix(parent, root) {
			return
		}
		items, err := os.ReadDir(parent)
		if err != nil || len(items) > 0 {
			return
		}
		if err := os.Remove(parent); err != nil {
			return
		}
		dir = parent
	}
}

// skillFrontmatter 是 SKILL.md 的 YAML 头，字段对齐 agentskills.io 规范；
// when_to_use / mcp 为兼容旧写法保留（与 norma 一致）。
type skillFrontmatter struct {
	Name          string       `yaml:"name"`
	Description   string       `yaml:"description"`
	License       string       `yaml:"license"`
	Compatibility string       `yaml:"compatibility"`
	WhenToUse     string       `yaml:"whenToUse"`
	WhenToUseUS   string       `yaml:"when_to_use"`
	MCPs          skillMCPList `yaml:"mcps"`
	MCP           skillMCPList `yaml:"mcp"`
}

// skillMCPList 同时接受标量（"a" / "a, b"）与 YAML 列表（[a, b] / 块状）。
type skillMCPList []string

func (s *skillMCPList) UnmarshalYAML(value *yaml.Node) error {
	var str string
	if err := value.Decode(&str); err == nil {
		*s = splitSkillMCPs(str)
		return nil
	}
	var list []string
	if err := value.Decode(&list); err == nil {
		out := make([]string, 0, len(list))
		for _, p := range list {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			*s = out
		}
	}
	return nil // 解析不了就留空，不因此丢掉整个 skill
}

// splitSkillMCPs 拆分标量写法的 mcps（"a, b" 或 "[a, b]"）。
func splitSkillMCPs(v string) []string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "[")
	v = strings.TrimSuffix(v, "]")
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(strings.Trim(p, `"' `)); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseSkillMD 解析一份 SKILL.md：YAML frontmatter + Markdown 正文。
// 坏 frontmatter 只让字段留空，正文照常加载（与 norma 的降级行为一致）。
func parseSkillMD(src string) skill.Skill {
	var sk skill.Skill
	body := src
	if strings.HasPrefix(src, "---") {
		rest := strings.TrimLeft(strings.TrimPrefix(src, "---"), "\r\n")
		if i := strings.Index(rest, "\n---"); i >= 0 {
			head := rest[:i]
			body = strings.TrimLeft(rest[i+len("\n---"):], "-\r\n")
			var fm skillFrontmatter
			if err := yaml.Unmarshal([]byte(head), &fm); err == nil {
				sk.Name = fm.Name
				sk.Description = fm.Description
				sk.License = fm.License
				sk.Compatibility = fm.Compatibility
				sk.WhenToUse = fm.WhenToUse
				if sk.WhenToUse == "" {
					sk.WhenToUse = fm.WhenToUseUS
				}
				sk.MCPs = fm.MCPs
				if sk.MCPs == nil {
					sk.MCPs = fm.MCP
				}
			}
		}
	}
	sk.Instructions = strings.TrimSpace(body)
	return sk
}
