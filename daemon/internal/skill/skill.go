// Package skill 实现 Agent Skills 的渐进披露（progressive disclosure）。
//
// 参照 anthropics/skills 的规范：
//
//	skill-name/
//	  SKILL.md          # 必需：YAML frontmatter + 指令正文
//	  references/       # 按需加载的补充文档
//
// 三层加载：
//	L1 metadata   name + description，始终进上下文（每个几十 token）
//	L2 SKILL.md   正文，模型判定"相关"时才读（<2k words）
//	L3 references 更细的资料，需要时才读
//
// 为什么这对 NUTEX 重要：渗透专家知识（各类漏洞的验证手法、绕过技巧、
// 判定标准）太长，全塞进 prompt 会挤掉真正的观察数据。
// 有了 skill，模型先看到"有哪些技能"，需要时再展开。
package skill

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed builtin
var builtinFS embed.FS

// Skill 一个技能。
type Skill struct {
	// Name kebab-case 唯一标识
	Name string `json:"name"`
	// Description 做什么 + 什么时候用。模型靠它决定要不要加载。
	Description string `json:"description"`
	// Body SKILL.md 正文（frontmatter 之后的部分）
	Body string `json:"-"`
	// Refs references/ 下的文件名
	Refs []string `json:"refs,omitempty"`
	// Dir 技能目录（内置技能为空）
	Dir string `json:"-"`
	// Builtin 是否内置
	Builtin bool `json:"builtin"`
	// AllowedTools 这个技能推荐使用的工具（frontmatter 的 allowed-tools）。
	// 它不是硬限制 —— 只是告诉模型"用这套工具就够了"，
	// 避免加载了技能还在拿 list_endpoints 反复刷。
	AllowedTools []string `json:"allowed_tools,omitempty"`
	// Words 正文字数，用于提示"加载成本"
	Words int `json:"words"`
}

// Catalog 技能目录。
type Catalog struct {
	skills map[string]*Skill
	order  []string
}

// Load 从内置 + 磁盘目录加载全部技能（只读 metadata 与正文，不读 references 内容）。
//
// dirs 里每个子目录应含 SKILL.md。目录不存在就跳过。
func Load(dirs ...string) *Catalog {
	c := &Catalog{skills: map[string]*Skill{}}

	// 内置
	if sub, err := fs.Sub(builtinFS, "builtin"); err == nil {
		entries, _ := fs.ReadDir(sub, ".")
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			b, err := fs.ReadFile(sub, path.Join(e.Name(), "SKILL.md"))
			if err != nil {
				continue
			}
			if s := parse(string(b)); s != nil && s.Name != "" {
				s.Builtin = true
				if s.Name == "" {
					s.Name = e.Name()
				}
				c.add(s)
			}
		}
	}

	// 磁盘
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			full := filepath.Join(dir, e.Name())
			b, err := os.ReadFile(filepath.Join(full, "SKILL.md"))
			if err != nil {
				continue
			}
			s := parse(string(b))
			if s == nil {
				continue
			}
			if s.Name == "" {
				s.Name = e.Name()
			}
			s.Dir = full
			s.Refs = listRefs(full)
			c.add(s) // 磁盘覆盖内置：同名以操作员的为准
		}
	}
	return c
}

func (c *Catalog) add(s *Skill) {
	if _, ok := c.skills[s.Name]; !ok {
		c.order = append(c.order, s.Name)
	}
	c.skills[s.Name] = s
}

// len 技能数量。
func (c *Catalog) Len() int { return len(c.skills) }

// List 全部技能（顺序稳定）。
func (c *Catalog) List() []Skill {
	out := make([]Skill, 0, len(c.order))
	for _, n := range c.order {
		if s, ok := c.skills[n]; ok {
			out = append(out, *s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Get 按名字取。
func (c *Catalog) Get(name string) (*Skill, bool) {
	s, ok := c.skills[strings.TrimSpace(name)]
	return s, ok
}

// Index 生成进 prompt 的目录（只有 name + description）。
//
// 这是 L1：每个技能几十个 token，模型据此判断"要不要展开"。
func (c *Catalog) Index() string {
	if len(c.skills) == 0 {
		return ""
	}
	var b strings.Builder
	for _, s := range c.List() {
		fmt.Fprintf(&b, "- %s：%s\n", s.Name, s.Description)
	}
	return b.String()
}

// Read 加载技能正文（L2）。可以按 ref 再读 references 里的文件（L3）。
func (c *Catalog) Read(name, ref string) (string, error) {
	s, ok := c.Get(name)
	if !ok {
		return "", fmt.Errorf("没有名为 %q 的技能", name)
	}
	if ref != "" {
		return c.ReadRef(s, ref)
	}
	if strings.TrimSpace(s.Body) == "" {
		return "", fmt.Errorf("技能 %q 正文为空", name)
	}
	out := s.Body
	if len(s.Refs) > 0 {
		out += "\n\n参考文档（用 read_skill 加 ref 参数加载）：" + strings.Join(s.Refs, ", ")
	}
	return out, nil
}

// ReadRef 读 references/ 下的文件。
func (c *Catalog) ReadRef(s *Skill, ref string) (string, error) {
	// 防目录穿越
	clean := filepath.Clean(ref)
	if strings.HasPrefix(clean, "..") || strings.Contains(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("ref 路径非法")
	}
	if s.Builtin {
		sub, err := fs.Sub(builtinFS, "builtin")
		if err != nil {
			return "", err
		}
		b, err := fs.ReadFile(sub, path.Join(s.Name, "references", filepath.ToSlash(clean)))
		if err != nil {
			return "", fmt.Errorf("读不到参考文档 %q: %w", ref, err)
		}
		return string(b), nil
	}
	if s.Dir == "" {
		return "", fmt.Errorf("技能没有磁盘目录")
	}
	b, err := os.ReadFile(filepath.Join(s.Dir, "references", clean))
	if err != nil {
		return "", fmt.Errorf("读不到参考文档 %q: %w", ref, err)
	}
	return string(b), nil
}

// listRefs 列出 references/ 下的文件名。
func listRefs(dir string) []string {
	entries, err := os.ReadDir(filepath.Join(dir, "references"))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// ─────────────────────────────────────────── 解析

// parse 解析 SKILL.md：YAML frontmatter + 正文。
//
// 不引入 YAML 库 —— 只需要 name / description 两个字段，
// 手写解析比拖依赖划算，而且能容忍社区里各种写法。
func parse(raw string) *Skill {
	s := &Skill{}
	text := strings.ReplaceAll(raw, "\r\n", "\n")
	body := text

	if strings.HasPrefix(strings.TrimLeft(text, " \t\n"), "---") {
		trimmed := strings.TrimLeft(text, " \t\n")
		rest := trimmed[3:]
		if i := strings.Index(rest, "\n---"); i >= 0 {
			front := rest[:i]
			body = rest[i+4:]
			body = strings.TrimPrefix(body, "\n")
			s.Name = frontField(front, "name")
			s.Description = frontField(front, "description")
			s.AllowedTools = splitTools(frontField(front, "allowed-tools"))
		}
	}
	s.Body = strings.TrimSpace(body)
	s.Words = len(strings.Fields(s.Body))
	if s.Description == "" {
		// 没有 description 的技能无法被模型发现，直接丢弃
		return nil
	}
	if s.Name == "" {
		s.Name = slugify(s.Description)
	}
	return s
}

// frontField 取 frontmatter 里某个字段的值，支持单行与 `|` 多行块。
func frontField(front, key string) string {
	lines := strings.Split(front, "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, key+":") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(trimmed, key+":"))
		// 多行块：| 或 >
		if val == "|" || val == ">" || val == "" {
			var parts []string
			for j := i + 1; j < len(lines); j++ {
				next := lines[j]
				if strings.TrimSpace(next) == "" {
					continue
				}
				// frontmatter 里缩进的行属于本字段
				if !strings.HasPrefix(next, " ") && !strings.HasPrefix(next, "\t") {
					break
				}
				parts = append(parts, strings.TrimSpace(next))
			}
			val = strings.Join(parts, " ")
		}
		return strings.Trim(strings.TrimSpace(val), `"'`)
	}
	return ""
}

// splitTools 解析 allowed-tools：空格、逗号、分号都能分隔。
func splitTools(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ' ' || r == ',' || r == ';' || r == '\t'
	})
	out := make([]string, 0, len(fields))
	seen := map[string]bool{}
	for _, f := range fields {
		f = strings.TrimSpace(strings.Trim(f, `"'`))
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}

func slugify(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			prevDash = false
		default:
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		}
		if b.Len() >= 48 {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}
