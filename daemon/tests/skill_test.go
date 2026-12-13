package tests

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nutex/daemon/internal/skill"
	"nutex/daemon/internal/tool"
)

// TestSkillLoadBuiltin 内置技能要被正确解析。
func TestSkillLoadBuiltin(t *testing.T) {
	c := skill.Load()
	if c.Len() == 0 {
		t.Fatal("没有加载到内置技能")
	}
	for _, s := range c.List() {
		if s.Name == "" || s.Description == "" {
			t.Errorf("技能元信息不全: %+v", s)
		}
		if s.Words == 0 {
			t.Errorf("%s 正文为空", s.Name)
		}
		t.Logf("%-16s %3d 字  %s", s.Name, s.Words, truncate(s.Description, 60))
	}
	// 三个必备技能
	for _, want := range []string{"auth-bypass", "idor", "injection-diff", "spa-recon"} {
		if _, ok := c.Get(want); !ok {
			t.Errorf("缺少内置技能 %s", want)
		}
	}
}

// TestSkillIndexIsCheap 目录（L1）要比正文（L2）小得多 —— 这是渐进披露的意义。
func TestSkillIndexIsCheap(t *testing.T) {
	c := skill.Load()
	idx := c.Index()
	var total int
	for _, s := range c.List() {
		total += len(s.Body)
	}
	t.Logf("目录 %d 字节 / 正文合计 %d 字节（压缩 %.1f×）",
		len(idx), total, float64(total)/float64(len(idx)))
	if len(idx) >= total/2 {
		t.Errorf("目录应该远小于正文")
	}
}

// TestSkillRead 正文与参考文档都能读。
func TestSkillRead(t *testing.T) {
	c := skill.Load()
	text, err := c.Read("idor", "")
	if err != nil {
		t.Fatalf("读正文失败: %v", err)
	}
	if !strings.Contains(text, "compare_sessions") {
		t.Error("idor 技能应提到 compare_sessions")
	}
	// 目录穿越要挡住
	if _, err := c.Read("idor", "../../etc/passwd"); err == nil {
		t.Error("目录穿越应被拒绝")
	}
}

// TestSkillDiskOverride 磁盘上的同名技能覆盖内置。
func TestSkillDiskOverride(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "idor")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	custom := `---
name: idor
description: 自定义的 idor 技能
---
这是操作员自己写的版本。
`
	if err := os.WriteFile(filepath.Join(sub, "SKILL.md"), []byte(custom), 0o644); err != nil {
		t.Fatal(err)
	}
	c := skill.Load(dir)
	s, ok := c.Get("idor")
	if !ok {
		t.Fatal("没加载到")
	}
	if !strings.Contains(s.Body, "操作员自己写的") {
		t.Errorf("磁盘版本没生效: %s", s.Body)
	}
	t.Logf("覆盖生效，来源磁盘：%s", truncate(s.Description, 40))
}

// TestSkillParseFrontmatter 各种 frontmatter 写法都要能解析。
func TestSkillParseFrontmatter(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		dir  string
		body string
		want string
	}{
		{"a", "---\nname: a\ndescription: 单行描述\n---\n正文A", "单行描述"},
		{"b", "---\nname: b\ndescription: >\n  多行折叠\n  描述\n---\n正文B", "多行折叠"},
		{"c", "---\nname: c\ndescription: \"带引号\"\n---\n正文C", "带引号"},
	}
	for _, cs := range cases {
		sub := filepath.Join(dir, cs.dir)
		_ = os.MkdirAll(sub, 0o755)
		_ = os.WriteFile(filepath.Join(sub, "SKILL.md"), []byte(cs.body), 0o644)
	}
	cat := skill.Load(dir)
	for _, cs := range cases {
		s, ok := cat.Get(cs.dir)
		if !ok {
			t.Errorf("没解析出 %s", cs.dir)
			continue
		}
		if !strings.Contains(s.Description, cs.want) {
			t.Errorf("%s 描述应为 %q，实际 %q", cs.dir, cs.want, s.Description)
		} else {
			t.Logf("%s → %q", cs.dir, s.Description)
		}
	}
}

// TestSkillTools 工具层能列能读。
func TestSkillTools(t *testing.T) {
	c := skill.Load()
	reg := tool.NewRegistry()
	reg.Add(tool.ListSkills{Catalog: c})
	reg.Add(tool.ReadSkill{Catalog: c})

	out := reg.Call(context.Background(), "list_skills", nil)
	if !out.OK {
		t.Fatalf("list 失败: %s", out.Err)
	}
	t.Logf("%s", out.Summary)

	rd := reg.Call(context.Background(), "read_skill", map[string]any{"name": "injection-diff"})
	if !rd.OK {
		t.Fatalf("read 失败: %s", rd.Err)
	}
	content, _ := rd.Data["content"].(string)
	if !strings.Contains(content, "benign") {
		t.Error("injection-diff 应强调 benign 对照")
	}
	t.Logf("加载 %d 字", len(content))

	// 不存在的技能要明确报错
	bad := reg.Call(context.Background(), "read_skill", map[string]any{"name": "no-such"})
	if bad.OK {
		t.Error("不存在的技能不应成功")
	}
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
