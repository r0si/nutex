package tool

import (
	"context"
	"fmt"
	"strings"

	"nutex/daemon/internal/skill"
)

// ─────────────────────────────────────────── list_skills

// ListSkills 列出可用技能（L1：只有名字与描述）。
type ListSkills struct {
	Catalog *skill.Catalog
}

func (t ListSkills) Spec() Spec {
	return Spec{
		Name: "list_skills",
		Desc: "列出可用的专项技能。每个技能是一个可展开的操作手册（漏洞验证流程、绕过手法、判定标准）。",
		Params: map[string]any{"type": "object", "properties": map[string]any{}},
	}
}

func (t ListSkills) Run(_ context.Context, _ map[string]any) Result {
	if t.Catalog == nil || t.Catalog.Len() == 0 {
		return Result{OK: true, Summary: "没有可用技能", Data: map[string]any{"skills": []skill.Skill{}}}
	}
	all := t.Catalog.List()
	type brief struct {
		Name         string   `json:"name"`
		Description  string   `json:"description"`
		Words        int      `json:"words"`
		AllowedTools []string `json:"allowed_tools,omitempty"`
	}
	out := make([]brief, 0, len(all))
	for _, s := range all {
		out = append(out, brief{s.Name, s.Description, s.Words, s.AllowedTools})
	}
	return Result{
		OK:      true,
		Summary: fmt.Sprintf("%d 个技能：%s", len(out), joinNames(all)),
		Data:    map[string]any{"skills": out},
	}
}

func joinNames(all []skill.Skill) string {
	names := make([]string, 0, len(all))
	for _, s := range all {
		names = append(names, s.Name)
	}
	return strings.Join(names, ", ")
}

// ─────────────────────────────────────────── read_skill

// ReadSkill 加载技能正文（L2）或参考文档（L3）。
type ReadSkill struct {
	Catalog *skill.Catalog
}

func (ReadSkill) Spec() Spec {
	return Spec{
		Name: "read_skill",
		Desc: "加载某个技能的完整内容。先 list_skills 看有哪些，觉得相关再读，不要一次读很多。",
		Params: map[string]any{
			"type": "object", "required": []string{"name"},
			"properties": map[string]any{
				"name": map[string]any{"type": "string", "description": "技能名，如 idor / auth-bypass"},
				"ref":  map[string]any{"type": "string", "description": "可选：读该技能下的参考文档"},
			},
		},
	}
}

func (t ReadSkill) Run(_ context.Context, args map[string]any) Result {
	name := str(args, "name")
	if name == "" {
		return Result{OK: false, Err: "缺少 name", Summary: "参数错误"}
	}
	if t.Catalog == nil {
		return Result{OK: false, Err: "技能库未加载", Summary: "不可用"}
	}
	text, err := t.Catalog.Read(name, str(args, "ref"))
	if err != nil {
		return Result{OK: false, Err: err.Error(), Summary: "技能不存在：" + name}
	}
	// 把该技能推荐的工具一并带出来，省得模型读完了还乱试
	var rec []string
	if sk, ok := t.Catalog.Get(name); ok {
		rec = sk.AllowedTools
	}
	// 正文可能很长，截断保护上下文
	if len(text) > 12000 {
		text = text[:12000] + "\n…（已截断）"
	}
	data := map[string]any{"name": name, "content": text}
	if len(rec) > 0 {
		data["recommended_tools"] = rec
	}
	sum := fmt.Sprintf("已加载技能 %s（%d 字）", name, len(text))
	if len(rec) > 0 {
		sum += "，按它建议用这些工具：" + strings.Join(rec, ", ")
	}
	return Result{OK: true, Summary: sum, Data: data}
}
