package llm

import (
	"sort"
	"strings"

	"nutex/daemon/internal/hypothesis"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/session"
)

// BuildSchema 构造强约束 JSON Schema。
//
// 关键设计：把 cluster_id 和 role 直接写成 enum。
// 这样模型在**解码层面**就无法输出不存在的簇 —— 不依赖它"听话"。
// 参数名不能做成 enum（每个簇不同），这一层由本地校验补上。
func BuildSchema(cards []model.ClusterCard, roles []session.Ident, maxItems int) map[string]any {
	if maxItems <= 0 {
		maxItems = 12
	}

	ids := make([]string, 0, len(cards))
	for _, c := range cards {
		ids = append(ids, c.ClusterID)
	}
	sort.Strings(ids)

	// 只有画像库里有实现的漏洞类才能被提
	var vulns []string
	for _, vc := range []string{"idor", "sqli", "xss", "open_redirect", "ssrf",
		"ssti", "path_traversal", "info_leak"} {
		if len(hypothesis.ForVulnClass(vc)) > 0 {
			vulns = append(vulns, vc)
		}
	}

	profiles := make([]string, 0, len(hypothesis.Profiles))
	for k := range hypothesis.Profiles {
		profiles = append(profiles, k)
	}
	sort.Strings(profiles)

	// 动作空间：跨会话只有在至少两个身份时才开放
	actions := []string{string(model.ActionDifferential)}
	roleEnum := []string{""}
	if len(roles) >= 2 {
		actions = append(actions, string(model.ActionCrossSession))
	}
	for _, r := range roles {
		roleEnum = append(roleEnum, r.Role)
	}

	item := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"cluster_id": map[string]any{
				"type": "string", "enum": ids,
				"description": "必须来自本轮候选卡片",
			},
			"vuln_class": map[string]any{
				"type": "string", "enum": vulns,
			},
			"slot": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"param": map[string]any{
						"type":        "string",
						"description": "必须是该 cluster 的 params 之一",
					},
					"role_a": map[string]any{
						"type": "string", "enum": roleEnum,
						"description": "越权测试的资源所有者；非越权时填空串",
					},
					"role_b": map[string]any{
						"type": "string", "enum": roleEnum,
						"description": "越权测试的攻击者身份；非越权时填空串",
					},
				},
				"required": []string{"param", "role_a", "role_b"},
			},
			"claim": map[string]any{
				"type": "string", "maxLength": 200,
				"description": "一句话说清怀疑什么漏洞，必须具体",
			},
			"rationale": map[string]any{
				"type": "string", "maxLength": 500,
				"description": "引用卡片里的具体证据（参数名、状态码、长度方差、来源）",
			},
			"test_plan": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"action": map[string]any{"type": "string", "enum": actions},
					"profile": map[string]any{
						"type": "string", "enum": profiles,
						"description": profileGuide(),
					},
					"variant_count": map[string]any{
						"type": "integer", "minimum": 1, "maximum": 5,
					},
					"oob": map[string]any{"type": "boolean"},
				},
				"required": []string{"action", "profile", "variant_count", "oob"},
			},
			"expected_evidence": map[string]any{
				"type": "string", "maxLength": 400,
				"description": "什么样的可观测差异能证明这条假设成立",
			},
			"confidence": map[string]any{
				"type": "number", "minimum": 0, "maximum": 1,
			},
		},
		"required": []string{"cluster_id", "vuln_class", "slot", "claim",
			"rationale", "test_plan", "expected_evidence", "confidence"},
	}

	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"hypotheses": map[string]any{
				"type":     "array",
				"maxItems": maxItems,
				"items":    item,
			},
		},
		"required":             []string{"hypotheses"},
		"additionalProperties": false,
	}
}

// profileGuide 把"画像 ↔ 漏洞类"的对应关系直接写进 schema 描述，
// 让模型在生成时就能对齐，减少本地校验的丢弃率。
func profileGuide() string {
	var b strings.Builder
	b.WriteString("必须与 vuln_class 匹配：")
	for _, vc := range []string{"sqli", "xss", "ssrf", "open_redirect",
		"ssti", "path_traversal", "idor"} {
		profs := hypothesis.ForVulnClass(vc)
		if len(profs) == 0 {
			continue
		}
		keys := make([]string, 0, len(profs))
		for _, p := range profs {
			keys = append(keys, p.Key)
		}
		b.WriteString(vc + "→" + strings.Join(keys, "|") + "；")
	}
	return b.String()
}
