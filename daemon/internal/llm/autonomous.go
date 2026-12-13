package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"nutex/daemon/internal/autopilot"
	"nutex/daemon/internal/hypothesis"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/session"
)

// Plan 实现 autopilot.Planner：多轮自主决策。
//
// 和单轮 Next 的区别在输入：这里能看到上一轮学到了什么、哪些路已经堵死。
// 模型的输出因此不是"这一批假设"，而是"这一轮该往哪打"。
func (p *Planner) Plan(in autopilot.PlanInput) ([]model.Hypothesis, string) {
	roles := in.Roles
	if len(roles) == 0 {
		p.mu.Lock()
		roles = append([]session.Ident(nil), p.roles...)
		p.mu.Unlock()
	}

	sel := in.Cards
	if len(sel) > p.MaxCards {
		sel = sel[:p.MaxCards]
	}
	if len(sel) == 0 {
		return nil, ""
	}
	budget := p.MaxHyps
	if in.Remaining > 0 && in.Remaining < budget {
		budget = in.Remaining
	}
	if budget <= 0 {
		return nil, ""
	}

	msgs := BuildAutonomousMessages(in, sel, budget)
	schema := BuildAutonomousSchema(sel, roles, budget)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	text, err := p.Client.Chat(ctx, msgs, schema)
	if err != nil {
		p.fail("第 " + fmt.Sprint(in.Round) + " 轮调用失败: " + err.Error())
		return nil, ""
	}

	raw, err := extractJSON(text)
	if err != nil {
		p.fail("提取 JSON 失败: " + err.Error())
		return nil, ""
	}
	var env autonomousEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		p.fail("解析响应失败: " + err.Error())
		return nil, ""
	}

	byID := make(map[string]model.ClusterCard, len(sel))
	for _, c := range sel {
		byID[c.ClusterID] = c
	}

	out := make([]model.Hypothesis, 0, len(env.Hypotheses))
	for _, rh := range env.Hypotheses {
		h, why := p.convert(rh.rawHypothesis, byID, roles)
		if h == nil {
			p.mu.Lock()
			p.rejects++
			p.lastErr = why
			p.mu.Unlock()
			continue
		}
		out = append(out, *h)
	}
	return out, strings.TrimSpace(env.Intent)
}

type autonomousEnvelope struct {
	Intent     string          `json:"intent"`
	Hypotheses []autonomousHyp `json:"hypotheses"`
}

// autonomousHyp 多带一个理由字段，便于审计"为什么这一轮选它"。
type autonomousHyp struct {
	rawHypothesis
	Why string `json:"why,omitempty"`
}

// BuildAutonomousSchema 多轮版本：多一个 intent 字段，其余约束不变。
func BuildAutonomousSchema(cards []model.ClusterCard, roles []session.Ident, maxItems int) map[string]any {
	base := BuildSchema(cards, roles, maxItems)
	props, _ := base["properties"].(map[string]any)
	if props == nil {
		return base
	}
	props["intent"] = map[string]any{
		"type": "string", "maxLength": 200,
		"description": "一句话概括本轮策略：为什么先打这些、放弃了什么",
	}
	base["required"] = []string{"intent", "hypotheses"}
	return base
}

// BuildAutonomousMessages 组装多轮规划请求。
func BuildAutonomousMessages(in autopilot.PlanInput,
	cards []model.ClusterCard, maxItems int) []Message {

	var sb strings.Builder

	fmt.Fprintf(&sb, "<round current=\"%d\" total=\"%d\" remaining_requests=\"%d\"/>\n\n",
		in.Round, in.MaxRounds, in.Remaining)

	if in.LastRound != nil {
		lr := in.LastRound
		sb.WriteString("<last_round>\n")
		fmt.Fprintf(&sb, "计划 %d，执行 %d，通过 %d，失败 %d，不确定 %d，新增结论 %d\n",
			lr.Planned, lr.Valid, lr.Passed, lr.Failed, lr.Inconcl, lr.NewFindings)
		if lr.Intent != "" {
			fmt.Fprintf(&sb, "上轮意图：%s\n", lr.Intent)
		}
		sb.WriteString("</last_round>\n\n")
	}

	if len(in.Excluded) > 0 {
		sb.WriteString("<excluded count=\"" + fmt.Sprint(len(in.Excluded)) + "\">\n")
		n := 0
		for _, e := range in.Excluded {
			if n >= 15 {
				break
			}
			fmt.Fprintf(&sb, "- %s 上 %s 已排除：%s\n", e.Cluster, e.Vuln, trim(e.Reason, 80))
			n++
		}
		sb.WriteString("</excluded>\n这些组合不要再提。\n\n")
	}

	if len(in.Confirmed) > 0 {
		sb.WriteString("<confirmed>\n")
		for _, f := range in.Confirmed {
			fmt.Fprintf(&sb, "- [%s] %s @ %s\n",
				strings.ToUpper(f.Severity), f.VulnClass, trim(f.URL, 100))
		}
		sb.WriteString("</confirmed>\n已确认的方向可以顺藤摸瓜（同一接口的其他漏洞类），但不要原样重复。\n\n")
	}

	if len(in.Roles) > 0 {
		names := make([]string, 0, len(in.Roles))
		for _, r := range in.Roles {
			names = append(names, r.Role)
		}
		fmt.Fprintf(&sb, "<roles count=\"%d\">%s</roles>\n\n",
			len(in.Roles), strings.Join(names, ", "))
	} else {
		sb.WriteString("<roles count=\"0\">无认证身份，禁止提 idor</roles>\n\n")
	}

	sb.WriteString("<candidates>\n")
	enc := json.NewEncoder(&sb)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(cards)
	sb.WriteString("</candidates>\n\n")

	fmt.Fprintf(&sb, "最多给出 %d 条。只输出 JSON："+
		"{\"intent\":\"...\",\"hypotheses\":[...]}\n", maxItems)

	return []Message{
		{Role: "system", Content: AutonomousSystemPrompt},
		{Role: "user", Content: sb.String()},
	}
}

// AutonomousSystemPrompt 多轮版本的系统提示。
//
// 新增的两条约束是"自主"的关键：
//   - 要知道自己处在循环里，每一轮要推进而不是重复
//   - 要学会放弃：没有线索的簇不要为了填满配额硬提
const AutonomousSystemPrompt = SystemPrompt + `

你现在处在一个**多轮自主循环**里，不是一次性任务：
- 每一轮的候选会随上一轮结果变化（排除的、确认的都会被剔除或加权）
- 你的目标是**推进**，不是把配额填满
- 如果 <candidates> 里没有值得打的，就返回空数组并在 intent 里说明原因
- 输入里的 <excluded> 是已证伪的组合，提它们等于浪费预算
- 每轮请先用 intent 说清策略（"先打两个带 id 的资源接口，验证越权"），再给假设`

// 保证接口被满足
var _ autopilot.Planner = (*Planner)(nil)

// 让老的单轮调用继续可用
func (p *Planner) NextLegacy(cards []model.ClusterCard, findings []model.Finding,
	remaining int) []model.Hypothesis {
	return p.Next(cards, findings, remaining)
}

var _ = hypothesis.Validate
