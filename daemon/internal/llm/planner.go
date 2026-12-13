package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"nutex/daemon/internal/hypothesis"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/session"
)

// Planner 用模型产出假设草案。
//
// 它与规则 Planner 的关系不是"替代"，而是"先试模型、不行就用规则"：
// 模型挂了、超时了、输出不可解析了，系统必须还能继续跑。
// 降级决策放在 orchestrator 里（它手上有 clusters，规则 Planner 需要），
// 这里只负责"诚实地返回我拿到了什么"。
type Planner struct {
	Client   *Client
	MaxCards int
	MaxHyps  int

	mu       sync.Mutex
	roles    []session.Ident
	proposed map[string]bool // cluster|vuln，防止多轮里重复提
	rounds   int
	rejects  int
	lastErr  string
}

// NewPlanner 构造。
func NewPlanner(c *Client, maxCards, maxHyps int) *Planner {
	if maxCards <= 0 {
		maxCards = 40
	}
	if maxHyps <= 0 {
		maxHyps = 12
	}
	return &Planner{Client: c, MaxCards: maxCards, MaxHyps: maxHyps,
		proposed: map[string]bool{}}
}

// Name 实现 orchestrator.Planner。
func (p *Planner) Name() string {
	if p.Client == nil {
		return "llm(nil)"
	}
	return "llm:" + p.Client.Model()
}

// Model 返回模型名（界面展示用）。
func (p *Planner) Model() string {
	if p.Client == nil {
		return ""
	}
	return p.Client.Model()
}

// SetRoles 由 orchestrator 在每轮开始时注入（实现 RoleAware）。
func (p *Planner) SetRoles(roles []session.Ident) {
	p.mu.Lock()
	p.roles = roles
	p.mu.Unlock()
}

// SetRoles 可选接口：编排器据此把身份池交给规划器。
type RoleAware interface{ SetRoles([]session.Ident) }

// Report 规划器自己的运行统计，进报告。
type Report struct {
	Model    string `json:"model"`
	Rounds   int    `json:"rounds"`
	Rejects  int    `json:"rejects"`
	LastErr  string `json:"last_error,omitempty"`
	LLM      Stats  `json:"llm"`
}

// Report 返回统计。
func (p *Planner) Report() Report {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := Report{Model: p.Name(), Rounds: p.rounds, Rejects: p.rejects, LastErr: p.lastErr}
	if p.Client != nil {
		r.LLM = p.Client.Stats()
	}
	return r
}

// Next 实现 orchestrator.Planner。
func (p *Planner) Next(cards []model.ClusterCard, findings []model.Finding,
	remaining int) []model.Hypothesis {

	p.mu.Lock()
	p.rounds++
	roles := append([]session.Ident(nil), p.roles...)
	p.mu.Unlock()

	// 只取分数最高的若干张，控制上下文与 token
	sel := cards
	if len(sel) > p.MaxCards {
		sel = sel[:p.MaxCards]
	}
	if len(sel) == 0 {
		return nil
	}

	budget := p.MaxHyps
	if remaining > 0 && remaining < budget {
		budget = remaining
	}
	if budget <= 0 {
		return nil
	}

	msgs := BuildMessages(sel, findings, roles, budget)
	schema := BuildSchema(sel, roles, budget)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	text, err := p.Client.Chat(ctx, msgs, schema)
	if err != nil {
		p.mu.Lock()
		p.lastErr = err.Error()
		p.mu.Unlock()
		return nil // 交给 orchestrator 降级
	}

	raw, err := extractJSON(text)
	if err != nil {
		p.fail("提取 JSON 失败: " + err.Error())
		return nil
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		p.fail("解析响应失败: " + err.Error())
		return nil
	}

	// 卡片索引：本地第一道校验要用
	byID := make(map[string]model.ClusterCard, len(sel))
	for _, c := range sel {
		byID[c.ClusterID] = c
	}

	out := make([]model.Hypothesis, 0, len(env.Hypotheses))
	for _, rh := range env.Hypotheses {
		h, why := p.convert(rh, byID, roles)
		if h == nil {
			p.mu.Lock()
			p.rejects++
			p.lastErr = why
			p.mu.Unlock()
			continue
		}
		key := h.ClusterID + "|" + h.VulnClass
		p.mu.Lock()
		if p.proposed[key] {
			p.mu.Unlock()
			continue
		}
		p.proposed[key] = true
		p.mu.Unlock()
		out = append(out, *h)
	}
	return out
}

// convert 把模型的原始条目转成系统假设，并做**规划器级**的硬校验。
//
// 这一层故意比 orchestrator.Validate 更严：能在这里挡掉的错误假设，
// 就不会占用审计日志、不会浪费一个执行槽。
func (p *Planner) convert(rh rawHypothesis, byID map[string]model.ClusterCard,
	roles []session.Ident) (*model.Hypothesis, string) {

	c, ok := byID[rh.ClusterID]
	if !ok {
		return nil, "cluster_id " + rh.ClusterID + " 不在本轮候选集内"
	}
	if rh.Slot == nil {
		return nil, "slot 缺失"
	}
	param := rh.Slot["param"]
	if param == "" {
		return nil, "slot.param 为空"
	}
	// 参数必须真实存在于该簇（模型最容易在这里凭空发明）
	if len(c.Params) > 0 {
		found := false
		for _, q := range c.Params {
			if strings.EqualFold(q, param) {
				param = q
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Sprintf("参数 %s 不属于 cluster %s（可用: %v）",
				param, c.ClusterID, c.Params)
		}
	}

	if rh.VulnClass == "idor" {
		if len(roles) < 2 {
			return nil, "idor 需要至少两个身份，当前只有 " + fmt.Sprint(len(roles)) + " 个"
		}
		if rh.TestPlan.Action != string(model.ActionCrossSession) {
			return nil, "idor 必须使用 cross_session 动作"
		}
	}

	prof, ok := hypothesis.Profiles[rh.TestPlan.Profile]
	if !ok {
		return nil, "画像 " + rh.TestPlan.Profile + " 不存在"
	}
	if prof.VulnClass != rh.VulnClass {
		return nil, fmt.Sprintf("画像 %s 属于 %s，与 vuln_class %s 不匹配",
			prof.Key, prof.VulnClass, rh.VulnClass)
	}

	variant := rh.TestPlan.VariantCount
	if variant < 1 {
		variant = 1
	}
	if variant > 5 {
		variant = 5
	}
	cost := 6
	if rh.CostEstimate != nil && rh.CostEstimate["requests"] > 0 {
		cost = rh.CostEstimate["requests"]
	}

	slot := map[string]string{"param": param, "method": c.Method}
	if rh.VulnClass == "idor" {
		ra, rb := rh.Slot["role_a"], rh.Slot["role_b"]
		if ra == "" || rb == "" || ra == rb {
			// 模型没给对，用身份池的确定性配对兜底
			if a, b, ok := session.Pick(roles); ok {
				ra, rb = a.Role, b.Role
			}
		}
		slot["role_a"], slot["role_b"] = ra, rb
	}

	conf := rh.Confidence
	if conf < 0 {
		conf = 0
	}
	if conf > 1 {
		conf = 1
	}

	return &model.Hypothesis{
		ID:        hypothesis.NewID(),
		ClusterID: rh.ClusterID,
		VulnClass: rh.VulnClass,
		Slot:      slot,
		Claim:     trim(rh.Claim, 240),
		Rationale: trim(rh.Rationale, 500),
		TestPlan: model.TestPlan{
			Action:       model.Action(rh.TestPlan.Action),
			Profile:      rh.TestPlan.Profile,
			VariantCount: variant,
			OOB:          rh.TestPlan.OOB || prof.OOB,
			Risk:         model.RiskL1,
		},
		ExpectedEvidence: trim(rh.ExpectedEvidence, 400),
		Confidence:       conf,
		CostEstimate:     map[string]int{"requests": cost},
		Source:           "llm:" + p.Client.Model(),
	}, ""
}

func (p *Planner) fail(msg string) {
	p.mu.Lock()
	p.lastErr = msg
	p.mu.Unlock()
}

func trim(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n]
}
