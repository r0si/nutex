// Package orchestrator 是引擎的大脑：双循环状态机。
//
// 外循环（战略）：读资产图摘要 → 选下一个攻击面单元 → 产出假设。LLM 在这里，慢、贵。
// 内循环（战术）：执行假设 → 收集证据 → 判定。纯代码，快、确定、可并行。
//
// 两者异步解耦：模型慢不拖慢扫描，扫描跑着的时候模型在想下一批。
package orchestrator

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"nutex/daemon/internal/hypothesis"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/session"
	"nutex/daemon/internal/surface"
	"nutex/daemon/internal/verify"
)

// Phase 状态机阶段。每一步幂等、可暂停、可恢复。
type Phase string

const (
	PhaseInit        Phase = "INIT"
	PhaseScopeLocked Phase = "SCOPE_LOCKED"
	PhaseSurface     Phase = "SURFACE_MAPPED"
	PhaseHypothesis  Phase = "HYPOTHESIZING"
	PhaseTesting     Phase = "TESTING"
	PhaseReported    Phase = "REPORTED"
	PhaseStopped     Phase = "STOPPED"
)

// Planner 假设来源。RulePlanner 是确定性降级路径，LLMPlanner 走模型。
type Planner interface {
	Name() string
	// Next 读卡片 + 已确认结果，产出下一批假设草案（未经校验）。
	Next(cards []model.ClusterCard, findings []model.Finding, remaining int) []model.Hypothesis
}

// RoleAware 可选接口：规划器需要知道有哪些认证身份（越权假设的前提）。
type RoleAware interface {
	SetRoles([]session.Ident)
}

// Recorder 落盘接口。引擎不直接依赖 store 包，换存储后端不用改主循环。
type Recorder interface {
	SaveCluster(*model.Cluster) error
	SaveHypothesis(model.Hypothesis) error
	SaveVerdict(string, model.Verdict) error
	SaveFinding(model.Finding) error
}

// RulePlanner 规则版 Planner（零 token，S0 也能出货）。
type RulePlanner struct {
	MaxHyps int
	seen    map[string]bool
}

// Name 实现 Planner。
func (p *RulePlanner) Name() string { return "rule" }

// Next 实现 Planner。
func (p *RulePlanner) Next(cards []model.ClusterCard, _ []model.Finding, remaining int) []model.Hypothesis {
	if p.seen == nil {
		p.seen = map[string]bool{}
	}
	// 只有卡片不够，需要重建 cluster 视图 —— 由调用方传入完整 cluster
	return nil
}

// Event 推给前端的实时事件（SSE）。
type Event struct {
	TS      time.Time `json:"ts"`
	Kind    string    `json:"kind"` // phase|hypothesis|verdict|finding|blocked|error
	Cluster string    `json:"cluster,omitempty"`
	Message string    `json:"message"`
	Data    any       `json:"data,omitempty"`
}

// EventSink 事件接收器。
type EventSink func(Event)

// Options 编排参数。
type Options struct {
	TopK         int
	MinScore     float64
	MaxHypotheses int
	Workers      int
	PerHypothesisCap int
	// Skip 已测过的 (clusterID|vulnClass)，断点续测时用于跳过。
	Skip map[string]bool
	// FallbackToRules 模型没产出可用假设时，自动降级到规则 Planner。
	// 这是"模型是增强不是依赖"的落地：拔掉 API 系统照样能跑。
	FallbackToRules bool
}

// DefaultOptions 保守默认值。
func DefaultOptions() Options {
	return Options{TopK: 80, MinScore: 0, MaxHypotheses: 80, Workers: 4,
		PerHypothesisCap: 20, FallbackToRules: true}
}

// Orchestrator 编排器。
type Orchestrator struct {
	RQ        *requester.Requester
	Policy    *policy.Engine
	Planner   Planner
	Validator verify.TripleValidator
	Recorder  Recorder
	// Roles 已发现的认证身份。少于两个时不会生成越权假设。
	Roles []session.Ident
	Opts  Options
	Sink  EventSink

	mu       sync.Mutex
	phase    Phase
	findings []model.Finding
	stats    map[string]int
	surf     []*model.Cluster
	fold     surface.FoldStats
	requests int
	probes   int
}

// New 构造编排器。
func New(rq *requester.Requester, pol *policy.Engine, pl Planner, v verify.TripleValidator, opt Options) *Orchestrator {
	if pl == nil {
		pl = &RulePlanner{MaxHyps: opt.MaxHypotheses}
	}
	return &Orchestrator{RQ: rq, Policy: pol, Planner: pl, Validator: v, Opts: opt,
		phase: PhaseInit, stats: map[string]int{}}
}

// Phase 返回当前阶段。
func (o *Orchestrator) Phase() Phase {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.phase
}

// Surface 返回折叠后的攻击面（给前端画图用）。
func (o *Orchestrator) Surface() []model.ClusterCard {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.surf == nil {
		return nil
	}
	return surface.Cards(o.surf)
}

// Requests 已发出的请求数（含采集阶段）。
func (o *Orchestrator) Requests() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.requests
}

// Probes 主动测试阶段发出的请求数（不含采集）。
func (o *Orchestrator) Probes() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.probes
}

// Findings 返回已确认结论。
func (o *Orchestrator) Findings() []model.Finding {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]model.Finding, len(o.findings))
	copy(out, o.findings)
	return out
}

func (o *Orchestrator) setPhase(p Phase, msg string) {
	o.mu.Lock()
	o.phase = p
	o.mu.Unlock()
	o.emit(Event{Kind: "phase", Message: msg, Data: map[string]any{"phase": p}})
}

func (o *Orchestrator) emit(e Event) {
	if e.TS.IsZero() {
		e.TS = time.Now()
	}
	if o.Sink != nil {
		o.Sink(e)
	}
}

// Run 跑完整一轮：折叠 → 假设 → 执行 → 验证 → 报告。
// traffic 是这段时间代理/爬虫捕获的全部流量。
func (o *Orchestrator) Run(traffic []model.Exchange) (*Report, error) {
	o.setPhase(PhaseScopeLocked, "授权范围已锁定")

	// 采集阶段已发出的请求数，用来区分"观测"与"主动测试"
	baselineLen := 0
	if o.RQ != nil {
		baselineLen = len(o.RQ.Exchanges())
	}

	// ── 1. 攻击面折叠
	start := time.Now()
	folded := surface.Fold(traffic, o.Opts.TopK, o.Opts.MinScore)
	folded.Stats.DurationMs = time.Since(start).Milliseconds()
	o.mu.Lock()
	o.surf = folded.Clusters
	o.fold = folded.Stats
	o.mu.Unlock()
	o.setPhase(PhaseSurface, fmt.Sprintf("折叠完成：%d 条流量 → %d 个簇（%.1f×）",
		folded.Stats.RawExchanges, folded.Stats.Selected, folded.Stats.Compression))
	o.emit(Event{Kind: "surface", Message: "攻击面折叠完成", Data: folded.Stats})
	if o.Recorder != nil {
		for _, c := range folded.Clusters {
			_ = o.Recorder.SaveCluster(c)
		}
	}

	if len(folded.Clusters) == 0 {
		o.setPhase(PhaseReported, "无可用攻击面")
		return o.report(folded, nil, nil), nil
	}

	// ── 2. 假设生成 + 硬校验
	o.setPhase(PhaseHypothesis, "生成安全假设")
	known := map[string]bool{}
	byID := map[string]*model.Cluster{}
	for _, c := range folded.Clusters {
		known[c.ID] = true
		byID[c.ID] = c
	}

	var drafts []model.Hypothesis
	maxHyps := o.Opts.MaxHypotheses
	if maxHyps <= 0 {
		maxHyps = 80
	}
	if rp, ok := o.Planner.(*RulePlanner); ok {
		m := rp.MaxHyps
		if m <= 0 {
			m = maxHyps
		}
		drafts = hypothesis.PlanRuleBased(folded.Clusters, o.Roles, m)
	} else {
		if ra, ok := o.Planner.(RoleAware); ok {
			ra.SetRoles(o.Roles)
		}
		cards := surface.Cards(folded.Clusters)
		drafts = o.Planner.Next(cards, o.Findings(), maxHyps)
		if len(drafts) == 0 && o.Opts.FallbackToRules {
			o.emit(Event{Kind: "error",
				Message: "模型未产出可用假设，降级到规则 Planner"})
			drafts = hypothesis.PlanRuleBased(folded.Clusters, o.Roles, maxHyps)
		}
	}

	valid := make([]model.Hypothesis, 0, len(drafts))
	rejected := 0
	skipped := 0
	for _, h := range drafts {
		if err := hypothesis.Validate(h, known, o.Opts.PerHypothesisCap); err != nil {
			rejected++
			o.emit(Event{Kind: "blocked", Cluster: h.ClusterID, Message: err.Error()})
			continue
		}
		if o.Policy != nil {
			if d := o.Policy.CheckHypothesis(h); !d.Allow {
				rejected++
				o.emit(Event{Kind: "blocked", Cluster: h.ClusterID, Message: d.Reason,
					Data: map[string]any{"rule": d.Rule}})
				continue
			}
		}
		// 断点续测：已测过的组合直接跳过，不重复发包
		if o.Opts.Skip[h.ClusterID+"|"+h.VulnClass] {
			skipped++
			continue
		}
		if o.Recorder != nil {
			_ = o.Recorder.SaveHypothesis(h)
		}
		valid = append(valid, h)
	}
	o.mu.Lock()
	o.stats["hypotheses_drafted"] = len(drafts)
	o.stats["hypotheses_valid"] = len(valid)
	o.stats["hypotheses_rejected"] = rejected
	o.stats["hypotheses_skipped_resume"] = skipped
	o.mu.Unlock()
	o.emit(Event{Kind: "hypothesis", Message: fmt.Sprintf("%d 条草案 → %d 条通过校验（续测跳过 %d）",
		len(drafts), len(valid), skipped)})

	// ── 3. 内循环：并发执行 + 验证
	o.setPhase(PhaseTesting, "执行假设")
	exe := &hypothesis.Executor{RQ: o.RQ, Canary: "nutex-canary", Roles: o.Roles}
	results := make([]hypResult, 0, len(valid))
	var wmu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxInt(1, o.Opts.Workers))

	for _, h := range valid {
		h := h
		c := byID[h.ClusterID]
		if c == nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			bundle, err := exe.Run(h, c)
			if err != nil {
				wmu.Lock()
				results = append(results, hypResult{h, model.Verdict{
					Kind: model.VerdictInconclusive, Reason: "执行错误: " + err.Error()}})
				wmu.Unlock()
				return
			}
			v := o.Validator.Judge(h, bundle)
			if o.Recorder != nil {
				_ = o.Recorder.SaveVerdict(h.ID, v)
			}
			wmu.Lock()
			results = append(results, hypResult{h, v})
			wmu.Unlock()
		}()
	}
	wg.Wait()

	// ── 4. 汇总
	sort.Slice(results, func(i, j int) bool { return results[i].h.VulnClass < results[j].h.VulnClass })
	var findings []model.Finding
	verdicts := map[string]int{}
	for _, r := range results {
		verdicts[string(r.v.Kind)]++
		o.emit(Event{Kind: "verdict", Cluster: r.h.ClusterID,
			Message: fmt.Sprintf("%s/%s → %s", r.h.VulnClass, r.h.Slot["param"], r.v.Kind),
			Data: map[string]any{"reason": r.v.Reason, "checks": r.v.Checks}})
		if r.v.OK() {
			f := o.toFinding(r.h, r.v, byID[r.h.ClusterID])
			if o.Recorder != nil {
				_ = o.Recorder.SaveFinding(f)
			}
			findings = append(findings, f)
			o.emit(Event{Kind: "finding", Cluster: r.h.ClusterID,
				Message: f.Title, Data: f})
		}
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].CVSS > findings[j].CVSS })
	o.mu.Lock()
	o.findings = findings
	for k, v := range verdicts {
		o.stats["verdict_"+k] = v
	}
	if o.RQ != nil {
		total := len(o.RQ.Exchanges())
		o.requests = total
		o.probes = total - baselineLen
		if o.probes < 0 {
			o.probes = 0
		}
	}
	o.mu.Unlock()

	o.setPhase(PhaseReported, fmt.Sprintf("完成：确认 %d 个问题", len(findings)))
	return o.report(folded, valid, resultsToVerdicts(results)), nil
}

func (o *Orchestrator) toFinding(h model.Hypothesis, v model.Verdict, c *model.Cluster) model.Finding {
	sev, cvss := severityOf(h.VulnClass, h.Confidence)
	f := model.Finding{
		ID:           fmt.Sprintf("f_%s", h.ID[2:]),
		HypothesisID: h.ID,
		ClusterID:    h.ClusterID,
		Title:        h.Claim,
		VulnClass:    h.VulnClass,
		Severity:     sev,
		CVSS:         cvss,
		Confidence:   h.Confidence,
		Param:        h.Slot["param"],
		Triage:       "untriaged",
		TS:           time.Now(),
	}
	if v.Bundle != nil {
		f.Evidence = *v.Bundle
		f.URL = v.Bundle.Signal.Req.URL
		f.ReplayRequest = []model.Request{v.Bundle.Baseline.Req, v.Bundle.Signal.Req}
		if v.Bundle.Benign != nil {
			f.ReplayRequest = append(f.ReplayRequest, v.Bundle.Benign.Req)
		}
		// 记录三份证据的存储行号：界面点一下就跳到原始报文
		f.EvidenceSeq = map[string]int64{}
		if s := v.Bundle.Baseline.Seq; s > 0 {
			f.EvidenceSeq["baseline"] = s
		}
		if s := v.Bundle.Signal.Seq; s > 0 {
			f.EvidenceSeq["signal"] = s
		}
		if v.Bundle.Benign != nil {
			if s := v.Bundle.Benign.Seq; s > 0 {
				f.EvidenceSeq["benign"] = s
			}
		}
	}
	if c != nil && f.URL == "" {
		f.URL = c.URLTemplate
	}
	return f
}

// severityOf 严重性映射。生产实现应走 CVSS v3.1 向量计算。
func severityOf(vc string, conf float64) (string, float64) {
	table := map[string]struct {
		sev  string
		cvss float64
	}{
		"sqli":           {"critical", 9.1},
		"cmd_injection":  {"critical", 9.8},
		"deserialization": {"critical", 9.8},
		"ssrf":           {"high", 8.2},
		"path_traversal": {"high", 7.5},
		"ssti":           {"high", 8.8},
		"auth_bypass":    {"critical", 9.1},
		"idor":           {"high", 7.1},
		"xss":            {"medium", 6.1},
		"open_redirect":  {"low", 3.1},
		"info_leak":      {"medium", 5.3},
	}
	t, ok := table[vc]
	if !ok {
		return "medium", 5.0
	}
	cv := t.cvss
	if conf < 0.7 {
		cv = cv * 0.9
	}
	return t.sev, cv
}

// Report 一次运行的完整交付物。
type Report struct {
	Phase      Phase             `json:"phase"`
	StartedAt  time.Time         `json:"started_at"`
	FinishedAt time.Time         `json:"finished_at"`
	Fold       surface.FoldStats `json:"fold"`
	Stats      map[string]int    `json:"stats"`
	Findings   []model.Finding   `json:"findings"`
	Verdicts   map[string]int    `json:"verdicts"`
	Requests   int               `json:"requests"`
	Probes     int               `json:"probes"`
	Audit      any               `json:"audit,omitempty"`
	Store      any               `json:"store,omitempty"`
	// Recon 采集质量（爬虫阶段）。有 WAF 时这里是唯一的诚实记录。
	Recon any `json:"recon,omitempty"`
	// Planner 规划器统计（模型调用次数、token、拒绝原因）。规则模式为空。
	Planner any `json:"planner,omitempty"`
}

func (o *Orchestrator) report(f surface.FoldResult, _ []model.Hypothesis, verdicts map[string]int) *Report {
	o.mu.Lock()
	defer o.mu.Unlock()
	if verdicts == nil {
		verdicts = map[string]int{}
	}
	r := &Report{
		Phase:     o.phase,
		StartedAt: time.Now(),
		Fold:      f.Stats,
		Stats:     o.stats,
		Findings:  o.findings,
		Verdicts:  verdicts,
		Requests:  o.requests,
		Probes:    o.probes,
	}
	if o.RQ != nil {
		r.Requests = len(o.RQ.Exchanges())
	}
	return r
}

func resultsToVerdicts(rs []hypResult) map[string]int {
	out := map[string]int{}
	for _, r := range rs {
		out[string(r.v.Kind)]++
	}
	return out
}

// hypResult 内循环的一条产出。
type hypResult struct {
	h model.Hypothesis
	v model.Verdict
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
