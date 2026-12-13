// Package autopilot 实现自主渗透循环。
//
// 和 orchestrator 的区别：orchestrator 是"一次扫描"（折叠 → 假设 → 执行 → 报告），
// autopilot 是"反复决策"——每轮把上一轮学到的东西喂回去，直到没有新线索或预算耗尽。
//
// 自主性的关键不在"让模型随便发挥"，而在三件事：
//
//	① 记忆      记住什么试过、为什么失败、哪些信号是噪声
//	② 反馈      本轮结果改变下一轮的候选集与优先级
//	③ 自终止    由确定性代码判定"该停了"，不交给模型
//
// 模型的角色始终未变：在本轮候选里选路。它无权扩大范围、无权跳过验证。
package autopilot

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"nutex/daemon/internal/hypothesis"
	"nutex/daemon/internal/logic"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/session"
	"nutex/daemon/internal/surface"
	"nutex/daemon/internal/verify"
)

// ─────────────────────────────────────────── 记忆

// Exclusion 一条"不用再试"的记录。
type Exclusion struct {
	Cluster string    `json:"cluster"`
	Vuln    string    `json:"vuln"`
	Reason  string    `json:"reason"`
	Kind    string    `json:"kind"` // negative（真没有）| unstable（响应抖动，不算排除）
	TS      time.Time `json:"ts"`
}

// RoundLog 一轮的完整记录。这份数据要进报告——它是"自主决策"的审计。
type RoundLog struct {
	Index      int           `json:"round"`
	StartedAt  time.Time     `json:"started_at"`
	DurationMs int64         `json:"duration_ms"`
	Intent     string        `json:"intent,omitempty"` // 模型自述的本轮意图
	Planner    string        `json:"planner"`
	Planned    int           `json:"planned"`
	Valid      int           `json:"valid"`
	Skipped    int           `json:"skipped"`
	Rejected   int           `json:"rejected"`
	Passed     int           `json:"passed"`
	Failed     int           `json:"failed"`
	Inconcl    int           `json:"inconclusive"`
	NewFindings int          `json:"new_findings"`
	Requests   int           `json:"requests"`
	StopReason string        `json:"stop_reason,omitempty"`
}

// Memory 跨轮状态。
type Memory struct {
	mu        sync.Mutex
	Confirmed map[string]model.Finding // key: cluster|vuln
	Excluded  map[string]Exclusion     // key: cluster|vuln，negative 才参与候选过滤
	Attempts  map[string]int           // key: cluster|vuln
	Unstable  map[string]int           // key: cluster|vuln，不可复现的次数
	Rounds    []RoundLog
}

// NewMemory 空记忆。
func NewMemory() *Memory {
	return &Memory{
		Confirmed: map[string]model.Finding{},
		Excluded:  map[string]Exclusion{},
		Attempts:  map[string]int{},
		Unstable:  map[string]int{},
	}
}

func key(cluster, vuln string) string { return cluster + "|" + vuln }

// memKey 记忆键。逻辑漏洞要带上参数名 —— 同一簇上的"重复创建"和"price 篡改"
// 是两条独立假设，用 cluster+vuln 会互相顶掉。
func memKey(cluster, vuln, param string) string {
	if vuln == "logic_flaw" && param != "" && param != "flow" {
		return key(cluster, vuln) + "|" + strings.ToLower(param)
	}
	return key(cluster, vuln)
}

// ConfirmWithKey 用显式键记确认。
func (m *Memory) ConfirmWithKey(f model.Finding, k string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Confirmed[k] = f
}

// RejectKey 用显式键记排除。
func (m *Memory) RejectKey(k, cluster, vuln, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Excluded[k] = Exclusion{Cluster: cluster, Vuln: vuln, Reason: reason,
		Kind: "negative", TS: time.Now()}
}

// MarkUnstableKey 用显式键记抖动。
func (m *Memory) MarkUnstableKey(k, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Unstable[k]++
	m.Excluded[k] = Exclusion{Reason: reason, Kind: "unstable", TS: time.Now()}
}

// Reject 记一次"确实没有"（因果不成立）。
func (m *Memory) Reject(cluster, vuln, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := key(cluster, vuln)
	m.Excluded[k] = Exclusion{Cluster: cluster, Vuln: vuln, Reason: reason,
		Kind: "negative", TS: time.Now()}
}

// MarkUnstable 记一次"响应抖动，说不清"。不排除，但记账。
// 反复抖动的簇会被降权 —— 不能因为每次结果都不一样就永久拉黑，
// 但也不能一直往里扔请求。
func (m *Memory) MarkUnstable(cluster, vuln, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := key(cluster, vuln)
	m.Unstable[k]++
	m.Excluded[k] = Exclusion{Cluster: cluster, Vuln: vuln, Reason: reason,
		Kind: "unstable", TS: time.Now()}
}

// Confirm 记一条结论。
func (m *Memory) Confirm(f model.Finding) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Confirmed[key(f.ClusterID, f.VulnClass)] = f
}

// Tried 该组合试过没有。
func (m *Memory) Tried(cluster, vuln string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.Excluded[key(cluster, vuln)]; ok {
		return true
	}
	_, ok := m.Confirmed[key(cluster, vuln)]
	return ok
}

// Attempt 尝试次数 +1。
func (m *Memory) Attempt(cluster, vuln string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := key(cluster, vuln)
	m.Attempts[k]++
	return m.Attempts[k]
}

// IsUnstable 是否被标记为不稳定。
func (m *Memory) IsUnstable(cluster, vuln string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.Unstable[key(cluster, vuln)] > 0
}

// Snapshot 一份只读快照（给 Planner 和界面）。
type Snapshot struct {
	ConfirmedCount int           `json:"confirmed"`
	ExcludedCount  int           `json:"excluded"`
	UnstableCount  int           `json:"unstable"`
	Attempts       int           `json:"attempts"`
	Rounds         []RoundLog    `json:"rounds"`
	Excluded       []Exclusion   `json:"excluded_list,omitempty"`
	Findings       []model.Finding `json:"-"`
}

// Snapshot 导出。
func (m *Memory) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := Snapshot{
		ConfirmedCount: len(m.Confirmed),
		ExcludedCount:  0,
		UnstableCount:  len(m.Unstable),
		Rounds:         append([]RoundLog(nil), m.Rounds...),
	}
	for _, e := range m.Excluded {
		if e.Kind == "negative" {
			s.ExcludedCount++
			s.Excluded = append(s.Excluded, e)
		}
	}
	sort.Slice(s.Excluded, func(i, j int) bool { return s.Excluded[i].TS.After(s.Excluded[j].TS) })
	for k := range m.Attempts {
		s.Attempts += m.Attempts[k]
	}
	for _, f := range m.Confirmed {
		s.Findings = append(s.Findings, f)
	}
	return s
}

// AddRound 追加一轮记录。
func (m *Memory) AddRound(r RoundLog) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Rounds = append(m.Rounds, r)
}

// ─────────────────────────────────────────── 规划器接口

// PlanInput 每轮交给规划器的上下文。
type PlanInput struct {
	Round      int
	MaxRounds  int
	Cards      []model.ClusterCard
	Confirmed  []model.Finding
	Excluded   []Exclusion
	LastRound  *RoundLog
	Remaining  int
	Roles      []session.Ident
}

// Planner 产出本轮假设。第二个返回值是"本轮意图"（模型自述，用于审计和界面）。
type Planner interface {
	Name() string
	Plan(in PlanInput) ([]model.Hypothesis, string)
}

// RulePlanner 规则规划器也能多轮：靠 Memory 去重，而不是靠模型。
type RulePlanner struct{}

// Name 实现 Planner。
func (RulePlanner) Name() string { return "rule" }

// Plan 实现 Planner。规则模式没有"意图"，只报本轮候选数。
func (RulePlanner) Plan(in PlanInput) ([]model.Hypothesis, string) {
	return nil, "" // 由 autopilot 回退到 hypothesis.PlanRuleBased
}

// Recorder 落盘接口。
type Recorder interface {
	SaveCluster(*model.Cluster) error
	SaveHypothesis(model.Hypothesis) error
	SaveVerdict(string, model.Verdict) error
	SaveFinding(model.Finding) error
}

// Event 推给前端。
type Event struct {
	TS      time.Time `json:"ts"`
	Kind    string    `json:"kind"`
	Cluster string    `json:"cluster,omitempty"`
	Message string    `json:"message"`
	Data    any       `json:"data,omitempty"`
}

// EventSink 事件接收器。
type EventSink func(Event)

// ─────────────────────────────────────────── 选项

// Opts 自主循环参数。
type Opts struct {
	MaxRounds       int           // 最多几轮
	PerRound        int           // 每轮最多几条假设
	Workers         int           // 内循环并发
	MaxRequests     int           // 总请求预算
	MaxSeconds      time.Duration // 总时长预算
	IdleRounds      int           // 连续多少轮无新增就停
	RepeatLimit     int           // 同簇同漏洞最多尝试几次
	TopK            int           // 折叠后保留多少簇
	PerHypothesisCap int          // 单假设请求上限
}

// Defaults 保守默认值。
func Defaults() Opts {
	return Opts{
		MaxRounds: 6, PerRound: 8, Workers: 4,
		MaxRequests: 20000, MaxSeconds: time.Hour,
		IdleRounds: 2, RepeatLimit: 2, TopK: 80, PerHypothesisCap: 20,
	}
}

// ─────────────────────────────────────────── 主循环

// Autopilot 自主控制器。
type Autopilot struct {
	RQ        *requester.Requester
	Policy    *policy.Engine
	Planner   Planner
	Validator verify.TripleValidator
	Recorder  Recorder
	// Store 记忆持久化目标（Workspace 的 kv 表）。为 nil 则不落盘。
	Store     KVSink
	// OOBBase 带外回调根地址。为空则 SSRF/盲注只能标 INCONCLUSIVE。
	OOBBase   string
	Opts      Opts
	Sink      EventSink
	Roles     []session.Ident

	mem       *Memory
	clusters  []*model.Cluster
	findings  []model.Finding
	foldStats surface.FoldStats
	traffic   []model.Exchange
	requests  int
	probes    int

	mu         sync.Mutex
	stop       string
	startedAt  time.Time
	tamperSeen map[string]bool
}

// Memory 返回当前记忆（只读用途）。
func (a *Autopilot) Memory() *Memory { return a.mem }

// Surface 折叠后的攻击面。
func (a *Autopilot) Surface() []model.ClusterCard {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.clusters == nil {
		return nil
	}
	return surface.Cards(a.clusters)
}

// Findings 已确认结论（按 CVSS 降序）。
func (a *Autopilot) Findings() []model.Finding {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]model.Finding, len(a.findings))
	copy(out, a.findings)
	return out
}

// Requests 已发出的请求总数。
func (a *Autopilot) Requests() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.requests
}

// Probes 主动探测请求数（不含采集）。
func (a *Autopilot) Probes() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.probes
}

// FoldStats 折叠统计。
func (a *Autopilot) FoldStats() surface.FoldStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.foldStats
}

// StopReason 停机原因。
func (a *Autopilot) StopReason() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stop
}

// RestoreConfirmedFrom 从历史结论恢复"已确认"，返回新增条数。
func (a *Autopilot) RestoreConfirmedFrom(findings []model.Finding) int {
	if a.mem == nil {
		a.mem = NewMemory()
	}
	return a.mem.RestoreConfirmed(findings)
}

// SeedTested 预填充"已测过"的组合，供断点续测使用。
// 这些组合不会再进候选 —— 续测的硬指标是"0 新请求"。
func (a *Autopilot) SeedTested(sigs map[string]bool) {
	if a.mem == nil {
		a.mem = NewMemory()
	}
	for k := range sigs {
		parts := strings.SplitN(k, "|", 2)
		if len(parts) != 2 {
			continue
		}
		a.mem.Excluded[k] = Exclusion{Cluster: parts[0], Vuln: parts[1],
			Kind: "negative", Reason: "已测（续测）", TS: time.Now()}
	}
}

// Report 自主循环的完整产出。
type Report struct {
	Rounds       []RoundLog         `json:"rounds"`
	StopReason   string             `json:"stop_reason"`
	Fold         surface.FoldStats  `json:"fold"`
	Findings     []model.Finding    `json:"findings"`
	Memory       Snapshot           `json:"memory"`
	Requests     int                `json:"requests"`
	Probes       int                `json:"probes"`
	Planner      string             `json:"planner"`
	ElapsedMs    int64              `json:"elapsed_ms"`
}

// Run 跑完整自主循环。
func (a *Autopilot) Run(ctx context.Context, traffic []model.Exchange) (*Report, error) {
	if a.Opts.MaxRounds <= 0 {
		a.Opts = Defaults()
	}
	if a.mem == nil {
		a.mem = NewMemory()
	}
	// 恢复上一次运行学到的东西：排除项、抖动记录、尝试次数、轮次历史
	restored := a.mem.LoadFrom(a.Store)
	a.mu.Lock()
	a.traffic = traffic
	a.startedAt = time.Now()
	baseReq := a.RQ.RequestCount()
	a.mu.Unlock()

	// 折叠只做一次：它是确定的，每轮重算没有意义
	folded := surface.Fold(traffic, a.Opts.TopK, 0)
	a.mu.Lock()
	a.clusters = folded.Clusters
	a.foldStats = folded.Stats
	a.mu.Unlock()
	a.emit(Event{Kind: "phase", Message: fmt.Sprintf(
		"折叠完成：%d 条流量 → %d 个簇（%.1f×）",
		folded.Stats.RawExchanges, folded.Stats.Selected, folded.Stats.Compression)})

	if len(folded.Clusters) == 0 {
		a.mu.Lock()
		a.stop = "没有可用攻击面"
		a.mu.Unlock()
		return a.report(), nil
	}

	idle := 0
	startRound := a.mem.NextRoundIndex()
	endRound := startRound + a.Opts.MaxRounds - 1
	if restored {
		a.emit(Event{Kind: "phase", Message: fmt.Sprintf(
			"恢复历史记忆：接着第 %d 轮继续", startRound)})
	}
	for round := startRound; round <= endRound; round++ {
		if err := ctx.Err(); err != nil {
			a.setStop("被中断")
			break
		}
		if why := a.budgetExceeded(); why != "" {
			a.setStop(why)
			break
		}

		log := a.runRound(ctx, round)
		a.mem.AddRound(log)
		if err := a.mem.SaveTo(a.Store); err != nil {
			a.emit(Event{Kind: "error", Message: "记忆落盘失败: " + err.Error()})
		}

		if log.NewFindings > 0 {
			idle = 0
		} else {
			idle++
		}

		a.emit(Event{Kind: "phase", Message: fmt.Sprintf(
			"第 %d 轮：计划 %d / 执行 %d / 新增 %d（累计 %d）",
			round, log.Planned, log.Valid, log.NewFindings, len(a.Findings()))})

		if idle >= a.Opts.IdleRounds {
			a.setStop(fmt.Sprintf("连续 %d 轮无新增结论", idle))
			break
		}
		if log.Valid == 0 && log.Planned == 0 {
			a.setStop("本轮没有可用候选（攻击面已测尽）")
			break
		}
	}
	if a.StopReason() == "" {
		a.setStop(fmt.Sprintf("达到本轮上限（%d 轮）", a.Opts.MaxRounds))
	}

	_ = a.mem.SaveTo(a.Store)
	a.mu.Lock()
	a.requests = a.RQ.RequestCount()
	a.probes = a.requests - baseReq
	a.mu.Unlock()

	rep := a.report()
	a.emit(Event{Kind: "phase", Message: fmt.Sprintf(
		"自主循环结束：%s，共确认 %d 个问题", rep.StopReason, len(rep.Findings))})
	return rep, nil
}

// runRound 一轮：选候选 → 规划 → 校验 → 执行 → 验证 → 更新记忆。
func (a *Autopilot) runRound(ctx context.Context, index int) RoundLog {
	start := time.Now()
	log := RoundLog{Index: index, StartedAt: start}
	if a.Planner == nil {
		a.Planner = RulePlanner{}
	}
	log.Planner = a.Planner.Name()

	// ── 候选：未测过的簇（按分数降序，folded 已经排好）
	cards := a.candidates()
	if len(cards) == 0 {
		log.StopReason = "没有未测的簇"
		log.DurationMs = time.Since(start).Milliseconds()
		return log
	}

	// ── 规划
	var last *RoundLog
	if n := len(a.mem.Rounds); n > 0 {
		last = &a.mem.Rounds[n-1]
	}
	in := PlanInput{
		Round: index, MaxRounds: a.Opts.MaxRounds,
		Cards: cards, Confirmed: a.Findings(), Excluded: a.mem.Snapshot().Excluded,
		LastRound: last, Remaining: a.Remaining(), Roles: a.Roles,
	}
	a.emit(Event{Kind: "reasoning", Message: fmt.Sprintf(
		"第 %d 轮开始推理：候选 %d 个，剩余请求预算 %d，规划器=%s",
		index, len(cards), a.Remaining(), a.Planner.Name()),
		Data: map[string]any{"round": index, "candidates": len(cards), "remaining": a.Remaining(), "planner": a.Planner.Name()}})
	drafts, intent := a.Planner.Plan(in)
	a.emit(Event{Kind: "reasoning", Message: fmt.Sprintf(
		"规划完成：生成 %d 条假设%s", len(drafts), func() string { if intent != "" { return "；意图：" + intent }; return "" }()),
		Data: map[string]any{"round": index, "intent": intent, "draft_count": len(drafts)}})
	// 逻辑漏洞不从攻击面簇来，从业务流程来。
	// 必须排在前面：每轮假设数有上限，被模型的一堆 SQLi/XSS 挤到队尾就永远不会执行
	// （实测踩过：连续两轮都没跑出参数篡改）。
	drafts = append(a.logicHypotheses(), drafts...)
	if len(drafts) == 0 {
		// 规则 Planner 走先验表
		drafts = planRuleBased(a.clusters, a.mem, a.Roles, a.Opts.PerRound*3)
	}
	log.Planned = len(drafts)
	log.Intent = intent

	if log.Planned > 0 {
		a.emit(Event{Kind: "hypothesis", Message: fmt.Sprintf(
			"第 %d 轮规划 %d 条假设%s", index, log.Planned,
			func() string { if intent != "" { return "：" + intent }; return "" }())})
	}

	// ── 校验 + 记忆过滤 + 策略裁决
	known := map[string]bool{}
	byID := map[string]*model.Cluster{}
	for _, c := range a.clusters {
		known[c.ID] = true
		byID[c.ID] = c
	}
	valid := make([]model.Hypothesis, 0, log.Planned)
	// 轮内也要守预算：一条假设平均 5 个请求（差分 3+2，跨会话 3+1）。
	// 只在轮与轮之间检查是不够的 —— 单轮 6 条 × 5 = 30 个请求能一次把预算打穿。
	const reqPerHypothesis = 5
	slots := a.Remaining() / reqPerHypothesis
	if slots < 1 {
		slots = 1 // 至少给一条，否则预算永远推不动进度
	}
	for _, h := range drafts {
		if !known[h.ClusterID] {
			log.Rejected++
			continue
		}
		if a.mem.Tried(h.ClusterID, h.VulnClass) {
			log.Skipped++
			continue
		}
		if a.mem.Attempt(h.ClusterID, h.VulnClass) > a.Opts.RepeatLimit {
			log.Skipped++
			continue
		}
		if err := validateHypothesis(h, known, a.Opts.PerHypothesisCap); err != nil {
			log.Rejected++
			a.emit(Event{Kind: "blocked", Cluster: h.ClusterID, Message: err.Error()})
			continue
		}
		if a.Policy != nil {
			if d := a.Policy.CheckHypothesis(h); !d.Allow {
				log.Rejected++
				a.emit(Event{Kind: "blocked", Cluster: h.ClusterID, Message: d.Reason})
				continue
			}
		}
		if a.Recorder != nil {
			_ = a.Recorder.SaveHypothesis(h)
		}
		valid = append(valid, h)
		a.emit(Event{Kind: "reasoning", Cluster: h.ClusterID,
			Message: fmt.Sprintf("接受假设：%s/%s，画像=%s，风险=%s",
				h.VulnClass, h.Slot["param"], h.TestPlan.Profile, h.TestPlan.Risk),
			Data: map[string]any{"stage": "accepted", "hypothesis": h,
				"expected_evidence": h.ExpectedEvidence}})
		if len(valid) >= a.Opts.PerRound || len(valid) >= slots {
			break
		}
	}
	log.Valid = len(valid)

	// ── 执行 + 验证
	type res struct {
		h model.Hypothesis
		v model.Verdict
	}
	// OOB 服务器连接与统计
	results := make([]res, 0, len(valid))
	var wmu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxInt(1, a.Opts.Workers))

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

			bundle, err := runHypothesis(a.RQ, h, c, a.Roles, a.OOBBase)
			if err != nil {
				wmu.Lock()
				results = append(results, res{h, model.Verdict{
					Kind: model.VerdictInconclusive, Reason: "执行错误: " + err.Error()}})
				wmu.Unlock()
				return
			}
			v := a.Validator.Judge(h, bundle)
			if a.Recorder != nil {
				_ = a.Recorder.SaveVerdict(h.ID, v)
			}
			wmu.Lock()
			results = append(results, res{h, v})
			wmu.Unlock()
		}()
	}
	wg.Wait()

	// ── 更新记忆
	newFindings := 0
	for _, r := range results {
		a.emit(Event{Kind: "verdict", Cluster: r.h.ClusterID,
			Message: fmt.Sprintf("%s/%s → %s：%s", r.h.VulnClass, r.h.Slot["param"], r.v.Kind, r.v.Reason),
			Data: map[string]any{"stage": "verdict", "hypothesis": r.h,
				"reason": r.v.Reason, "checks": r.v.Checks}})

		switch r.v.Kind {
		case model.VerdictPass:
			log.Passed++
			f := toFinding(r.h, r.v, byID[r.h.ClusterID])
			// 逻辑漏洞按"簇+漏洞类+参数"记账：同一簇上重复创建和参数篡改是两件事
			a.mem.ConfirmWithKey(f, memKey(f.ClusterID, f.VulnClass, r.h.Slot["param"]))
			a.mu.Lock()
			a.findings = append(a.findings, f)
			a.mu.Unlock()
			if a.Recorder != nil {
				_ = a.Recorder.SaveFinding(f)
			}
			newFindings++
			a.emit(Event{Kind: "finding", Cluster: r.h.ClusterID, Message: f.Title, Data: f})

		case model.VerdictFail:
			log.Failed++
			mk := memKey(r.h.ClusterID, r.h.VulnClass, r.h.Slot["param"])
			if isUnstableFail(r.v) {
				a.mem.MarkUnstableKey(mk, r.v.Reason)
			} else {
				a.mem.RejectKey(mk, r.h.ClusterID, r.h.VulnClass, r.v.Reason)
			}

		default:
			log.Inconcl++
			a.mem.MarkUnstable(r.h.ClusterID, r.h.VulnClass, r.v.Reason)
		}
	}

	// 结论按 CVSS 重新排序
	a.mu.Lock()
	sort.Slice(a.findings, func(i, j int) bool {
		return a.findings[i].CVSS > a.findings[j].CVSS
	})
	a.mu.Unlock()

	log.NewFindings = newFindings
	log.DurationMs = time.Since(start).Milliseconds()
	return log
}

// logicHypotheses 从业务流程里生成逻辑漏洞假设。
//
// 这类问题扫描器完全打不了：它的判据不是响应格式，而是"同一个创建接口
// 被调用两次之后，是不是真的只产生了一个资源"。
func (a *Autopilot) logicHypotheses() []model.Hypothesis {
	a.mu.Lock()
	traffic := a.traffic
	clusters := a.clusters
	a.mu.Unlock()
	if len(traffic) == 0 || len(clusters) == 0 {
		return nil
	}
	byTmpl := map[string]*model.Cluster{}
	for _, c := range clusters {
		byTmpl[c.URLTemplate] = c
	}

	flows := logic.Extract(traffic)
	var out []model.Hypothesis

	// ① 重复创建（idempotency）
	for _, inv := range logic.Candidates(flows) {
		st := inv.Steps[0]
		tmpl, _ := surface.NormalizeURL(st.URL)
		c := byTmpl[tmpl]
		if c == nil {
			continue
		}
		if a.mem.Tried(c.ID, "logic_flaw") {
			continue
		}
		out = append(out, model.Hypothesis{
			ID:        hypothesis.NewID(),
			ClusterID: c.ID,
			VulnClass: "logic_flaw",
			Slot:      map[string]string{"param": "flow", "method": st.Method},
			Claim: fmt.Sprintf("%s %s 重复提交可能产生重复资源",
				st.Method, st.URL),
			Rationale: fmt.Sprintf("该请求是业务流程里的 %s 动作，响应含资源 ID；"+
				"创建接口重复调用应只产生一个资源", st.Action),
			TestPlan: model.TestPlan{
				Action: model.ActionFlowInvariant, Profile: inv.Profile,
				VariantCount: 2, Risk: model.RiskL1,
			},
			ExpectedEvidence: "第二次调用返回了与第一次不同的资源 ID",
			Confidence:       0.5,
			CostEstimate:     map[string]int{"requests": 3},
			Source:           "logic",
		})
	}

	// ② 参数篡改（金额/数量改成非法值）
	for _, tp := range logic.TamperCandidates(flows) {
		tmpl, _ := surface.NormalizeURL(tp.Step.URL)
		c := byTmpl[tmpl]
		if c == nil {
			continue
		}
		// 去重键必须带参数名：重复创建和参数篡改同属 logic_flaw 同一簇，
		// 用 cluster+vuln 会互相顶掉（实测踩过）。
		key := c.ID + "|logic_flaw|" + strings.ToLower(tp.Param)
		if a.proposedTamper(key) {
			continue
		}
		out = append(out, model.Hypothesis{
			ID:        hypothesis.NewID(),
			ClusterID: c.ID,
			VulnClass: "logic_flaw",
			Slot: map[string]string{"param": tp.Param, "value_hint": tp.Kind,
				"method": tp.Step.Method},
			Claim: fmt.Sprintf("%s 的 %s 参数（%s）可能缺少服务端校验",
				stripQueryShort(tp.Step.URL), tp.Param, tp.Kind),
			Rationale: fmt.Sprintf("原值 %s；%s类参数取负后若被服务端接受并回显，即为金额/数量可篡改",
				tp.Orig, tp.Kind),
			TestPlan: model.TestPlan{
				Action: model.ActionFlowInvariant, Profile: tp.Profile,
				VariantCount: 3, Risk: model.RiskL1,
			},
			ExpectedEvidence: "篡改后的负值出现在响应里，且对照组（合法值）不出现",
			Confidence:       0.55,
			CostEstimate:     map[string]int{"requests": 3},
			Source:           "logic",
		})
	}
	return out
}

// proposedTamper 同名参数只提一次。
func (a *Autopilot) proposedTamper(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tamperSeen == nil {
		a.tamperSeen = map[string]bool{}
	}
	if a.tamperSeen[key] {
		return true
	}
	a.tamperSeen[key] = true
	return false
}

func stripQueryShort(raw string) string {
	if i := strings.IndexByte(raw, '?'); i > 0 {
		return raw[:i]
	}
	return raw
}

// candidates 未被记忆覆盖的簇，按分数降序。
func (a *Autopilot) candidates() []model.ClusterCard {
	a.mu.Lock()
	clusters := a.clusters
	a.mu.Unlock()

	out := make([]model.ClusterCard, 0, len(clusters))
	for _, c := range clusters {
		// 一个簇只要还有参数没被完整排除，就仍值得进候选
		covered := true
		for _, p := range a.vulnsFor(c) {
			if !a.mem.Tried(c.ID, p) {
				covered = false
				break
			}
		}
		if !covered {
			out = append(out, toCard(c))
		}
	}
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

// vulnsFor 该簇可能适用的漏洞类（用于判断"是否测尽"）。
func (a *Autopilot) vulnsFor(c *model.Cluster) []string {
	if len(c.Params) == 0 {
		return []string{"xss"}
	}
	var vs []string
	for _, p := range c.Params {
		vs = append(vs, vulnHints(p)...)
	}
	if len(a.Roles) >= 2 && hasResourceParam(c.Params) {
		vs = append(vs, "idor")
	}
	if len(vs) == 0 {
		vs = []string{"xss"}
	}
	return dedupe(vs)
}

// budgetExceeded 预算/时长超限。
func (a *Autopilot) budgetExceeded() string {
	if a.Opts.MaxRequests > 0 {
		left := a.Remaining()
		if left < 5 {
			return fmt.Sprintf("请求预算不足（剩余 %d，单条假设至少需要 5 个请求）", left)
		}
	}
	if a.Opts.MaxSeconds > 0 && time.Since(a.startedAt) > a.Opts.MaxSeconds {
		return fmt.Sprintf("时长预算耗尽（%s）", a.Opts.MaxSeconds)
	}
	if err := a.RQ.Breaker.Guard(); err != nil {
		return "熔断触发：" + err.Error()
	}
	return ""
}

// Remaining 剩余请求预算。
func (a *Autopilot) Remaining() int {
	if a.Opts.MaxRequests <= 0 {
		return 1 << 30
	}
	return maxInt(0, a.Opts.MaxRequests-a.RQ.RequestCount())
}

func (a *Autopilot) setStop(why string) {
	a.mu.Lock()
	a.stop = why
	a.mu.Unlock()
}

func (a *Autopilot) emit(e Event) {
	if e.TS.IsZero() {
		e.TS = time.Now()
	}
	if a.Sink != nil {
		a.Sink(e)
	}
}

func (a *Autopilot) report() *Report {
	a.mu.Lock()
	defer a.mu.Unlock()
	return &Report{
		Rounds:     a.mem.Snapshot().Rounds,
		StopReason: a.stop,
		Fold:       a.foldStats,
		Findings:   append([]model.Finding(nil), a.findings...),
		Memory:     a.mem.Snapshot(),
		Requests:   a.RQ.RequestCount(),
		Probes:     a.probes,
		Planner:    a.plannerName(),
		ElapsedMs:  time.Since(a.startedAt).Milliseconds(),
	}
}

func (a *Autopilot) plannerName() string {
	if a.Planner == nil {
		return "rule"
	}
	return a.Planner.Name()
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
