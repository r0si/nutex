package engine

import (
	"context"
	"fmt"
		"sort"
	"strings"
	"sync"
	"time"

	"nutex/daemon/internal/agent"
	"nutex/daemon/internal/graph"
	"nutex/daemon/internal/llm"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/orchestrator"
	"nutex/daemon/internal/skill"
	"nutex/daemon/internal/surface"
	"nutex/daemon/internal/tool"
)

// 并行的默认参数。
const (
	defaultAgentWorkers = 3
	minCardsForParallel = 9 // 端点太少时并行反而更慢（上下文开销）
)

// shardCards 把端点均匀分成 n 片。
//
// 按风险分交替分配而不是连续切分 —— 否则高分端点全落在第一个 worker，
// 其余 worker 拿到的都是低价值的，整体效果不如串行。
func shardCards(cards []model.ClusterCard, n int) [][]model.ClusterCard {
	if n <= 1 || len(cards) == 0 {
		return [][]model.ClusterCard{cards}
	}
	out := make([][]model.ClusterCard, n)
	for i, c := range cards {
		out[i%n] = append(out[i%n], c)
	}
	// 丢掉空片
	var keep [][]model.ClusterCard
	for _, s := range out {
		if len(s) > 0 {
			keep = append(keep, s)
		}
	}
	return keep
}

// runAgenticParallel 多 worker 并行的自主执行。
//
// 为什么值得并行：单 agent 每步等 LLM 3-5 秒，24 步就是两分钟，
// 而中间大部分时间在等模型返回，不是在发请求。
// 三个 worker 各自负责一批端点，墙钟时间接近 ÷3。
//
// 共享的东西：Requester（自带限速与熔断）、图（有锁）、数据库、OOB。
// 每个 worker 有独立的对话上下文和端点分片 —— 互不干扰。
func (e *Engine) runAgenticParallel(ctx context.Context, rt *runtime, gph *graph.Graph,
	allCards []model.ClusterCard, catalog *skill.Catalog,
	fold surface.FoldStats, probes int, started time.Time) bool {

	workers := defaultAgentWorkers
	if len(allCards) < minCardsForParallel {
		workers = 1
	}
	shards := shardCards(allCards, workers)
	if len(shards) <= 1 {
		return false // 交给单 worker 路径
	}

	e.emitEvent(orchestrator.Event{Kind: "phase", Message: fmt.Sprintf(
		"%d 个端点分给 %d 个 worker 并行执行", len(allCards), len(shards))})

	stepsPerWorker := agent.MaxSteps / len(shards)
	if rt.maxSteps > 0 {
		stepsPerWorker = rt.maxSteps / len(shards)
	}
	// 按分片规模动态给步数：端点多的 worker 需要更多步，
	// 固定 8 步时 29 个端点只能覆盖 1/3（实测两轮都撞上限退出）。
	if want := 4 + 2*len(shards[0]); want > stepsPerWorker {
		stepsPerWorker = want
	}
	if len(rt.creds) > 0 {
		stepsPerWorker += 4
	}
	if stepsPerWorker > agent.MaxSteps {
		stepsPerWorker = agent.MaxSteps
	}
	if stepsPerWorker < 8 {
		stepsPerWorker = 8
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		total   int
		cst     int
		stops   []string
		foundN  int
	)

	for idx, shard := range shards {
		wg.Add(1)
		go func(workerID int, cards []model.ClusterCard) {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}

			// 每个 worker 只看自己那批端点
			clusters := func() []model.ClusterCard { return cards }

			registry := tool.Build(tool.Deps{
				RQ:       rt.rq,
				Clusters: clusters,
				Fetch: func(seq int64) (model.Exchange, bool) {
					ex, ok, err := rt.db.ExchangeBySeq(seq)
					if err != nil || !ok {
						return model.Exchange{}, false
					}
					return ex, true
				},
				Poll: func(canary string, timeoutSec int) []model.OOBCallback {
					if e.oob == nil {
						return nil
					}
					return e.oob.Poll(canary, timeoutSec)
				},
				Clamp: func(raw string) (string, bool) { return clampToTarget(rt.target, raw) },
				Base:  rt.target,
				OnResult: func(method, url string, status, bytes int) {
					tmpl, params := normalizeURLForGraph(url)
					gph.AddEndpoint(method, tmpl, status, params)
				},
				OnSession: func(role string, headers map[string]string) {
					_ = rt.db.SaveSession(role, headers)
					gph.AddSession(role, headerNames(headers))
				},
				Sessions: func() []tool.SessionInfo {
					var out []tool.SessionInfo
					for _, role := range rt.rq.SessionRoles() {
						out = append(out, tool.SessionInfo{
							Role: role, Headers: rt.rq.SessionHeaderNames(role)})
					}
					return out
				},
				Skills: catalog,
				SaveFinding: func(f model.Finding) error {
					if err := idorGuard(rt.rq, f); err != nil {
						return err
					}
					if err := rt.db.SaveFinding(f); err != nil {
						return err
					}
					gph.AddFinding(f.ID, f.VulnClass, f.URL, f.Severity)
					e.emit(orchestrator.Event{Kind: "finding", Message: f.Title, Data: f})
					mu.Lock()
					foundN++
					mu.Unlock()
					return nil
				},
				FindingExists: func(url, vc, param string) bool {
					fs, err := rt.db.Findings()
					if err != nil {
						return false
					}
					for _, x := range fs {
						if x.URL == url && x.VulnClass == vc && x.Param == param {
							return true
						}
					}
					return false
				},
				ClusterOf: func(url string) string {
					tmpl, _ := normalizeURLForGraph(url)
					for _, c := range cards {
						if c.URLTemplate == tmpl {
							return c.ClusterID
						}
					}
					return ""
				},
				SessionRoles: func() []string { return rt.rq.SessionRoles() },
				HasSession:   func() bool { return len(rt.rq.SessionRoles()) > 0 },
				Recent: func(limit int) []tool.PageRef {
					exs, err := rt.db.Exchanges(limit)
					if err != nil {
						return nil
					}
					out := make([]tool.PageRef, 0, len(exs))
					for _, ex := range exs {
						out = append(out, tool.PageRef{Seq: ex.Seq, URL: ex.Req.URL, Status: ex.Resp.Status})
					}
					return out
				},
			})

			runner := &agent.Runner{
				Client: llm.New(llm.Config{
					Endpoint: e.opt.LLM.Endpoint, Model: e.opt.LLM.Model, APIKey: e.opt.LLM.Key,
					JSONSchema: false, Temperature: 0.2, MaxTokens: e.opt.LLM.Tokens,
				}),
				Tools:    registry,
				MaxSteps: stepsPerWorker,
				Emit: func(kind, msg string, data map[string]any) {
					e.emit(orchestrator.Event{Kind: kind,
						Message: fmt.Sprintf("[W%d] %s", workerID+1, msg), Data: data})
				},
			}

			facts := buildShardFacts(rt, cards, gph, catalog, workerID, len(shards))
			goal := "只针对分给你的这批端点找可利用的问题。" +
				"每条端点旁的 try 字段就是建议用的工具，照着做。" +
				"确认成立的问题必须用 report_finding 提交。"

			res, err := runner.Run(ctx, goal, facts)
			mu.Lock()
			if err != nil {
				stops = append(stops, fmt.Sprintf("W%d 失败: %v", workerID+1, err))
			} else {
				total += len(res.Steps)
				stops = append(stops, fmt.Sprintf("W%d: %d 步 / %s", workerID+1, len(res.Steps), res.StopReason))
			}
			mu.Unlock()
		}(idx, shard)
	}
	wg.Wait()

	for _, s := range stops {
		e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: s})
	}
	e.emitEvent(orchestrator.Event{Kind: "phase", Message: fmt.Sprintf(
		"并行探测结束：%d 个 worker，共 %d 步，新增 %d 条结论", len(shards), total, foundN)})

	// ── 收尾阶段：基于全部发现再做一轮
	//
	// 并行 worker 之间有隔阂 —— 各自只看自己那批端点，
	// 不会互相启发（实测：W2 因为孤立的身份不足而放弃了匿名可读的接口，
	// 而 W3 其实已经证明那个接口匿名可读）。
	// 这一步把所有人的发现摆在一起，让一个 agent 做串联。
	cst = e.runConsolidate(ctx, rt, gph, allCards, catalog, stops)

	// 收尾完成后再生成报告，确保报告里的步数、请求数、图统计和结论数
	// 包含收尾阶段，而不是停留在并行 worker 结束时的旧快照。
	//
	// Fold / Probes / ElapsedMs 必须一起带上：并行分支以前只填 StopReason/Planner/Requests，
	// 于是 report.json 里 fold=0、probes=0，和 /api/status 的探测数互相打架，
	// 「每条结论可机器复现」这条链就断了。
	rep := &RunReport{
		StopReason: fmt.Sprintf("%d 个 worker + 1 轮收尾完成，共 %d 步", len(shards), total+cst),
		Planner:    "agent-parallel:" + e.opt.LLM.Model,
		Requests:   rt.rq.RequestCount(),
		Probes:     probes,
		Fold:       fold,
		ElapsedMs:  time.Since(started).Milliseconds(),
		Graph:      gph.Stats(),
	}
	rep.Store = rt.db.Stats()
	// 同 agentic 单 worker 分支：静态敏感面阶段的结论直接写库，
	// 报告的 findings 必须从 Workspace 合并，否则导出报告里是空的。
	if persisted, err := rt.db.Findings(); err == nil {
		rep.Findings = mergeFindings(persisted, rep.Findings)
	}
	rt.mu.Lock()
	rt.report = rep
	rt.mu.Unlock()
	_ = writeReport(rt.wsDir, rep)

	rt.setPhase(orchestrator.PhaseReported)
	e.emitEvent(orchestrator.Event{Kind: "phase", Message: fmt.Sprintf(
		"并行执行完成：%d 个 worker + 1 轮收尾，共 %d 步", len(shards), total+cst)})
	return true
}

// runConsolidate 收尾：单 agent 看全局状态，串联各 worker 的发现。
func (e *Engine) runConsolidate(ctx context.Context, rt *runtime, gph *graph.Graph,
	allCards []model.ClusterCard, catalog *skill.Catalog, workerNotes []string) int {

	if ctx.Err() != nil {
		return 0
	}

	registry := tool.Build(tool.Deps{
		RQ:       rt.rq,
		Clusters: func() []model.ClusterCard { return allCards },
		Fetch: func(seq int64) (model.Exchange, bool) {
			ex, ok, err := rt.db.ExchangeBySeq(seq)
			if err != nil || !ok {
				return model.Exchange{}, false
			}
			return ex, true
		},
		Poll: func(canary string, timeoutSec int) []model.OOBCallback {
			if e.oob == nil {
				return nil
			}
			return e.oob.Poll(canary, timeoutSec)
		},
		Clamp: func(raw string) (string, bool) { return clampToTarget(rt.target, raw) },
		Base:  rt.target,
		OnResult: func(method, url string, status, bytes int) {
			tmpl, params := surface.NormalizeURL(url)
			gph.AddEndpoint(method, tmpl, status, params)
		},
		OnSession: func(role string, headers map[string]string) {
			_ = rt.db.SaveSession(role, headers)
			gph.AddSession(role, headerNames(headers))
		},
		Sessions: func() []tool.SessionInfo {
			var out []tool.SessionInfo
			for _, role := range rt.rq.SessionRoles() {
				out = append(out, tool.SessionInfo{
					Role: role, Headers: rt.rq.SessionHeaderNames(role)})
			}
			return out
		},
		Skills: catalog,
		SaveFinding: func(f model.Finding) error {
			if err := idorGuard(rt.rq, f); err != nil {
				return err
			}
			if err := rt.db.SaveFinding(f); err != nil {
				return err
			}
			gph.AddFinding(f.ID, f.VulnClass, f.URL, f.Severity)
			e.emit(orchestrator.Event{Kind: "finding", Message: f.Title, Data: f})
			return nil
		},
		FindingExists: func(url, vc, param string) bool {
			fs, err := rt.db.Findings()
			if err != nil {
				return false
			}
			for _, x := range fs {
				if x.URL == url && x.VulnClass == vc && x.Param == param {
					return true
				}
			}
			return false
		},
		ClusterOf: func(url string) string {
			tmpl, _ := surface.NormalizeURL(url)
			for _, c := range allCards {
				if c.URLTemplate == tmpl {
					return c.ClusterID
				}
			}
			return ""
		},
		SessionRoles: func() []string { return rt.rq.SessionRoles() },
		HasSession:   func() bool { return len(rt.rq.SessionRoles()) > 0 },
		Recent: func(limit int) []tool.PageRef {
			exs, err := rt.db.Exchanges(limit)
			if err != nil {
				return nil
			}
			out := make([]tool.PageRef, 0, len(exs))
			for _, ex := range exs {
				out = append(out, tool.PageRef{Seq: ex.Seq, URL: ex.Req.URL, Status: ex.Resp.Status})
			}
			return out
		},
	})

	// 收尾优先提交已经达到三重证据的结论，再继续补缺口。
	// 16 步足够完成：身份确认 → 对照 → report_finding → 下一条线索。
	// 操作员显式给了 max_steps 时以它为准（深挖模式）。
	steps := 16
	if rt.maxSteps > steps {
		steps = rt.maxSteps
	}
	runner := &agent.Runner{
		Client: llm.New(llm.Config{
			Endpoint: e.opt.LLM.Endpoint, Model: e.opt.LLM.Model, APIKey: e.opt.LLM.Key,
			JSONSchema: false, Temperature: 0.2, MaxTokens: e.opt.LLM.Tokens,
		}),
		Tools: registry, MaxSteps: steps,
		Emit: func(kind, msg string, data map[string]any) {
			e.emit(orchestrator.Event{Kind: kind, Message: "[收尾] " + msg, Data: data})
		},
	}

	var b strings.Builder
	fmt.Fprintf(&b, "目标：%s\n\n这是**收尾阶段**：前面已有 %d 个 worker 各自探测了一批端点。\n", rt.target, len(workerNotes))
	b.WriteString(gph.Summary(20))
	if len(workerNotes) > 0 {
		b.WriteString("\n各 worker 的执行情况：\n")
		for _, n := range workerNotes {
			b.WriteString("  " + n + "\n")
		}
	}
	if findings, err := rt.db.Findings(); err == nil && len(findings) > 0 {
		fmt.Fprintf(&b, "\n已记录的结论：%d 条\n", len(findings))
	}
	// 身份指纹：越权判定的前提是"两个身份确实是不同的人"，
	// 让模型自己去查要花好几步（实测卡在这里），这里直接给它。
	idents := e.identifySessions(ctx, rt)
	if f := identityFacts(idents); f != "" {
		b.WriteString(f)
	}
	b.WriteString("\n重点：找出前面各 worker 之间**被割裂的信息**——" +
		"比如 A 证明了某接口匿名可读、B 却在别处因为身份不足放弃；" +
		"或者两个发现能串成一条利用链。只补这些缺口，不要重复已做过的事。\n")
	b.WriteString("已经满足：可复现、对照成立、影响明确 的问题，立即调用 report_finding；不要为了继续探索而拖延提交。\n")

	e.emitEvent(orchestrator.Event{Kind: "phase", Message: "进入收尾：基于全部发现串联缺口"})

	res, err := runner.Run(ctx, "优先提交已有充分证据的结论，再串联各 worker 的发现并补齐缺口", b.String())
	cst := 0
	if err != nil {
		e.emitEvent(orchestrator.Event{Kind: "error", Message: "收尾阶段失败: " + err.Error()})
		return 0
	}
	cst = len(res.Steps)
	e.emitEvent(orchestrator.Event{Kind: "phase", Message: fmt.Sprintf(
		"收尾完成：%d 步 / %s", cst, res.StopReason)})
	return cst
}

// buildShardFacts 给某个 worker 的事实。
//
// 只列它自己那批端点 —— 上下文越小，模型越不容易跑偏。
func buildShardFacts(rt *runtime, cards []model.ClusterCard, gph *graph.Graph,
	catalog *skill.Catalog, workerID, totalWorkers int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "目标：%s\n你是第 %d/%d 个 worker，只负责下面这批端点。\n\n",
		rt.target, workerID+1, totalWorkers)
	fmt.Fprintf(&b, "分给你的端点（%d 个）：\n", len(cards))
	for _, c := range cards {
		try := tool.SuggestForCard(c, len(rt.rq.SessionRoles()) > 0)
		fmt.Fprintf(&b, "  %s %s  参数:%s  建议工具:%s\n",
			c.Method, c.URLTemplate, strings.Join(c.Params, ","), strings.Join(try, ","))
	}
	if idx := catalog.Index(); idx != "" {
		b.WriteString("\n<skills>\n" + idx + "</skills>\n")
	}
	if roles := rt.rq.SessionRoles(); len(roles) > 0 {
		fmt.Fprintf(&b, "\n已有身份：%s\n", strings.Join(roles, ", "))
	}
	b.WriteString("\n确认成立的问题用 report_finding 提交。不要碰没分给你的端点。\n")
	return b.String()
}

// clampToTarget 把 URL 收敛到目标同源。
// 与单 worker 路径共用 surface.ClampToOrigin —— 以前两份实现已经出现分叉
// （一份比 Host+端口，一份比 host），改一处另一处不跟着变。
func clampToTarget(target, raw string) (string, bool) {
	return surface.ClampToOrigin(target, raw)
}

func normalizeURLForGraph(raw string) (string, []string) {
	tmpl, params := surface.NormalizeURL(raw)
	return tmpl, params
}

func headerNames(h map[string]string) []string {
	out := make([]string, 0, len(h))
	for k := range h {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
