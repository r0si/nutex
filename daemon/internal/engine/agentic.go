package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"nutex/daemon/internal/agent"
	"nutex/daemon/internal/exttool"
	"nutex/daemon/internal/llm"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/form"
	"nutex/daemon/internal/graph"
	"nutex/daemon/internal/orchestrator"
"nutex/daemon/internal/skill"
	"nutex/daemon/internal/surface"
	"nutex/daemon/internal/tool"
)

// runAgentic 模型主导的观察-行动循环。
//
// 和 autopilot 并行存在：autopilot 走"折叠 → 选假设 → 验证"的确定性路线，
// 这里走"看资产 → 发请求 → 读响应 → 再决定"的探索路线。
// 两条路线共用同一套护栏（Requester）、同一套带外（OOB）、同一份存储。
// 返回值：true 表示本轮已由 agent 处理完（loop 可以结束），
// false 表示没跑起来（例如没有可用端点），调用方应降级到确定性引擎。
func (e *Engine) runAgentic(ctx context.Context, rt *runtime, traffic []model.Exchange) bool {
	agentStart := time.Now()
	rt.setPhase(orchestrator.PhaseHypothesis)
	e.emitEvent(orchestrator.Event{Kind: "phase",
		Message: fmt.Sprintf("进入自主执行模式：模型可调用工具，基于 %d 条观测流量推进", len(traffic))})

	// 折叠一次，让模型通过 list_endpoints 看到形态。
	// 注意：折叠原本在 autopilot.Run 里做，agent 分支绕过了它，必须自己算。
	result := surface.Fold(traffic, e.opt.TopK, 0)
	cards := surface.Cards(result.Clusters)
	if len(cards) == 0 {
		e.emitEvent(orchestrator.Event{Kind: "phase", Message: "没有可用的请求集合，切回确定性引擎"})
		return false
	}
	e.emitEvent(orchestrator.Event{Kind: "phase", Message: fmt.Sprintf(
		"折叠完成：%d 条流量 → %d 个请求集合（%.1f×）",
		result.Stats.RawExchanges, result.Stats.Selected, result.Stats.Compression)})

	clamp := func(raw string) (string, bool) {
		return surface.ClampToOrigin(rt.target, raw)
	}

	// 双图：资产 + 探索。让模型看到"已知什么、试过什么"，
	// 而不是每次从一排计数重新猜。
	gph := graph.New(4000)
	for _, ex := range traffic {
		tmpl, params := surface.NormalizeURL(ex.Req.URL)
		gph.AddEndpoint(ex.Req.Method, tmpl, ex.Resp.Status, params)
	}
	// 表单进图：登录失败的常见原因是字段名错，先把表单扒出来
	formCount := 0
	for _, ex := range traffic {
		ct := strings.ToLower(ex.Resp.Header("content-type"))
		if ct != "" && !strings.Contains(ct, "html") {
			continue
		}
		for _, f := range form.Extract(ex.Resp.Text(), ex.Req.URL) {
			names := make([]string, 0, len(f.Fields))
			for _, fl := range f.Fields {
				names = append(names, fl.Name)
			}
			gph.AddForm(f.Action, f.Method, names, form.IsLoginForm(f))
			formCount++
		}
	}
	// SPA 没有 <form>，登录逻辑在 JS 里 —— 从 bundle 里再找一遍
	// JS bundle 由爬虫单独抓取，不在 traffic 里 —— 从库里取全量
	jsScreens := traffic
	if all, err := rt.db.Exchanges(0); err == nil && len(all) > len(traffic) {
		jsScreens = all
	}
	js := concatJS(jsScreens, rt.target, 0)
	if js != "" {
		for _, jl := range form.LoginFromJS(js, rt.target) {
			if jl.Confidence < 0.6 {
				continue
			}
			// 只把高置信度的当作登录表单；低分的当普通端点记下即可
			isLogin := jl.Confidence >= 0.8
			gph.AddForm(jl.Action, jl.Method, jl.Fields, isLogin)
			if isLogin {
				formCount++
			}
			e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
				"从 JS 提取登录端点 %s %s（字段 %s，编码 %s，置信度 %.0f%%）",
				jl.Method, jl.Action, strings.Join(jl.Fields, "/"), jl.Enctype, jl.Confidence*100)})
		}
	}

	// 运行配置：后端域名常常只写在内联脚本里（window.__NUXT__.config 之类）。
	// 不解析它，模型就永远不知道「同源的图片代理其实指向哪个后端」。
	rt.runtimeCfg = extractRuntimeConfig(traffic, rt.target)
	if rt.runtimeCfg.APIBase != "" || len(rt.runtimeCfg.BackendHosts) > 0 {
		e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
			"从运行配置还原后端：hosts=%s api_base=%s admin=%s（来源 %s）",
			strings.Join(rt.runtimeCfg.BackendHosts, ","), rt.runtimeCfg.APIBase,
			rt.runtimeCfg.AdminPath, rt.runtimeCfg.Source)})
	}

	// 接口契约：调用点上的参数名比模型猜的准（实测 orderId 其实是 email）
	if js != "" {
		rt.contracts = form.ContractsFromJS(js, rt.target)
		if len(rt.contracts) > 0 {
			names := make([]string, 0, 6)
			for _, ct := range rt.contracts {
				if len(names) >= 6 {
					break
				}
				names = append(names, ct.Method+" "+strings.TrimPrefix(ct.URL, rt.target)+"("+strings.Join(ct.Params, ",")+")")
			}
			e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
				"从 JS 调用点还原 %d 个接口契约：%s", len(rt.contracts), strings.Join(names, " ; "))})
			cards = mergeContractsInto(cards, rt.contracts)
			for _, ct := range rt.contracts {
				tmpl, params := surface.NormalizeURL(ct.URL)
				gph.AddEndpoint(ct.Method, tmpl, 0, params)
			}
		}
	}
	if formCount > 0 {
		e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
			"从页面提取到 %d 个表单（含字段名与 CSRF 令牌）", formCount)})
	}
	for _, role := range rt.rq.SessionRoles() {
		gph.AddSession(role, rt.rq.SessionHeaderNames(role))
	}

	// 操作员提供的账号优先于出厂口令：
	// 默认口令只在演示环境有效，真实项目里它必然失败，还会白烧 6 次请求。
	if len(rt.creds) > 0 {
		e.operatorLogin(ctx, rt, gph)
	}

	// 有登录表单就先试默认凭据 —— 有没有身份决定后面能不能测越权，
	// 这个前置条件不该赌模型的随机选择。
	if rt.autoLogin {
		e.autoLogin(ctx, rt, gph, traffic)
	}
	for _, f := range rt.ap.Findings() {
		gph.AddFinding(f.ID, f.VulnClass, f.URL, f.Severity)
	}
	if gph.LoadFrom(rt.db) {
		c := gph.Counts()
		e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
			"资产图已从 Workspace 恢复：%d 个端点 · %d 条探索记录",
			c[graph.KindEndpoint], c["attempts"])})
	}
	e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
		"资产图就绪：%d 个端点 · %d 个身份",
		gph.Counts()[graph.KindEndpoint], gph.Counts()[graph.KindSession])})

	// 技能库：内置 + 操作员自定义（<workspace>/skills/）
	catalog := skill.Load(filepath.Join(rt.wsDir, "skills"))
	if catalog.Len() > 0 {
		e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
			"已加载 %d 个技能：%s", catalog.Len(), skillNames(catalog))})
	}

	registry := tool.Build(tool.Deps{
		RQ: rt.rq,
		Clusters: func() []model.ClusterCard { return cards },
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
		Clamp: clamp,
		Base:  rt.target,
		Skills: catalog,
		SaveFinding: func(f model.Finding) error {
			if err := idorGuard(rt.rq, f); err != nil {
				return err
			}
			if err := rt.db.SaveFinding(f); err != nil {
				return err
			}
			// 结论入图 + 广播，界面右侧立刻能看到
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
			for _, c := range cards {
				if c.URLTemplate == tmpl {
					return c.ClusterID
				}
			}
			return ""
		},
		SessionRoles: func() []string { return rt.rq.SessionRoles() },
		HasSession: func() bool { return len(rt.rq.SessionRoles()) > 0 },
		OnResult: func(method, url string, status, bytes int) {
			tmpl, params := surface.NormalizeURL(url)
			gph.AddEndpoint(method, tmpl, status, params)
		},
		Sessions: func() []tool.SessionInfo {
			var out []tool.SessionInfo
			for _, role := range rt.rq.SessionRoles() {
				out = append(out, tool.SessionInfo{
					Role: role, Headers: rt.rq.SessionHeaderNames(role), Source: "session-pool",
				})
			}
			return out
		},
		OnSession: func(role string, headers map[string]string) {
			// 登录态落库，续测时还能用
			_ = rt.db.SaveSession(role, headers)
			names := make([]string, 0, len(headers))
			for k := range headers {
				names = append(names, k)
			}
			e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
				"已注入身份 %s（%s）—— 后续请求将带着它", role, strings.Join(names, ","))})
		},
	})

	runner := &agent.Runner{
		Client: llm.New(llm.Config{
			Endpoint: e.opt.LLM.Endpoint, Model: e.opt.LLM.Model, APIKey: e.opt.LLM.Key,
			JSONSchema: false, Temperature: 0.15, MaxTokens: e.opt.LLM.Tokens,
		}),
		Tools: registry,
		Emit: func(kind, msg string, data map[string]any) {
			e.emit(orchestrator.Event{Kind: kind, Message: msg, Data: data})
		},
		MaxSteps: rt.stepBudget(),
	}

	// 端点够多就分片并行 —— 单 agent 每步等 LLM 3-5 秒，是主要瓶颈
	if rt.agentWorkers > 1 {
		if e.runAgenticParallel(ctx, rt, gph, cards, catalog, result.Stats, len(traffic), agentStart) {
			return true
		}
	}

	facts := buildAgentFacts(rt, traffic, cards, catalog, gph)
	goal := "在当前目标上找出可利用的问题。" +
		"如果 facts 里有 <login_forms>（登录入口），第一步就用 login 尝试登录（先试 demo/demo、admin/admin 这类演示凭据）；" +
		"登录成功后立刻 list_sessions 确认身份，然后优先测需要认证的接口与越权。" +
		"没有登录入口或登录失败，再用 list_endpoints 挑最可疑的参数做差分或带外验证。" +
		"每一步都要能从响应里指出依据。" +
		"确认成立的问题必须用 report_finding 提交，否则结论不会出现在报告里。"

	res, err := runner.Run(ctx, goal, facts)
	if err != nil {
		e.emitEvent(orchestrator.Event{Kind: "error", Message: "自主执行失败，切回确定性引擎: " + err.Error()})
		return false
	}

	// 把执行过程转成可审计的报告
	rep := &RunReport{
		StopReason: res.StopReason,
		ElapsedMs:  res.ElapsedMs,
		Requests:   rt.rq.RequestCount(),
		Probes:     len(traffic),
		Planner:    "agent:" + e.opt.LLM.Model,
		AgentSteps: res.Steps,
		Graph:      gph.Stats(),
		Fold:       result.Stats,
	}
	for _, s := range res.Steps {
		e.emit(orchestrator.Event{Kind: "verdict",
			Message: fmt.Sprintf("步骤 %d：%s → %s", s.Index, s.Tool, s.Observed),
			Data:    map[string]any{"step": s.Index, "tool": s.Tool, "args": s.Args, "ok": s.OK}})
	}
	if err := gph.SaveTo(rt.db); err == nil {
		e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: "资产图已保存，下次续测可直接复用"})
	}
	rep.Store = rt.db.Stats()
	// 结论必须从 Workspace 合并：静态敏感面阶段（模板源码 / .env / 备份）
	// 的结论是确定性写入库里的，不在 agent 的返回值里。
	// 少了这一步，report.json 的 findings 会空着，而 /api/findings 有内容 ——
	// 交付物和界面互相打架。
	if persisted, err := rt.db.Findings(); err == nil {
		rep.Findings = mergeFindings(persisted, rep.Findings)
	}
	rt.mu.Lock()
	rt.report = rep
	rt.mu.Unlock()
	_ = writeReport(rt.wsDir, rep)
	rt.setPhase(orchestrator.PhaseReported)
	e.emitEvent(orchestrator.Event{Kind: "phase", Message: fmt.Sprintf(
		"自主执行结束：%s，共 %d 步", res.StopReason, len(res.Steps))})
	return true
}

// skillNames 技能名列表，用于事件文案。
func skillNames(c *skill.Catalog) string {
	names := make([]string, 0, c.Len())
	for _, x := range c.List() {
		names = append(names, x.Name)
	}
	return strings.Join(names, ", ")
}

// buildAgentFacts 组装模型看到的第一屏事实。
//
// 刻意不把全部端点倒进去：模型需要先调 list_endpoints 自己看，
// 这样它才会去"探索"而不是"照着清单打勾"。
func buildAgentFacts(rt *runtime, traffic []model.Exchange, cards []model.ClusterCard, catalog *skill.Catalog, gph *graph.Graph) string {
	var b strings.Builder
	fmt.Fprintf(&b, "目标：%s\n", rt.target)
	// 登录入口单独提出来：有表单就别让模型去逐个端点盲试
	if gph != nil {
		var logins []string
		for _, n := range gph.Nodes() {
			if n.Kind != graph.KindForm || n.Attrs["login"] != "true" {
				continue
			}
			fields := n.Attrs["fields"]
			logins = append(logins, fmt.Sprintf("  %s %s  字段:%s",
				n.Attrs["method"], n.Attrs["action"], fields))
		}
		if len(logins) > 0 {
			b.WriteString("\n<login_forms>\n检测到登录入口（字段名已从页面提取，直接可用）：\n")
			b.WriteString(strings.Join(logins, "\n"))
			b.WriteString("\n用 login 时把 url 设为上面的 action，user_key/pass_key 用这里的字段名；" +
				"CSRF 令牌会让工具自动抓取。\n有凭据就登，没有就试 demo/demo、admin/admin 这类演示账号。\n</login_forms>\n")
		}
	}


	fmt.Fprintf(&b, "观测流量：%d 条\n", len(traffic))
	if rt.recon.Requested > 0 {
		fmt.Fprintf(&b, "采集质量：%s\n", rt.recon.Summary())
	}
	withParams := 0
	for _, c := range cards {
		if len(c.Params) > 0 {
			withParams++
		}
	}
	fmt.Fprintf(&b, "请求集合：%d 个（其中 %d 个带参数）\n", len(cards), withParams)

	// 后端域名：从内联运行配置里还原。没有这一段，模型测 URL 类参数时
	// 只会试 example.com 和 127.0.0.1，永远试不到真正的后端 host。
	if len(rt.runtimeCfg.BackendHosts) > 0 || rt.runtimeCfg.APIBase != "" || rt.runtimeCfg.AdminPath != "" {
		b.WriteString("\n<backend_hosts source=\"" + rt.runtimeCfg.Source + "\">\n")
		if len(rt.runtimeCfg.BackendHosts) > 0 {
			b.WriteString("同注册域的后端 host：" + strings.Join(rt.runtimeCfg.BackendHosts, ", ") + "\n")
		}
		if rt.runtimeCfg.APIBase != "" {
			b.WriteString("api_base：" + rt.runtimeCfg.APIBase + "\n")
		}
		if rt.runtimeCfg.AdminPath != "" {
			b.WriteString("admin：" + rt.runtimeCfg.AdminPath + "\n")
		}
		b.WriteString("参数名命中 url/path/src/image/callback/redirect/target 时，" +
			"先用这些 host 换路径（如 <host>/admin/init）做探测，再拿一个非白名单 host 做对照（应被拒绝）。\n" +
			"</backend_hosts>\n")
	}

	// 接口契约：调用点上的参数名是硬事实，比猜 order_no/orderId 靠谱
	if len(rt.contracts) > 0 {
		b.WriteString("\n<js_contracts>\n")
		limit := len(rt.contracts)
		if limit > 20 {
			limit = 20
		}
		for _, ct := range rt.contracts[:limit] {
			fmt.Fprintf(&b, "  %s %s  参数:%s\n", ct.Method,
				strings.TrimPrefix(ct.URL, rt.target), strings.Join(ct.Params, ","))
		}
		b.WriteString("这些参数名来自 JS 调用点，可直接用于 send_request / 差分探测。\n</js_contracts>\n")
	}

	// 操作员注入的账号：已经在 runAgentic 里自动登录过，这里只报结果。
	// 刻意不把口令写进 facts —— 它会被每一轮请求带到模型侧，也会落进步骤日志。
	if len(rt.creds) > 0 {
		roles := rt.rq.SessionRoles()
		b.WriteString("\n<credentials>\n")
		for _, c := range rt.creds {
			state := "登录失败（端点或字段名不匹配，可用 set_session 注入 Cookie，或让操作员确认 " + c.URL + "）"
			for _, r := range roles {
				if r == c.Role {
					state = "已登录，身份名 " + c.Role
					break
				}
			}
			fmt.Fprintf(&b, "  %s %s  %s\n", c.Method, c.URL, state)
		}
		b.WriteString("有身份后优先测需要认证的接口与越权；越权需要两个不同身份。\n</credentials>\n")
	}
	if gph != nil {
		b.WriteString("\n" + gph.Summary(12))
	}
	if len(rt.ap.Roles) > 0 {
		names := make([]string, 0, len(rt.ap.Roles))
		for _, r := range rt.ap.Roles {
			names = append(names, r.Role)
		}
		fmt.Fprintf(&b, "已发现身份：%s\n", strings.Join(names, ", "))
	} else {
		b.WriteString("已发现身份：0（越权类需要两个身份，当前只能测未授权面）\n")
	}
	if def := rt.rq.DefaultRole(); def != "" {
		fmt.Fprintf(&b, "默认身份：%s —— 没显式指定身份的请求会自动带上它；"+
			"要对照「未登录能看到什么」，给 send_request 传 session:\"none\"。\n", def)
	}
	if idx := catalog.Index(); idx != "" {
		b.WriteString("\n<skills>\n" + idx + "</skills>\n决定测什么之前，先看有没有相关技能；相关就用 read_skill 展开。\n")
	}
	if tools := exttool.Discover(); len(tools) > 0 {
		var avail, miss []string
		for _, t := range tools {
			if t.Available {
				avail = append(avail, t.Def.Name+"("+t.Def.Kind+")")
			} else {
				miss = append(miss, t.Def.Name)
			}
		}
		b.WriteString("\n<external_tools>\n")
		if len(avail) > 0 {
			b.WriteString("可用：" + strings.Join(avail, ", ") +
				"\n用 external_run 调；url 默认当前目标；sqlmap 必须给 param（URL 查询串里的参数名）。\n")
		}
		if len(miss) > 0 {
			b.WriteString("未安装：" + strings.Join(miss, ", ") + "（不要调用；需要时把安装提示给操作员）\n")
		}
		b.WriteString("</external_tools>\n")
	}
	b.WriteString("\n先调用 list_endpoints 看端点。没身份时可以先用 scan_unauth 摸清未登录能看到什么；" +
		"有身份后也用 compare_sessions / enum_idor 验越权；" +
		"创建/下单类接口可以用 test_logic 测重复提交与金额篡改；" +
		"怀疑注入但长度差分不成立时，用 test_timing 做时间盲注探测。")
	b.WriteString("\n如果接口返回 401/403，可以：① 用 login 试常见凭据；② 用 set_session 注入操作员给的 Cookie/Token（问操作员要）。")
	nSess := len(rt.rq.SessionRoles())
	if nSess >= 2 {
		b.WriteString(fmt.Sprintf("\n当前有 %d 个身份：单身份用 map_access 测权限边界（匿名 vs 登录），", nSess))
		b.WriteString("两个身份用 compare_sessions / enum_idor 测水平越权。")
	} else {
		b.WriteString("\n越权测试需要两个不同身份；现在只有 " + fmt.Sprint(nSess) + " 个。可以请操作员再注入一个。")
	}
	return b.String()
}
