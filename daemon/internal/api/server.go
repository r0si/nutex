// Package api 是控制台的后端接口。
//
// 抽成独立包是因为有两个入口要用它：nutexd（控制台版）和 nutex-desktop（无窗口版）。
// 两边共用同一套路由，行为不会漂移。
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"nutex/daemon/internal/chat"
	"nutex/daemon/internal/config"
	"nutex/daemon/internal/engine"
	"nutex/daemon/internal/exttool"
	"nutex/daemon/internal/filter"
	"nutex/daemon/internal/fingerprint"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/report"
	"nutex/daemon/internal/session"
	"nutex/daemon/internal/store"
	"nutex/daemon/web"
)

// Serve 启动控制台 + API。阻塞直到出错。
func Serve(addr string, eng *engine.Engine) error {
	return ServeContext(context.Background(), addr, eng)
}

// ServeContext 启动控制台 + API，并在 ctx 取消时优雅关闭 HTTP 服务。
func ServeContext(ctx context.Context, addr string, eng *engine.Engine) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           Handler(eng),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	return srv.ListenAndServe()
}

// Handler 返回完整的路由（前端静态 + API + 安全与容错中间件）。
func Handler(eng *engine.Engine) http.Handler {
	mux := http.NewServeMux()

	// ── 健康检查
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"ok":         true,
			"version":    engine.Version,
			"uptime_sec": int64(eng.Uptime().Seconds()),
			"active":     eng.Active(),
		})
	})

	// ── 状态
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, eng.Status())
	})

	// ── 目标管理：列表 / 新建并启动
	mux.HandleFunc("/api/targets", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, eng.Targets())
		case http.MethodPost:
			var so engine.StartOpts
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&so); err != nil {
				http.Error(w, "请求体不是合法 JSON: "+err.Error(), 400)
				return
			}
			if so.CollectSec > 0 {
				so.Collect = time.Duration(so.CollectSec) * time.Second
			}
			if err := eng.Start(so); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			writeJSON(w, map[string]any{"ok": true, "target": so.Target})
		case http.MethodDelete:
			var body struct { Workspace string `json:"workspace"`; Name string `json:"name"` }
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
				http.Error(w, "请求体不是合法 JSON: "+err.Error(), 400)
				return
			}
			key := body.Workspace
			if key == "" { key = body.Name }
			if err := eng.DeleteTarget(key); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			writeJSON(w, map[string]any{"ok": true})
		default:
			http.Error(w, "method not allowed", 405)
		}
	})

	// ── 模型配置：读取（Key 脱敏）/ 保存并立即生效
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, map[string]any{"llm": eng.LLMConfig(), "root": eng.Root()})
		case http.MethodPost:
			var body struct {
				Endpoint  string `json:"endpoint"`
				Model     string `json:"model"`
				Key       string `json:"key"`
				MaxTokens int    `json:"max_tokens"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
				http.Error(w, "请求体不是合法 JSON: "+err.Error(), 400)
				return
			}
			body.Endpoint = strings.TrimSpace(body.Endpoint)
			body.Model = strings.TrimSpace(body.Model)
			body.Key = strings.TrimSpace(body.Key)
			if body.MaxTokens <= 0 {
				body.MaxTokens = 8192
			}
			if (body.Endpoint == "") != (body.Model == "") {
				http.Error(w, "端点和模型必须同时填写或同时留空", 400)
				return
			}
			cfg := config.Load(eng.Root())
			cfg.LLM.Endpoint = body.Endpoint
			cfg.LLM.Model = body.Model
			if body.Key != "" {
				cfg.LLM.Key = body.Key
			}
			cfg.LLM.MaxTokens = body.MaxTokens
			if cfg.LLM.Configured() {
				if cfg.LLM.Cards <= 0 {
					cfg.LLM.Cards = 40
				}
				if cfg.LLM.MaxHyps <= 0 {
					cfg.LLM.MaxHyps = 12
				}
			}
			if err := config.Save(eng.Root(), cfg); err != nil {
				http.Error(w, "写入配置失败: "+err.Error(), 500)
				return
			}
			eng.SetLLM(engine.LLMOpts{
				Endpoint: cfg.LLM.Endpoint, Model: cfg.LLM.Model, Key: cfg.LLM.Key,
				Tokens: cfg.LLM.MaxTokens, Cards: cfg.LLM.Cards, MaxHyps: cfg.LLM.MaxHyps,
			})
			writeJSON(w, map[string]any{"ok": true, "llm": eng.LLMConfig()})
		default:
			http.Error(w, "method not allowed", 405)
		}
	})

	// ── 注入登录态：操作员在浏览器登录一次，把 Cookie/Token 递进来
	mux.HandleFunc("/api/session", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			http.Error(w, "请求体不是合法 JSON: "+err.Error(), 400)
			return
		}
		out := eng.InjectSession(body)
		if !out.OK {
			http.Error(w, out.Summary, 400)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "role": out.Data["role"],
			"header_names": out.Data["header_names"], "check": out.Data["check"]})
	})

	// ── AI 对话：基于当前扫描事实回答问题（不能新增结论）
	mux.HandleFunc("/api/chat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		var body struct {
			Message string      `json:"message"`
			History []chat.Turn `json:"history"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			http.Error(w, "请求体不是合法 JSON: "+err.Error(), 400)
			return
		}
		reply, err := eng.Chat().Ask(r.Context(), body.Message, body.History, eng.ChatContext())
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		writeJSON(w, map[string]any{"reply": reply})
	})

	mux.HandleFunc("/api/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		eng.Stop()
		writeJSON(w, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/ca", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"path": eng.CAPath(), "root": eng.Root()})
	})

	// ── 会话身份发现（供总览与重放器一键切身份做 IDOR 复测）
	//
	// 返回 Requester 里真正注册的身份：按 auth 指纹去重后的结果。
	// 以前这里直接用 session.Discover 扫库，会把同一个号的旧会话（只差 sid）
	// 当成两个身份，前端拿着 role2 做"越权复测"其实发的是同一份 Cookie。
	mux.HandleFunc("/api/sessions", func(w http.ResponseWriter, r *http.Request) {
		idents := eng.Sessions()
		if idents == nil {
			idents = []session.Ident{}
		}
		writeJSON(w, idents)
	})

	// ── 攻击面 / 结论
	mux.HandleFunc("/api/surface", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, eng.Surface())
	})
	mux.HandleFunc("/api/hypotheses", func(w http.ResponseWriter, r *http.Request) {
		db := eng.DB()
		if db == nil {
			writeJSON(w, []store.HypothesisView{})
			return
		}
		hs, err := db.HypothesesWithVerdict()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		writeJSON(w, hs)
	})
	mux.HandleFunc("/api/findings", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, eng.Findings())
	})
	mux.HandleFunc("/api/findings/persisted", func(w http.ResponseWriter, r *http.Request) {
		db := eng.DB()
		if db == nil {
			writeJSON(w, []model.Finding{})
			return
		}
		fs, err := db.Findings()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		writeJSON(w, fs)
	})

	// ── 在线漏洞报告
	//
	// 一个请求把「结论 + 验证过程 + 运行摘要」取全，前端只负责渲染。
	// 刻意不做导出：报告是活的 —— 复核状态、复现请求、证据 seq 都还在库里，
	// 导出成 PDF 反而把这些可点的东西拍平成静态文本。
	mux.HandleFunc("/api/report", func(w http.ResponseWriter, r *http.Request) {
		st := eng.Status()
		view := reportView{
			GeneratedAt: time.Now(),
			Target:      st.Target,
			Workspace:   st.Workspace,
			ToolVersion: engine.Version,
			Phase:       string(st.Phase),
			Active:      st.Active,
			LLMMode:     st.LLMMode,
			LLMModel:    st.LLMModel,
			Policy:      st.Policy,
			Scope:       st.Scope,
			Recon:       st.Recon,
			Severity:    map[string]int{},
		}

		// 结论以引擎的合并视图为准（本轮 + 历史去重），比只读库更完整
		view.Findings = eng.Findings()
		for _, f := range view.Findings {
			view.Severity[normalizeSeverity(f.Severity)]++
		}

		if db := eng.DB(); db != nil {
			view.Stats = db.Stats()
			if hs, err := db.Hypotheses(120); err == nil {
				view.Hypotheses = hs
			}
			if rows, err := db.Sessions(); err == nil {
				view.Sessions = len(rows)
			}
			if recs, err := db.Audit(100000); err == nil {
				sent, denied, redirected := 0, 0, 0
				for _, rec := range recs {
					switch {
					case rec.Action == "http_send" && rec.Verdict == "allow":
						sent++
					case rec.Verdict == "deny":
						denied++
					case rec.Action == "redirect_blocked":
						redirected++
					}
				}
				view.Audit = map[string]any{
					"records": len(recs), "sent": sent,
					"denied": denied, "redirect_blocked": redirected,
				}
			}
		}

		if rep := eng.Report(); rep != nil {
			view.StopReason = rep.StopReason
			view.Rounds = rep.Rounds
			view.Memory = rep.Memory
			view.Fold = rep.Fold
			view.Requests = rep.Requests
			view.Probes = rep.Probes
			view.Planner = rep.Planner
			view.ElapsedMs = rep.ElapsedMs
			view.PlannerStats = rep.PlannerStats
		}
		writeJSON(w, view)
	})

	// ── 资产信息（CMS / 版本 / IP / 边缘 / TLS / 安全头 / Cookie / robots）
	//
	// 和报告页互补：报告回答"找到了什么"，这里回答"打的是什么"。
	// 数据全部来自已采集流量 + 对目标自身的 DNS/TLS 查询，不做主动扫描。
	mux.HandleFunc("/api/asset", func(w http.ResponseWriter, r *http.Request) {
		st := eng.Status()
		if st.Target == "" {
			writeJSON(w, map[string]any{
				"asset": nil, "target": "", "note": "还没有目标 —— 启动或续测一次扫描后这里会显示资产画像",
			})
			return
		}
		var exchanges []model.Exchange
		if db := eng.DB(); db != nil {
			if exs, err := db.Exchanges(0); err == nil {
				exchanges = exs
			}
		}
		asset := fingerprint.Analyze(st.Target, exchanges)
		// robots.txt 不在爬虫的默认队列里，按需补一次只读请求（走同一个 Requester：限速/审计/scope 全生效）
		if asset.Robots == nil && eng.DB() != nil {
			if ex, err := eng.Replay(model.Request{
				Method: "GET", URL: strings.TrimRight(st.Target, "/") + "/robots.txt",
				Risk: model.RiskL0, Via: "asset",
			}); err == nil {
				exchanges = append(exchanges, ex)
				asset = fingerprint.Analyze(st.Target, exchanges)
			}
		}
		asset.EnrichNetwork(4 * time.Second)

		// whatweb 等外部工具由 AI 在扫描中自主调用；页面只展示 AI 已经跑出来的结果，
		// 不在页面打开时触发任何扫描动作。
		if data, ok := exttool.LastResult(st.Target, "whatweb"); ok {
			asset.External = data
			if summary, ok := data["summary"].(map[string]any); ok {
				mergeExternalIntoAsset(&asset, summary)
			}
		}
		writeJSON(w, map[string]any{
			"asset":  asset,
			"target": st.Target,
			"summary": asset.Describe(),
			"stats":  st.Store,
			"phase":  st.Phase,
			"sessions": len(eng.Sessions()),
			"external": externalToolsView(),
		})
	})

	// ── 外部工具：操作员手动跑一次（whatweb/whatwaf/nmap/sqlmap/nuclei）
	//
	// 和 agent 的 external_run 走同一套模板与 scope 校验；
	// 区别只是触发器是人而不是模型，方便在控制台里做定点验证。
	mux.HandleFunc("/api/tool", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		var in struct {
			Tool  string `json:"tool"`
			URL   string `json:"url"`
			Param string `json:"param"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
			http.Error(w, "请求体不是合法 JSON", 400)
			return
		}
		tool, ok := exttool.Find(in.Tool)
		if !ok {
			http.Error(w, "未知工具", 400)
			return
		}
		if !tool.Available {
			writeJSON(w, map[string]any{"ok": false, "error": "工具未安装", "hint": tool.Def.Hint})
			return
		}
		st := eng.Status()
		target := strings.TrimSpace(in.URL)
		if target == "" {
			target = st.Target
		}
		host, ports := scopeOf(st.Target, target)
		res, err := tool.Run(r.Context(), exttool.Params{URL: target, Param: in.Param},
			exttool.Scope{Host: host, Ports: ports})
		out := res.Output
		if len(out) > 8000 {
			out = out[:8000] + "…"
		}
		if err == nil {
			// 和 agent 的 external_run 一样记一份，资产页才能看到"跑过什么"
			exttool.RecordLast(target, tool.Def.Name, map[string]any{
				"tool": res.Tool, "command": res.Command, "ms": res.DurationMs,
				"summary": res.Summary, "plugins": res.Summary["plugins"],
				"cms": res.Summary["cms"], "components": res.Summary["components"],
				"output": out,
			})
		}
		writeJSON(w, map[string]any{
			"ok": err == nil, "error": errText(err), "tool": res.Tool,
			"command": res.Command, "exit_code": res.ExitCode, "ms": res.DurationMs,
			"summary": res.Summary, "output": out, "truncated": res.Truncated,
		})
	})

	// ── 结论人工复核（Triage）
	mux.HandleFunc("/api/finding/triage", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		db := eng.DB()
		if db == nil {
			http.Error(w, "没有活动的 Workspace", 404)
			return
		}
		var body struct {
			ID     string `json:"id"`
			Triage string `json:"triage"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			http.Error(w, "请求体不是合法 JSON: "+err.Error(), 400)
			return
		}
		if err := db.SetFindingTriage(body.ID, body.Triage); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "id": body.ID, "triage": body.Triage})
	})

	// ── HTTP 重放器（严格走 Requester 护栏）
	mux.HandleFunc("/api/replay", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		var in struct {
			Method  string            `json:"method"`
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
			Body    string            `json:"body"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&in); err != nil {
			http.Error(w, "请求体不是合法 JSON: "+err.Error(), 400)
			return
		}
		ex, err := eng.Replay(model.Request{
			Method:  in.Method,
			URL:     in.URL,
			Headers: in.Headers,
			Body:    []byte(in.Body),
		})
		if err != nil {
			http.Error(w, err.Error(), 403)
			return
		}
		writeJSON(w, map[string]any{
			"seq": ex.Seq, "method": ex.Req.Method, "url": ex.Req.URL,
			"status": ex.Resp.Status, "bytes": ex.Size(), "ms": ex.Resp.LatencyMs,
			"via": ex.Via, "ts": ex.TS,
			"request": report.RequestRaw(ex), "response": report.ResponseRaw(ex),
		})
	})

	// ── 流量浏览器
	mux.HandleFunc("/api/exchanges", func(w http.ResponseWriter, r *http.Request) {
		db := eng.DB()
		if db == nil {
			writeJSON(w, []any{})
			return
		}
		phase := r.URL.Query().Get("phase")
		if phase != "probe" {
			phase = store.PhaseHarvest
		}
		limit := 300
		if v := r.URL.Query().Get("limit"); v != "" {
			fmt.Sscanf(v, "%d", &limit)
		}
		q := strings.TrimSpace(r.URL.Query().Get("q"))
		status := r.URL.Query().Get("status")

		pred, ferr := filter.Parse(q)
		if ferr != nil {
			http.Error(w, ferr.Error(), 400)
			return
		}

		var (
			exs []model.Exchange
			err error
		)
		if phase == "probe" {
			exs, err = db.ProbeExchanges(0)
		} else {
			exs, err = db.Exchanges(0)
		}
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		out := make([]map[string]any, 0, limit)
		for i := len(exs) - 1; i >= 0 && len(out) < limit; i-- {
			ex := exs[i]
			decoded, _ := url.QueryUnescape(ex.Req.URL)
			if !pred(filter.Row{
				Method: ex.Req.Method, URL: ex.Req.URL, Decoded: decoded,
				Status: ex.Resp.Status, Size: ex.Size(), Via: ex.Via,
				CT: ex.Resp.Header("content-type"),
			}) {
				continue
			}
			if status != "" && fmt.Sprint(ex.Resp.Status) != status {
				continue
			}
			out = append(out, map[string]any{
				"seq": ex.Seq, "method": ex.Req.Method, "url": ex.Req.URL,
				"status": ex.Resp.Status, "bytes": ex.Size(), "ms": ex.Resp.LatencyMs,
				"via": ex.Via, "ts": ex.TS, "ct": ex.Resp.Header("content-type"),
			})
		}
		writeJSON(w, out)
	})

	mux.HandleFunc("/api/exchange", func(w http.ResponseWriter, r *http.Request) {
		db := eng.DB()
		if db == nil {
			http.Error(w, "没有活动的 Workspace", 404)
			return
		}
		var seq int64
		fmt.Sscanf(r.URL.Query().Get("seq"), "%d", &seq)
		if seq <= 0 {
			http.Error(w, "需要 seq 参数", 400)
			return
		}
		ex, ok, err := db.ExchangeBySeq(seq)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if !ok {
			http.Error(w, "未找到", 404)
			return
		}
		writeJSON(w, map[string]any{
			"seq": ex.Seq, "method": ex.Req.Method, "url": ex.Req.URL,
			"status": ex.Resp.Status, "bytes": ex.Size(), "ms": ex.Resp.LatencyMs,
			"via": ex.Via, "ts": ex.TS,
			"request": report.RequestRaw(ex), "response": report.ResponseRaw(ex),
		})
	})

	mux.HandleFunc("/api/audit", func(w http.ResponseWriter, r *http.Request) {
		db := eng.DB()
		if db == nil {
			writeJSON(w, []any{})
			return
		}
		recs, err := db.Audit(500)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		writeJSON(w, recs)
	})

	// ── 历史事件：SSE 只推增量，刷新页面后要靠它把之前的过程补回来
	mux.HandleFunc("/api/events/history", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, eng.Events())
	})

	// ── SSE：把引擎事件推给前端（使用单调游标，避免满 500 条后断流）
	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		fl, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", 500)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Accel-Buffering", "no")
		var cursor int64
		tick := time.NewTicker(300 * time.Millisecond)
		keepalive := time.NewTicker(15 * time.Second)
		defer tick.Stop()
		defer keepalive.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-keepalive.C:
				_, _ = fmt.Fprint(w, ": keepalive\n\n")
				fl.Flush()
			case <-tick.C:
				evs, next := eng.EventsSince(cursor)
				if len(evs) == 0 {
					continue
				}
				for _, e := range evs {
					kind := strings.NewReplacer("\r", "", "\n", "").Replace(e.Kind)
					if kind == "" {
						kind = "info"
					}
					b, _ := json.Marshal(e)
					_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", kind, b)
				}
				cursor = next
				fl.Flush()
			}
		}
	})

	return withHardening(withFrontend(mux))
}

// withHardening 为控制台提供基础安全头、本地 CSRF 校验与 panic 恢复。
func withHardening(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[api] panic recovered on %s %s: %v", r.Method, r.URL.Path, rec)
				http.Error(w, "internal server error", 500)
			}
		}()

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")

		// 防止恶意网页跨站向本地守护进程发起写操作
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := r.Header.Get("Origin"); origin != "" && !isLocalOrigin(origin) {
				http.Error(w, "forbidden cross-origin request", 403)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func isLocalOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func withFrontend(api http.Handler) http.Handler {
	front := web.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			api.ServeHTTP(w, r)
			return
		}
		front.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// reportView 在线报告的一次性载荷。
//
// 字段全部来自已经落盘/已经确认的东西：结论、假设判定、轮次日志、审计计数。
// 证据正文不放进来（动辄几 MB），只给 evidence_seq，前端按需拉 /api/exchange。
type reportView struct {
	GeneratedAt time.Time `json:"generated_at"`
	Target      string    `json:"target"`
	Workspace   string    `json:"workspace"`
	ToolVersion string    `json:"tool_version"`
	Phase       string    `json:"phase"`
	Active      bool      `json:"active"`
	LLMMode     string    `json:"llm_mode,omitempty"`
	LLMModel    string    `json:"llm_model,omitempty"`

	Policy map[string]any `json:"policy,omitempty"`
	Scope  map[string]any `json:"scope,omitempty"`
	Recon  any            `json:"recon,omitempty"`
	Stats  any            `json:"stats,omitempty"`

	Severity   map[string]int       `json:"severity"`
	Findings   []model.Finding      `json:"findings"`
	Hypotheses []store.HypothesisRow `json:"hypotheses,omitempty"`
	Sessions   int                  `json:"sessions"`
	Audit      map[string]any       `json:"audit,omitempty"`

	StopReason   string `json:"stop_reason,omitempty"`
	Rounds       any    `json:"rounds,omitempty"`
	Memory       any    `json:"memory,omitempty"`
	Fold         any    `json:"fold,omitempty"`
	Requests     int    `json:"requests,omitempty"`
	Probes       int    `json:"probes,omitempty"`
	Planner      string `json:"planner,omitempty"`
	ElapsedMs    int64  `json:"elapsed_ms,omitempty"`
	PlannerStats any    `json:"planner_stats,omitempty"`
}

// mergeExternalIntoAsset 把 whatweb 的结构化结果并进资产画像。
//
// 原则：外部工具能给出更细的版本就用它的，但只补空、不覆盖已有结论 ——
// 内置规则是从响应头/Cookie/路径推出来的事实，优先级仍然最高。
func mergeExternalIntoAsset(a *fingerprint.Asset, ext map[string]any) {
	if a == nil || ext == nil {
		return
	}
	if cms, ok := ext["cms"].(map[string]any); ok {
		name, _ := cms["name"].(string)
		ver, _ := cms["version"].(string)
		if name != "" {
			if a.CMS == nil {
				a.CMS = &fingerprint.Product{Name: name, Version: ver, Evidence: "whatweb"}
			} else if a.CMS.Version == "" && ver != "" {
				a.CMS.Version = ver
				if a.CMS.Evidence == "" {
					a.CMS.Evidence = "whatweb"
				}
			}
		}
	}
	if comps, ok := ext["components"].([]map[string]any); ok {
		for _, c := range comps {
			name, _ := c["name"].(string)
			ver, _ := c["version"].(string)
			if name == "" {
				continue
			}
			seen := false
			for i := range a.Components {
				if strings.EqualFold(a.Components[i].Name, name) {
					seen = true
					if a.Components[i].Version == "" && ver != "" {
						a.Components[i].Version = ver
					}
				}
			}
			if !seen {
				a.Components = append(a.Components, fingerprint.Product{Name: name, Version: ver, Evidence: "whatweb"})
			}
		}
	}
	if s, ok := ext["server"].(string); ok && s != "" && a.Server == "" {
		a.Server = s
	}
	if t, ok := ext["title"].(string); ok && t != "" && a.Title == "" {
		a.Title = t
	}
}

// scopeOf 从目标/请求 URL 推出外部工具能用的 host 与端口。
func scopeOf(base, target string) (string, []string) {
	host := ""
	if u, err := url.Parse(base); err == nil {
		host = u.Hostname()
	}
	seen := map[string]bool{}
	for _, raw := range []string{base, target} {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		p := u.Port()
		if p == "" {
			switch u.Scheme {
			case "https":
				p = "443"
			case "http":
				p = "80"
			}
		}
		if p != "" {
			seen[p] = true
		}
	}
	ports := make([]string, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	return host, ports
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// externalToolsView 外部 CLI 的可用性，供资产页展示。
func externalToolsView() []map[string]any {
	list := exttool.Discover()
	out := make([]map[string]any, 0, len(list))
	for _, t := range list {
		out = append(out, map[string]any{
			"name": t.Def.Name, "kind": t.Def.Kind, "desc": t.Def.Desc,
			"available": t.Available, "hint": t.Missing,
		})
	}
	return out
}

// normalizeSeverity 把各种写法收敛到 5 档，前端不用再猜。
func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "crit":
		return "critical"
	case "high":
		return "high"
	case "medium", "med", "moderate":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}
