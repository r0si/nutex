package tests

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"nutex/daemon/internal/llm"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/orchestrator"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/session"
	"nutex/daemon/internal/store"
	"nutex/daemon/internal/verify"
)

// heuristicHypotheses 是一个"假 LLM"：从候选卡片里按 URL 特征挑目标。
//
// 它存在的意义不是替代模型，而是给端到端测试一个**确定性的对手**：
// 卡片 → 假设 → 执行 → 验证 这条链路，不该因为模型是随机而变得不可测。
func heuristicHypotheses(body map[string]any, wantIDOR bool) string {
	msgs, _ := body["messages"].([]any)
	if len(msgs) < 2 {
		return `{"hypotheses":[]}`
	}
	userMsg, _ := msgs[1].(map[string]any)
	content, _ := userMsg["content"].(string)
	start := strings.Index(content, "<candidates>")
	end := strings.Index(content, "</candidates>")
	if start < 0 || end < 0 {
		return `{"hypotheses":[]}`
	}
	var cards []model.ClusterCard
	if err := json.Unmarshal([]byte(content[start+12:end]), &cards); err != nil {
		return `{"hypotheses":[]}`
	}

	type pick struct {
		vuln, profile, needle string
	}
	wants := []pick{
		{"sqli", "sqli_boolean_v1", "product"},
		{"xss", "xss_reflect_v1", "search"},
		{"open_redirect", "open_redirect_v1", "redirect"},
	}

	var out []map[string]any
	for _, w := range wants {
		for _, c := range cards {
			if !strings.Contains(c.URLTemplate, w.needle) || len(c.Params) == 0 {
				continue
			}
			out = append(out, map[string]any{
				"cluster_id": c.ClusterID,
				"vuln_class": w.vuln,
				"slot": map[string]string{
					"param": c.Params[0], "role_a": "", "role_b": "",
				},
				"claim":     c.Method + " " + c.URLTemplate + " 的 " + c.Params[0] + " 疑似 " + w.vuln,
				"rationale": "参数名与来源命中先验",
				"test_plan": map[string]any{
					"action": "differential_probe", "profile": w.profile,
					"variant_count": 3, "oob": false,
				},
				"expected_evidence": w.vuln + " 的因果差分成立",
				"confidence":        0.6,
			})
			break
		}
	}
	if wantIDOR {
		for _, c := range cards {
			if !strings.Contains(c.URLTemplate, "invoice") || len(c.Params) == 0 {
				continue
			}
			out = append(out, map[string]any{
				"cluster_id": c.ClusterID,
				"vuln_class": "idor",
				"slot": map[string]string{
					"param": c.Params[0], "role_a": "role1", "role_b": "role2",
				},
				"claim":     c.URLTemplate + " 缺少资源级权限校验",
				"rationale": "id 指向具体资源，已有两个身份",
				"test_plan": map[string]any{
					"action": "cross_session", "profile": "idor_cross_session_v1",
					"variant_count": 2, "oob": false,
				},
				"expected_evidence": "另一身份以 200 拿到同一资源",
				"confidence":        0.65,
			})
			break
		}
	}
	b, _ := json.Marshal(map[string]any{"hypotheses": out})
	return string(b)
}

// TestLLMEndToEnd 卡片 → 模型（假）→ 假设 → 执行 → 验证 全链路。
func TestLLMEndToEnd(t *testing.T) {
	srv := httptest.NewServer(target())
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	var port int
	fmtSscanf(u.Port(), &port)

	g := scope.New(scope.Manifest{Target: srv.URL, ScopeHosts: []string{"127.0.0.1"},
		AllowedPorts: []int{port}, MaxRPS: 400, AllowPrivateIPs: true})
	pl := policy.Default()
	pl.MaxRPS = 400
	pe, _ := policy.New(pl)
	db, _ := store.Open(t.TempDir(), store.Meta{Target: srv.URL})
	defer db.Close()

	rq := requester.New(g, pe, db)
	rq.OnExchange = func(ex model.Exchange) int64 {
		phase := store.PhaseProbe
		if ex.Req.HypothesisID == "proxy" || ex.Req.HypothesisID == "harvest" {
			phase = store.PhaseHarvest
		}
		seq, _ := db.SaveExchangePhase(ex, phase)
		return seq
	}

	// 收集流量：两个身份都点一遍（越权需要）
	for _, cookie := range []string{"sid=AAAA1111", "sid=BBBB2222"} {
		for _, u := range []string{
			"/api/invoice?id=1", "/api/invoice?id=2",
			"/product?id=3", "/search?q=abc", "/redirect?next=/home",
		} {
			if _, err := rq.Send(model.Request{Method: "GET", URL: srv.URL + u,
				Headers: map[string]string{"Cookie": cookie},
				HypothesisID: "harvest", Risk: model.RiskL0, Via: "proxy"}); err != nil {
				t.Fatalf("harvest %s: %v", u, err)
			}
		}
	}
	// 取全量流量（含 302 中间跳）—— 重定向本身也是攻击面
	traffic := rq.Exchanges()
	for i := range traffic {
		traffic[i].Via = "proxy"
	}
	idents := session.Discover(traffic, 2)
	if len(idents) < 2 {
		t.Fatalf("应发现 2 个身份，实际 %d", len(idents))
	}
	for _, id := range idents {
		rq.AddSession(id.Session())
	}

	// 假 LLM
	msrv := fakeLLM(t, func(body map[string]any) (int, string) {
		return 200, heuristicHypotheses(body, true)
	})
	defer msrv.Close()

	client := llm.New(llm.Config{Endpoint: msrv.URL, Model: "heuristic", JSONSchema: true})
	planner := llm.NewPlanner(client, 40, 12)

	orch := orchestrator.New(rq, pe, planner, verify.TripleValidator{Reproduce: 2},
		orchestrator.Options{TopK: 80, Workers: 2, PerHypothesisCap: 20, FallbackToRules: true})
	orch.Recorder = db
	orch.Roles = idents

	rep, err := orch.Run(traffic)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	t.Logf("规划器=%s 假设 %d/%d 判定 %v", planner.Name(),
		rep.Stats["hypotheses_valid"], rep.Stats["hypotheses_drafted"], rep.Verdicts)
	for _, f := range rep.Findings {
		t.Logf("  ✔ [%s] %s", strings.ToUpper(f.VulnClass), f.Title)
	}

	got := map[string]bool{}
	for _, f := range rep.Findings {
		got[f.VulnClass] = true
	}
	for _, want := range []string{"sqli", "xss", "open_redirect", "idor"} {
		if !got[want] {
			t.Errorf("应确认 %s，实际结论 %v", want, got)
		}
	}

	// 假设必须能溯源到模型
	foundLLM := false
	for _, f := range rep.Findings {
		if strings.HasPrefix(strings.ToLower(f.HypothesisID), "h_") {
			foundLLM = true
		}
	}
	if !foundLLM {
		t.Error("结论没有关联到假设 ID")
	}

	rp := planner.Report()
	t.Logf("模型统计: calls=%d ok=%d rejects=%d schema=%s tokens=%d+%d",
		rp.LLM.Calls, rp.LLM.OK, rp.Rejects, rp.LLM.SchemaMode,
		rp.LLM.PromptTok, rp.LLM.ComplTok)
	if rp.LLM.OK == 0 {
		t.Error("模型一次都没成功调用")
	}
}

// TestLLMDegradesToRules 模型全挂时，编排器必须降级到规则 Planner 而不是空跑。
func TestLLMDegradesToRules(t *testing.T) {
	srv := httptest.NewServer(target())
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	var port int
	fmtSscanf(u.Port(), &port)

	g := scope.New(scope.Manifest{Target: srv.URL, ScopeHosts: []string{"127.0.0.1"},
		AllowedPorts: []int{port}, MaxRPS: 400, AllowPrivateIPs: true})
	pl := policy.Default()
	pl.MaxRPS = 400
	pe, _ := policy.New(pl)
	rq := requester.New(g, pe, &requester.MemAudit{})
	traffic := crawl(t, srv, rq)

	msrv := fakeLLM(t, func(map[string]any) (int, string) { return 500, "model down" })
	defer msrv.Close()
	planner := llm.NewPlanner(llm.New(llm.Config{Endpoint: msrv.URL, Model: "dead"}), 40, 12)

	var sawDowngrade bool
	orch := orchestrator.New(rq, pe, planner, verify.TripleValidator{Reproduce: 2},
		orchestrator.Options{TopK: 80, Workers: 2, PerHypothesisCap: 20, FallbackToRules: true})
	orch.Sink = func(e orchestrator.Event) {
		if e.Kind == "error" && strings.Contains(e.Message, "降级") {
			sawDowngrade = true
		}
	}
	rep, err := orch.Run(traffic)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !sawDowngrade {
		t.Error("没有观察到降级事件")
	}
	if rep.Stats["hypotheses_drafted"] == 0 {
		t.Error("降级后也没产出假设 —— 系统变成了空跑")
	}
	t.Logf("降级生效：草案 %d / 通过 %d / 判定 %v",
		rep.Stats["hypotheses_drafted"], rep.Stats["hypotheses_valid"], rep.Verdicts)
}
