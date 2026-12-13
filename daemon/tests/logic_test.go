package tests

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"nutex/daemon/internal/autopilot"
	"nutex/daemon/internal/logic"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/store"
	"nutex/daemon/internal/verify"
)

// TestLogicFlowExtraction 从流量里还原业务流程。
func TestLogicFlowExtraction(t *testing.T) {
	mk := func(method, u, session string, status int, body string) model.Exchange {
		return model.Exchange{
			Req: model.Request{Method: method, URL: u, SessionID: session},
			Resp: model.Response{Status: status, Body: []byte(body)},
			TS:   time.Now(),
		}
	}
	traffic := []model.Exchange{
		mk("POST", "http://t/order/create", "role1", 200, `{"order_id":1001}`),
		mk("POST", "http://t/order/pay", "role1", 200, `{"order_id":1001,"msg":"ok"}`),
		mk("GET", "http://t/order/status?order_id=1001", "role1", 200, `{"status":"paid"}`),
		mk("POST", "http://t/order/create", "role2", 200, `{"order_id":2001}`),
		mk("GET", "http://t/static/app.js", "role1", 200, "var x=1"),
	}
	flows := logic.Extract(traffic)
	if len(flows) != 2 {
		t.Fatalf("应提取 2 条流程（按会话分组），实际 %d", len(flows))
	}
	for _, f := range flows {
		t.Logf("流程 session=%q:", f.Session)
		for _, s := range f.Steps {
			t.Logf("   %d. %s %s [%s] resource=%s",
				s.Index, s.Method, s.URL, s.Action, s.Resource)
		}
	}

	invs := logic.Candidates(flows)
	if len(invs) == 0 {
		t.Fatal("应挑出创建型不变式候选")
	}
	for _, inv := range invs {
		t.Logf("不变式 %s: %s %s", inv.Name, inv.Steps[0].Method, inv.Steps[0].URL)
	}
	// 只有 /order/create 是创建型；/order/pay 不算
	for _, inv := range invs {
		if strings.Contains(inv.Steps[0].URL, "/pay") {
			t.Errorf("支付请求不该被判为创建型: %s", inv.Steps[0].URL)
		}
	}
}

// TestSameResource 资源 ID 比对。
func TestSameResource(t *testing.T) {
	cases := []struct {
		a, b string
		same bool
	}{
		{`{"order_id":1001}`, `{"order_id":1002}`, false},
		{`{"order_id":1001}`, `{"order_id":1001}`, true},
		{`{"code":0,"msg":"ok"}`, `{"code":0,"msg":"ok"}`, true},
		{`{"code":0}`, `{"order_id":5}`, true}, // 无法比对，保守视为相同
	}
	for _, c := range cases {
		same, diff := logic.SameResource([]byte(c.a), []byte(c.b))
		if same != c.same {
			t.Errorf("%s vs %s 期望 same=%v，实际 %v（%s）", c.a, c.b, c.same, same, diff)
		} else if !same {
			t.Logf("%s vs %s → %s", c.a, c.b, diff)
		}
	}
}

// TestLogicFlawEndToEnd 端到端：重复下单 → 产生两个订单 → 确认逻辑漏洞。
func TestLogicFlawEndToEnd(t *testing.T) {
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

	// 采集：走一遍"下单 → 支付 → 查状态"的业务流
	var traffic []model.Exchange
	send := func(method, path string, body []byte) {
		if _, err := rq.Send(model.Request{Method: method, URL: srv.URL + path,
			Body: body, HypothesisID: "harvest", Risk: model.RiskL0, Via: "proxy"}); err != nil {
			t.Fatalf("harvest %s %s: %v", method, path, err)
		}
	}
	// 注意：/order/pay 会被策略引擎拦下（支付类接口默认禁测），
	// 所以业务流只走到"下单"这一步 —— 这本身也是正确行为。
	send("POST", "/order/create", []byte("item=1&qty=1"))
	send("GET", "/order/status?order_id=1001", nil)
	send("GET", "/", nil)
	traffic = rq.Exchanges()
	for i := range traffic {
		traffic[i].Via = "proxy"
	}

	flows := logic.Extract(traffic)
	t.Logf("提取到 %d 条业务流程", len(flows))
	for _, inv := range logic.Candidates(flows) {
		t.Logf("不变式候选: %s %s", inv.Steps[0].Method, inv.Steps[0].URL)
	}

	ap := &autopilot.Autopilot{
		RQ: rq, Policy: pe, Planner: autopilot.RulePlanner{},
		Validator: verify.TripleValidator{Reproduce: 2},
		Recorder:  db, Store: db,
		Opts: autopilot.Opts{MaxRounds: 2, PerRound: 8, Workers: 2,
			MaxRequests: 20000, MaxSeconds: time.Minute, IdleRounds: 1,
			RepeatLimit: 2, TopK: 80, PerHypothesisCap: 20},
	}
	rep, err := ap.Run(context.Background(), traffic)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, r := range rep.Rounds {
		t.Logf("  轮 %d: 计划 %d / 执行 %d / 通过 %d / 失败 %d",
			r.Index, r.Planned, r.Valid, r.Passed, r.Failed)
	}
	var flaw *model.Finding
	for i := range rep.Findings {
		t.Logf("  ✔ [%s] %s", strings.ToUpper(rep.Findings[i].VulnClass), rep.Findings[i].Title)
		if rep.Findings[i].VulnClass == "logic_flaw" {
			flaw = &rep.Findings[i]
		}
	}
	if flaw == nil {
		t.Fatalf("未确认逻辑漏洞；结论 %d 条", len(rep.Findings))
	}
	t.Logf("证据: baseline=%dB signal=%dB benign=%dB",
		flaw.Evidence.Baseline.Resp.Size(), flaw.Evidence.Signal.Resp.Size(),
		flaw.Evidence.Benign.Resp.Size())
	t.Logf("baseline body: %s", string(flaw.Evidence.Baseline.Resp.Body))
	t.Logf("signal   body: %s", string(flaw.Evidence.Signal.Resp.Body))
}
