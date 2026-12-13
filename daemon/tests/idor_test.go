package tests

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"nutex/daemon/internal/hypothesis"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/orchestrator"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/session"
	"nutex/daemon/internal/store"
	"nutex/daemon/internal/surface"
	"nutex/daemon/internal/verify"
)

// TestSessionDiscovery 从流量里认出两个身份，并且忽略追踪类 cookie。
func TestSessionDiscovery(t *testing.T) {
	mk := func(url, cookie string) model.Exchange {
		h := map[string]string{}
		if cookie != "" {
			h["Cookie"] = cookie
		}
		return model.Exchange{
			Req:  model.Request{Method: "GET", URL: url, Headers: h},
			Resp: model.Response{Status: 200, Body: []byte("ok")},
		}
	}
	traffic := []model.Exchange{
		mk("http://t/a", "sid=AAAA1111; _ga=GA1.2.xxx; lang=zh"),
		mk("http://t/b", "sid=AAAA1111; _ga=GA1.2.yyy; lang=en"), // _ga 变了但仍是同一身份
		mk("http://t/c", "sid=BBBB2222; _ga=GA1.2.zzz"),
		mk("http://t/d", "sid=BBBB2222"),
		mk("http://t/e", ""),           // 匿名
		mk("http://t/f", "theme=dark"), // 非认证 cookie
	}

	ids := session.Discover(traffic, 2)
	if len(ids) != 2 {
		t.Fatalf("应发现 2 个身份，实际 %d: %+v", len(ids), ids)
	}
	for _, id := range ids {
		t.Logf("%s  samples=%d  hint=%s", id.Role, id.Samples, id.Hint)
		if strings.Contains(id.Headers["Cookie"], "_ga") || strings.Contains(id.Headers["Cookie"], "lang") {
			t.Errorf("噪声 cookie 未被剔除: %s", id.Headers["Cookie"])
		}
		if strings.Contains(id.Headers["Cookie"], "theme") {
			t.Errorf("非认证 cookie 被误判为身份: %s", id.Headers["Cookie"])
		}
	}

	// Match 必须能把一条请求归到正确身份 —— 越权测试的方向依赖它
	if id, ok := session.Match(map[string]string{"cookie": "sid=AAAA1111; _ga=X"}, ids); !ok ||
		id.Headers["Cookie"] != "sid=AAAA1111" {
		t.Errorf("Match 归位错误: %+v ok=%v", id, ok)
	}
	if id, ok := session.Match(map[string]string{"Cookie": "sid=BBBB2222"}, ids); !ok ||
		id.Headers["Cookie"] != "sid=BBBB2222" {
		t.Errorf("Match 归位错误: %+v ok=%v", id, ok)
	}
}

// TestIDOREndToEnd 越权闭环：发现身份 → 折叠 → 跨身份对比 → 反证 → 出结论。
func TestIDOREndToEnd(t *testing.T) {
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
	db, err := store.Open(t.TempDir(), store.Meta{Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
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

	// ── 模拟两个账号正常使用系统
	roles := map[string]string{"A": "sid=AAAA1111", "B": "sid=BBBB2222"}
	var traffic []model.Exchange
	harvest := func(u, cookie string) {
		ex, err := rq.Send(model.Request{Method: "GET", URL: u,
			Headers: map[string]string{"Cookie": cookie},
			HypothesisID: "harvest", Risk: model.RiskL0})
		if err != nil {
			t.Fatalf("harvest %s: %v", u, err)
		}
		ex.Via = "proxy"
		traffic = append(traffic, ex)
	}
	for _, u := range []string{
		srv.URL + "/api/invoice?id=1", srv.URL + "/api/invoice?id=2",
		srv.URL + "/api/invoice?id=3", srv.URL + "/api/invoice?id=4",
		srv.URL + "/api/invoice?id=5", srv.URL + "/api/invoice?id=6",
		srv.URL + "/product?id=3", srv.URL + "/search?q=abc",
	} {
		harvest(u, roles["A"])
		harvest(u, roles["B"])
	}

	// ── 身份发现
	idents := session.Discover(traffic, 2)
	if len(idents) < 2 {
		t.Fatalf("应发现至少 2 个身份，实际 %d", len(idents))
	}
	for _, id := range idents {
		t.Logf("发现身份 %s: %s", id.Role, id.Hint)
		rq.AddSession(id.Session())
	}

	// ── 折叠 + 编排
	folded := surface.Fold(traffic, 80, 0)
	hasInvoice := false
	for _, c := range folded.Clusters {
		if strings.Contains(c.URLTemplate, "/api/invoice") {
			hasInvoice = true
			t.Logf("线索: %s  params=%v score=%.1f", c.URLTemplate, c.Params, c.Score)
		}
	}
	if !hasInvoice {
		t.Fatal("/api/invoice 未被折叠进攻击面")
	}

	orch := orchestrator.New(rq, pe, nil, verify.TripleValidator{Reproduce: 2},
		orchestrator.Options{TopK: 80, Workers: 2, PerHypothesisCap: 20})
	orch.Roles = idents
	orch.Recorder = db

	rep, err := orch.Run(traffic)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	t.Logf("假设: 草案 %d / 通过 %d，判定 %v", rep.Stats["hypotheses_drafted"],
		rep.Stats["hypotheses_valid"], rep.Verdicts)
	for _, f := range rep.Findings {
		t.Logf("  ✔ [%s] %s  cvss=%.1f", strings.ToUpper(f.VulnClass), f.Title, f.CVSS)
	}

	var idor *model.Finding
	for i := range rep.Findings {
		if rep.Findings[i].VulnClass == "idor" {
			idor = &rep.Findings[i]
		}
	}
	if idor == nil {
		t.Fatalf("未确认越权；判定 %v", rep.Verdicts)
	}
	t.Logf("越权证据: baseline(所有者)=%dB signal(另一身份)=%dB benign(不存在)=%dB",
		idor.Evidence.Baseline.Resp.Size(), idor.Evidence.Signal.Resp.Size(),
		idor.Evidence.Benign.Resp.Size())
	if idor.Evidence.Benign.Resp.Status == 200 {
		t.Error("反证请求竟然也访问成功，说明靶场的权限控制没生效")
	}
	if !strings.Contains(idor.Evidence.Signal.Resp.Text(), "owner") {
		t.Error("越权取到的正文里没有资源内容")
	}

	// 结论必须落库，续测时能看到
	persisted, _ := db.Findings()
	gotIDOR := false
	for _, f := range persisted {
		if f.VulnClass == "idor" {
			gotIDOR = true
		}
	}
	if !gotIDOR {
		t.Error("越权结论没有落库")
	}
}

// TestIDORRequiresTwoRoles 只有一个身份时，不能凭猜生成越权假设。
func TestIDORRequiresTwoRoles(t *testing.T) {
	traffic := []model.Exchange{
		{Req: model.Request{Method: "GET", URL: "http://t/api/invoice?id=1",
			Headers: map[string]string{"Cookie": "sid=ONLYONE"}},
			Resp: model.Response{Status: 200, Body: []byte("x")}},
		{Req: model.Request{Method: "GET", URL: "http://t/api/invoice?id=2",
			Headers: map[string]string{"Cookie": "sid=ONLYONE"}},
			Resp: model.Response{Status: 200, Body: []byte("y")}},
	}
	clusters := surface.Cluster(traffic, false)
	idents := session.Discover(traffic, 2)
	if len(idents) != 1 {
		t.Fatalf("应只发现 1 个身份，实际 %d", len(idents))
	}
	hyps := hypothesis.PlanRuleBased(clusters, idents, 50)
	for _, h := range hyps {
		if h.VulnClass == "idor" {
			t.Fatalf("只有一个身份却生成了越权假设: %+v", h)
		}
	}
	t.Logf("单身份下生成 %d 条假设，无越权项 —— 正确", len(hyps))
}

// TestCrossSessionSchema 跨会话假设必须显式给出两个不同身份。
func TestCrossSessionSchema(t *testing.T) {
	known := map[string]bool{"c_1": true}
	base := model.Hypothesis{
		ID: "h_1", ClusterID: "c_1", VulnClass: "idor",
		Slot: map[string]string{"param": "id", "role_a": "role1", "role_b": "role2"},
		TestPlan: model.TestPlan{Action: model.ActionCrossSession,
			Profile: "idor_cross_session_v1", VariantCount: 2},
		Claim: "c", Rationale: "r", ExpectedEvidence: "e", Confidence: 0.5,
	}
	if err := hypothesis.Validate(base, known, 20); err != nil {
		t.Fatalf("合法跨会话假设被误拒: %v", err)
	}

	missing := base
	missing.Slot = map[string]string{"param": "id", "role_a": "role1"}
	if err := hypothesis.Validate(missing, known, 20); err == nil {
		t.Error("缺少 role_b 竟然通过校验")
	} else {
		t.Logf("已拦截: %v", err)
	}

	same := base
	same.Slot = map[string]string{"param": "id", "role_a": "role1", "role_b": "role1"}
	if err := hypothesis.Validate(same, known, 20); err == nil {
		t.Error("role_a == role_b 竟然通过校验")
	} else {
		t.Logf("已拦截: %v", err)
	}
}
