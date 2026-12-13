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

// TestTamperValues 三件套取值：非法值是负数，对照组是合法值。
func TestTamperValues(t *testing.T) {
	cases := []struct{ orig, kind, bad, good string }{
		{"100", "money", "-100", "200"},
		{"99.5", "money", "-99.5", "199"},
		{"0", "count", "-1", "1"},
		{"3", "count", "-3", "6"},
	}
	for _, c := range cases {
		base, bad, good, ok := logic.TamperValues(c.orig, c.kind)
		if !ok {
			t.Errorf("%s 应能解析", c.orig)
			continue
		}
		if bad != c.bad {
			t.Errorf("原值 %s 的非法值应为 %s，实际 %s", c.orig, c.bad, bad)
		}
		if good == base || good == bad {
			t.Errorf("对照组 %s 与 baseline %s 重复", good, base)
		}
		t.Logf("原值 %-6s → baseline=%s signal=%s benign=%s", c.orig, base, bad, good)
	}
	if _, _, _, ok := logic.TamperValues("abc", "money"); ok {
		t.Error("非数字应该返回 ok=false")
	}
}

// TestTamperCandidates 只挑金额/数量参数，别的一律不动。
func TestTamperCandidates(t *testing.T) {
	mk := func(body string) model.Exchange {
		return model.Exchange{
			Req:  model.Request{Method: "POST", URL: "http://t/order/create", Body: []byte(body)},
			Resp: model.Response{Status: 200, Body: []byte(`{"code":0}`)},
		}
	}
	traffic := []model.Exchange{
		mk("price=100&qty=2&username=alice"),
		// GET 列表页不是业务动作，其中的 total 不该被篡改
		model.Exchange{
			Req:  model.Request{Method: "GET", URL: "http://t/list?page=1&total=5"},
			Resp: model.Response{Status: 200, Body: []byte("ok")},
		},
		// 提交接口里的 total 才是用户可提交的金额
		model.Exchange{
			Req:  model.Request{Method: "POST", URL: "http://t/order/submit", Body: []byte("total=5&note=hi")},
			Resp: model.Response{Status: 200, Body: []byte(`{"code":0}`)},
		},
	}
	flows := logic.Extract(traffic)
	cands := logic.TamperCandidates(flows)
	got := map[string]bool{}
	for _, c := range cands {
		got[strings.ToLower(c.Param)] = true
		t.Logf("候选: %s (%s) 原值 %s", c.Param, c.Kind, c.Orig)
	}
	for _, want := range []string{"price", "qty", "total"} {
		if !got[want] {
			t.Errorf("应识别 %s", want)
		}
	}
	if got["username"] || got["page"] {
		t.Errorf("不该动无关参数: %v", got)
	}
}

// TestNegativeAmountDetection 负值检测要精确，不能全文搜 "-"。
func TestNegativeAmountDetection(t *testing.T) {
	yes := []string{
		`{"code":0,"amount":-100}`,
		`{"order_amount": -99.5,"status":"created"}`,
		`{"data":{"price":-1}}`,
	}
	no := []string{
		`{"code":0,"order_id":1002,"status":"created"}`, // 没有金额字段
		`{"ts":"2026-12-12T11:00:00","ok":true}`,        // 日期里的横杠
		`{"msg":"item-1 deleted"}`,                      // 普通文本
		`{"amount":100}`,                                // 正常金额
	}
	for _, s := range yes {
		if !logic.HasNegativeAmount([]byte(s)) {
			t.Errorf("应识别出负值: %s", s)
		}
	}
	for _, s := range no {
		if logic.HasNegativeAmount([]byte(s)) {
			t.Errorf("误报: %s", s)
		}
	}
}

// TestTamperEndToEnd 端到端：price 改成负数被接受 → 确认逻辑漏洞。
func TestTamperEndToEnd(t *testing.T) {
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

	// 采集：一次带 price 的下单
	if _, err := rq.Send(model.Request{Method: "POST", URL: srv.URL + "/order/create",
		Body: []byte("item=1&price=100&qty=2"), HypothesisID: "harvest",
		Risk: model.RiskL0, Via: "proxy"}); err != nil {
		t.Fatalf("harvest: %v", err)
	}
	traffic := rq.Exchanges()
	for i := range traffic {
		traffic[i].Via = "proxy"
	}

	flows := logic.Extract(traffic)
	cands := logic.TamperCandidates(flows)
	if len(cands) == 0 {
		t.Fatal("没挑出可篡改参数")
	}
	for _, c := range cands {
		t.Logf("篡改候选: %s (%s) 原值 %s", c.Param, c.Kind, c.Orig)
	}

	// 只跑篡改，别让别的假设干扰
	ap := &autopilot.Autopilot{
		RQ: rq, Policy: pe, Planner: autopilot.RulePlanner{},
		Validator: verify.TripleValidator{Reproduce: 2},
		Recorder:  db, Store: db,
		Opts: autopilot.Opts{MaxRounds: 2, PerRound: 4, Workers: 1,
			MaxRequests: 20000, MaxSeconds: time.Minute, IdleRounds: 1,
			RepeatLimit: 2, TopK: 80, PerHypothesisCap: 20},
	}
	rep, err := ap.Run(context.Background(), traffic)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	var found *model.Finding
	for i := range rep.Findings {
		f := &rep.Findings[i]
		t.Logf("  ✔ [%s] %s", strings.ToUpper(f.VulnClass), f.Title)
		if f.VulnClass == "logic_flaw" && strings.Contains(f.Title, "price") {
			found = f
		}
	}
	if found == nil {
		for _, r := range rep.Rounds {
			t.Logf("  轮 %d: 计划 %d / 执行 %d / 通过 %d / 拒绝 %d / 跳过 %d / 失败 %d",
				r.Index, r.Planned, r.Valid, r.Passed, r.Rejected, r.Skipped, r.Failed)
		}
		t.Fatalf("未确认 price 篡改；结论 %d 条", len(rep.Findings))
	}
	t.Logf("baseline: %s", string(found.Evidence.Baseline.Resp.Body))
	t.Logf("signal  : %s", string(found.Evidence.Signal.Resp.Body))
	t.Logf("benign  : %s", string(found.Evidence.Benign.Resp.Body))
	if !strings.Contains(string(found.Evidence.Signal.Resp.Body), "-100") {
		t.Error("signal 响应里没有负值，证据不成立")
	}
}
