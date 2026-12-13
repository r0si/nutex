package tests

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"nutex/daemon/internal/autopilot"
	"nutex/daemon/internal/hypothesis"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/session"
	"nutex/daemon/internal/store"
	"nutex/daemon/internal/verify"
)

func autoHarness(t *testing.T) (*httptest.Server, *requester.Requester, *policy.Engine,
	*store.DB, *autopilot.Autopilot, []session.Ident, []model.Exchange) {
	t.Helper()
	srv := httptest.NewServer(target())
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
	rq := requester.New(g, pe, db)
	rq.OnExchange = func(ex model.Exchange) int64 {
		phase := store.PhaseProbe
		if ex.Req.HypothesisID == "proxy" || ex.Req.HypothesisID == "harvest" {
			phase = store.PhaseHarvest
		}
		seq, _ := db.SaveExchangePhase(ex, phase)
		return seq
	}

	// 双身份流量（越权需要）
	var traffic []model.Exchange
	for _, ck := range []string{"sid=AAAA1111", "sid=BBBB2222"} {
		for _, p := range []string{"/api/invoice?id=1", "/api/invoice?id=2",
			"/product?id=3", "/search?q=abc", "/redirect?next=/home"} {
			if _, err := rq.Send(model.Request{Method: "GET", URL: srv.URL + p,
				Headers: map[string]string{"Cookie": ck},
				HypothesisID: "harvest", Risk: model.RiskL0, Via: "proxy"}); err != nil {
				t.Fatalf("harvest: %v", err)
			}
		}
	}
	traffic = rq.Exchanges()
	for i := range traffic {
		traffic[i].Via = "proxy"
	}
	idents := session.Discover(traffic, 2)
	for _, id := range idents {
		rq.AddSession(id.Session())
	}

	ap := &autopilot.Autopilot{
		RQ: rq, Policy: pe, Planner: autopilot.RulePlanner{},
		Validator: verify.TripleValidator{Reproduce: 2},
		Recorder:  db,
		Store:     db,
		Roles:     idents,
		Opts: autopilot.Opts{
			MaxRounds: 5, PerRound: 6, Workers: 2, MaxRequests: 20000,
			MaxSeconds: time.Minute, IdleRounds: 2, RepeatLimit: 2,
			TopK: 80, PerHypothesisCap: 20,
		},
	}
	ap.SeedTested(nil)
	return srv, rq, pe, db, ap, idents, traffic
}

// TestAutopilotMultiRound 自主循环会跑多轮、有记忆、能自停。
func TestAutopilotMultiRound(t *testing.T) {
	srv, _, _, db, ap, _, traffic := autoHarness(t)
	defer srv.Close()
	defer db.Close()

	rep, err := ap.Run(context.Background(), traffic)
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	t.Logf("停止原因: %s", rep.StopReason)
	for _, r := range rep.Rounds {
		t.Logf("  轮 %d: 计划 %d / 执行 %d / 通过 %d / 失败 %d / 不确定 %d / 新增 %d",
			r.Index, r.Planned, r.Valid, r.Passed, r.Failed, r.Inconcl, r.NewFindings)
	}
	t.Logf("记忆: 确认 %d / 排除 %d / 不稳定 %d",
		rep.Memory.ConfirmedCount, rep.Memory.ExcludedCount, rep.Memory.UnstableCount)
	for _, f := range rep.Findings {
		t.Logf("  ✔ [%s] %s", strings.ToUpper(f.VulnClass), f.Title)
	}

	if len(rep.Rounds) < 1 {
		t.Fatal("至少应该跑一轮")
	}
	if rep.StopReason == "" {
		t.Error("没有停止原因 —— 自主循环必须能解释自己为什么停")
	}
	if len(rep.Findings) < 2 {
		t.Errorf("应确认至少 2 个问题，实际 %d", len(rep.Findings))
	}
	// 记忆必须被写进去
	if rep.Memory.ConfirmedCount != len(rep.Findings) {
		t.Errorf("记忆与结论数不一致: %d vs %d", rep.Memory.ConfirmedCount, len(rep.Findings))
	}
	// 同一组合不该在多轮里重复执行
	seen := map[string]bool{}
	dupes := 0
	for _, f := range rep.Findings {
		k := f.ClusterID + "|" + f.VulnClass
		if seen[k] {
			dupes++
		}
		seen[k] = true
	}
	if dupes > 0 {
		t.Errorf("有 %d 条重复结论", dupes)
	}
}

// TestAutopilotStopsOnIdle 连续两轮无新增就停，不会空转。
func TestAutopilotStopsOnIdle(t *testing.T) {
	srv, _, _, db, ap, _, traffic := autoHarness(t)
	defer srv.Close()
	defer db.Close()

	ap.Opts.IdleRounds = 1
	ap.Opts.MaxRounds = 10
	rep, err := ap.Run(context.Background(), traffic)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(rep.Rounds) >= 10 {
		t.Errorf("应该在空闲轮后自停，实际跑满 %d 轮", len(rep.Rounds))
	}
	t.Logf("跑了 %d 轮后停止：%s", len(rep.Rounds), rep.StopReason)
	if !strings.Contains(rep.StopReason, "无新增") && !strings.Contains(rep.StopReason, "没有可用") &&
		!strings.Contains(rep.StopReason, "测尽") {
		t.Errorf("停止原因不像空闲自停: %s", rep.StopReason)
	}
}

// TestAutopilotRespectsBudget 请求预算耗尽要立刻停。
func TestAutopilotRespectsBudget(t *testing.T) {
	srv, rq, _, db, ap, _, traffic := autoHarness(t)
	defer srv.Close()
	defer db.Close()

	base := rq.RequestCount()
	ap.Opts.MaxRequests = base + 6 // 只够跑一两条
	ap.Opts.MaxRounds = 10
	rep, err := ap.Run(context.Background(), traffic)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	used := rep.Requests - base
	t.Logf("预算 %d，实际探测用掉 %d 个请求，停止原因：%s",
		ap.Opts.MaxRequests-base, used, rep.StopReason)
	if used > 12 {
		t.Errorf("预算 6 个请求却发了 %d 个 —— 预算没兜住", used)
	}
}

// TestAutopilotResumeNoNewRequests 预置已测组合后，续测不应再发探测请求。
func TestAutopilotResumeNoNewRequests(t *testing.T) {
	srv, rq, _, db, ap, _, traffic := autoHarness(t)
	defer srv.Close()
	defer db.Close()

	rep1, err := ap.Run(context.Background(), traffic)
	if err != nil {
		t.Fatalf("run1: %v", err)
	}
	if len(rep1.Findings) == 0 {
		t.Fatal("第一轮应产出结论")
	}

	// 第二轮：把第一轮测过的全预置成"已测"
	sigs, _ := db.TestedSignatures()
	before := rq.RequestCount()

	ap2 := &autopilot.Autopilot{
		RQ: rq, Policy: ap.Policy, Planner: autopilot.RulePlanner{},
		Validator: verify.TripleValidator{Reproduce: 2}, Recorder: db,
		Roles: ap.Roles, Opts: ap.Opts,
	}
	ap2.SeedTested(sigs)
	rep2, err := ap2.Run(context.Background(), traffic)
	if err != nil {
		t.Fatalf("run2: %v", err)
	}
	used := rq.RequestCount() - before
	t.Logf("续测：已测组合 %d 个，新发请求 %d 个，停止原因：%s", len(sigs), used, rep2.StopReason)
	if used > 0 {
		t.Errorf("续测不应再发请求，实际 %d", used)
	}
}

var _ = hypothesis.Validate
