package tests

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"nutex/daemon/internal/autopilot"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/store"
	"nutex/daemon/internal/verify"
)

func TestCommandInjectionCausalModel(t *testing.T) {
	h := model.Hypothesis{VulnClass: "cmd_injection", TestPlan: model.TestPlan{Profile: "cmd_injection_v1"}}
	base := model.Exchange{Resp: model.Response{Status: 200, Headers: map[string]string{"content-type": "text/plain"}, Body: []byte("command accepted: status")}}
	sig := model.Exchange{Resp: model.Response{Status: 200, Headers: map[string]string{"content-type": "text/plain"}, Body: []byte("uid=1000(nutex) gid=1000(nutex)\n")}}
	ben := model.Exchange{Resp: model.Response{Status: 200, Headers: map[string]string{"content-type": "text/plain"}, Body: []byte("command accepted: status;echo-nutex-benign")}}
	v := verify.TripleValidator{Reproduce: 1}
	got := v.Judge(h, &model.EvidenceBundle{Baseline: base, Signal: sig, Benign: &ben})
	if got.Kind != model.VerdictPass {
		t.Fatalf("命令输出特征应确认，实际 %s: %s", got.Kind, got.Reason)
	}
}

func TestCommandInjectionEndToEnd(t *testing.T) {
	srv := httptest.NewServer(target())
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port := 0
	fmtSscanf(u.Port(), &port)
	g := scope.New(scope.Manifest{Target: srv.URL, ScopeHosts: []string{"127.0.0.1"}, AllowedPorts: []int{port}, AllowPrivateIPs: true, MaxRPS: 200})
	pl := policy.Default()
	pl.MaxRPS = 200
	pe, _ := policy.New(pl)
	db, _ := store.Open(t.TempDir(), store.Meta{Target: srv.URL})
	defer db.Close()
	rq := requester.New(g, pe, db)
	rq.OnExchange = func(ex model.Exchange) int64 { seq, _ := db.SaveExchangePhase(ex, store.PhaseProbe); return seq }
	if _, err := rq.Send(model.Request{Method: "GET", URL: srv.URL + "/exec?cmd=status", HypothesisID: "harvest", Risk: model.RiskL0}); err != nil {
		t.Fatal(err)
	}
	traffic := rq.Exchanges()
	ap := &autopilot.Autopilot{
		RQ: rq, Policy: pe, Planner: autopilot.RulePlanner{}, Validator: verify.TripleValidator{Reproduce: 1}, Recorder: db, Store: db,
		Opts: autopilot.Opts{MaxRounds: 1, PerRound: 8, Workers: 1, MaxRequests: 100, MaxSeconds: time.Minute, IdleRounds: 1, RepeatLimit: 2, TopK: 20, PerHypothesisCap: 20},
	}
	rep, err := ap.Run(context.Background(), traffic)
	if err != nil { t.Fatal(err) }
	found := false
	for _, f := range rep.Findings {
		if f.VulnClass == "cmd_injection" { found = true; t.Logf("确认: %s", f.Title) }
	}
	if !found { t.Fatalf("未确认命令注入，结论=%d", len(rep.Findings)) }
	_ = strings.TrimSpace
}
