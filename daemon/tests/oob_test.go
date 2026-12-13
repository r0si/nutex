package tests

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"nutex/daemon/internal/autopilot"
	"nutex/daemon/internal/hypothesis"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/oob"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/store"
	"nutex/daemon/internal/surface"
	"nutex/daemon/internal/verify"
)

// TestOOBServer 回调服务器的基本行为：命中、按 canary 隔离、超时不命中。
func TestOOBServer(t *testing.T) {
	s := oob.New()
	_, err := s.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动失败: %v", err)
	}
	defer s.Stop()
	t.Logf("回调地址: %s", s.BaseURL())

	// 模拟目标来敲门
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = http.Get(s.URLFor("canary-alpha") + "/probe?x=1")
		_, _ = http.Get(s.URLFor("canary-beta"))
	}()

	if rec := s.Poll("canary-alpha", 3); len(rec) == 0 {
		t.Fatal("canary-alpha 应收到回调")
	} else {
		t.Logf("canary-alpha 命中 %d 次，来源 %s", len(rec), rec[0].Remote)
	}

	// 隔离性：alpha 的回调不该出现在 beta 里（beta 自己也有一条）
	alpha := s.Poll("canary-alpha", 1)
	beta := s.Poll("canary-beta", 1)
	if len(alpha) != 1 || len(beta) != 1 {
		t.Errorf("按 canary 隔离失败: alpha=%d beta=%d", len(alpha), len(beta))
	}

	// 没人敲的 canary 超时返回空
	start := time.Now()
	if rec := s.Poll("canary-never", 1); len(rec) != 0 {
		t.Errorf("不该有回调，实际 %d 条", len(rec))
	}
	if d := time.Since(start); d < 900*time.Millisecond {
		t.Errorf("超时逻辑不生效，只等了 %s", d)
	}
	if s.HitCount() != 2 {
		t.Errorf("命中计数应为 2，实际 %d", s.HitCount())
	}
}

// TestSSRFProfileRendering {oob} 占位要被替换成真实回调地址。
func TestSSRFProfileRendering(t *testing.T) {
	prof := hypothesis.Profiles["ssrf_v1"]
	_, signal, _ := hypothesis.Render(prof, "https://x/", "abc123", "http://127.0.0.1:9999/abc123")
	if signal != "http://127.0.0.1:9999/abc123" {
		t.Errorf("{oob} 未被替换: %q", signal)
	}
	// 没有 OOB 时退化为 canary 文本，不能拼出畸形 URL
	_, signal2, _ := hypothesis.Render(prof, "https://x/", "abc123", "")
	if strings.Contains(signal2, "{oob}") {
		t.Errorf("未配置 OOB 时占位符残留: %q", signal2)
	}
	t.Logf("有 OOB: %s", signal)
	t.Logf("无 OOB: %s", signal2)
}

// TestSSRFVerdictNeedsCallback 带外类漏洞：没有回连就是 INCONCLUSIVE，不是 PASS。
func TestSSRFVerdictNeedsCallback(t *testing.T) {
	h := model.Hypothesis{
		ID: "h_test", ClusterID: "c_1", VulnClass: "ssrf",
		Slot: map[string]string{"param": "url"},
		TestPlan: model.TestPlan{Action: model.ActionDifferential,
			Profile: "ssrf_v1", VariantCount: 3, OOB: true},
	}
	base := model.Exchange{
		Req:  model.Request{URL: "http://t/fetch?url=a"},
		Resp: model.Response{Status: 502, Body: []byte("fetch failed")},
	}
	sig := model.Exchange{
		Req:  model.Request{URL: "http://t/fetch?url=b"},
		Resp: model.Response{Status: 502, Body: []byte("fetch failed")},
	}
	ben := base

	// 没有 OOB 客户端 → 无回连 → INCONCLUSIVE
	v := verify.TripleValidator{Reproduce: 2}
	got := v.Judge(h, &model.EvidenceBundle{Baseline: base, Signal: sig, Benign: &ben})
	if got.Kind != model.VerdictInconclusive {
		t.Errorf("无回连时应为 INCONCLUSIVE，实际 %s（%s）", got.Kind, got.Reason)
	} else {
		t.Logf("无回连: %s", got.Reason)
	}

	// 有回连 → PASS
	fake := &fakeOOB{hits: []model.OOBCallback{{Protocol: "http", Remote: "127.0.0.1", Path: "/abc"}}}
	v2 := verify.TripleValidator{Reproduce: 2, OOB: fake}
	got2 := v2.Judge(h, &model.EvidenceBundle{Baseline: base, Signal: sig, Benign: &ben})
	if got2.Kind != model.VerdictPass {
		t.Errorf("有回连时应为 PASS，实际 %s（%s）", got2.Kind, got2.Reason)
	} else {
		t.Logf("有回连: %s", got2.Reason)
	}
}

type fakeOOB struct {
	mu   sync.Mutex
	hits []model.OOBCallback
}

func (f *fakeOOB) Poll(canary string, timeoutSec int) []model.OOBCallback {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits
}

// TestSSRFEndToEnd 端到端：fixture 的服务端请求 → 打到 OOB → 验证 PASS。
func TestSSRFEndToEnd(t *testing.T) {
	srv := httptest.NewServer(target())
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	var port int
	fmtSscanf(u.Port(), &port)

	oobSrv := oob.New()
	_, err := oobSrv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("OOB 启动失败: %v", err)
	}
	defer oobSrv.Stop()
	t.Logf("OOB 回调地址: %s", oobSrv.BaseURL())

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

	// 采集 /fetch 页面
	var traffic []model.Exchange
	for _, p := range []string{"/fetch?url=https%3A%2F%2Fexample.com", "/product?id=1"} {
		if _, err := rq.Send(model.Request{Method: "GET", URL: srv.URL + p,
			HypothesisID: "harvest", Risk: model.RiskL0, Via: "proxy"}); err != nil {
			t.Fatalf("harvest: %v", err)
		}
	}
	traffic = rq.Exchanges()
	for i := range traffic {
		traffic[i].Via = "proxy"
	}

	folded := surface.Fold(traffic, 80, 0)
	found := false
	for _, c := range folded.Clusters {
		for _, p := range c.Params {
			if p == "url" {
				found = true
				t.Logf("SSRF 候选簇: %s %v", c.URLTemplate, c.Params)
			}
		}
	}
	if !found {
		t.Fatal("折叠结果里没有 url 参数簇")
	}

	ap := &autopilot.Autopilot{
		RQ: rq, Policy: pe, Planner: autopilot.RulePlanner{},
		Validator: verify.TripleValidator{Reproduce: 2, OOB: oobSrv},
		Recorder:  db, Store: db, OOBBase: oobSrv.BaseURL(),
		Opts: autopilot.Opts{MaxRounds: 2, PerRound: 8, Workers: 2,
			MaxRequests: 20000, MaxSeconds: time.Minute, IdleRounds: 1,
			RepeatLimit: 2, TopK: 80, PerHypothesisCap: 20},
	}
	rep, err := ap.Run(context.Background(), traffic)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, r := range rep.Rounds {
		t.Logf("  轮 %d: 计划 %d / 执行 %d / 通过 %d / 失败 %d / 不确定 %d",
			r.Index, r.Planned, r.Valid, r.Passed, r.Failed, r.Inconcl)
	}
	if exs, err := db.ProbeExchanges(30); err == nil {
		for _, e := range exs {
			if strings.Contains(e.Req.URL, "fetch") {
				t.Logf("  probe: %s → %d %dB", e.Req.URL, e.Resp.Status, e.Size())
			}
		}
	}
	if recs, err := db.Audit(80); err == nil {
		for _, r := range recs {
			if r.Verdict == "deny" {
				t.Logf("  被拦: %s %s %s", r.Action, r.URL, r.Rule)
			}
		}
	}
	t.Logf("OOB 收到 %d 次回调，停止：%s", oobSrv.HitCount(), rep.StopReason)
	for _, f := range rep.Findings {
		t.Logf("  ✔ [%s] %s", strings.ToUpper(f.VulnClass), f.Title)
	}
	hit := false
	for _, f := range rep.Findings {
		if f.VulnClass == "ssrf" {
			hit = true
			if len(f.Evidence.OOBCallbacks) == 0 {
				t.Error("SSRF 结论里没有回连证据")
			}
		}
	}
	if !hit {
		t.Errorf("没有确认 SSRF；OOB 命中 %d 次", oobSrv.HitCount())
	}
}
