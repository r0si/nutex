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
	"nutex/daemon/internal/surface"
	"nutex/daemon/internal/verify"
)

// TestPathParamRegistered 折叠层要把路径动态段登记成 path:N。
func TestPathParamRegistered(t *testing.T) {
	cases := []struct {
		url    string
		params []string
	}{
		{"http://t/item/123", []string{"path:1"}},
		{"http://t/api/user/88/detail", []string{"path:2"}},
		{"http://t/thread-12345-1-1.html", []string{"path:0"}},
		{"http://t/api/order?id=5", []string{"id"}},
		{"http://t/static/app.js", nil},
	}
	for _, c := range cases {
		_, params := surface.NormalizeURL(c.url)
		if strings.Join(params, ",") != strings.Join(c.params, ",") {
			t.Errorf("%s 期望参数 %v，实际 %v", c.url, c.params, params)
		} else {
			t.Logf("%-34s → %v", c.url, params)
		}
	}
}

// TestPathParamFill 替换的是段里的数字，保留周边结构。
//
// 这是这一层最容易做错的地方：整段替换会让目标认不出页面，
// 测出来全是 404，看起来"没有漏洞"其实是被自己测瞎了。
func TestPathParamFill(t *testing.T) {
	cases := []struct {
		url, param, value, want string
	}{
		{"http://t/item/123", "path:1", "1 AND 1=2", "http://t/item/1%20AND%201=2"},
		{"http://t/thread-12345-1-1.html", "path:0", "1 AND 1=2",
			"http://t/thread-1%20AND%201=2-1-1.html"},
		{"http://t/api/user/88/detail", "path:2", "99'", "http://t/api/user/99%27/detail"},
	}
	for _, c := range cases {
		ex := model.Exchange{Req: model.Request{Method: "GET", URL: c.url}}
		req, err := hypothesis.Fill(ex, c.param, c.value)
		if err != nil {
			t.Errorf("%s / %s 替换失败: %v", c.url, c.param, err)
			continue
		}
		if req.URL != c.want {
			t.Errorf("%s\n  期望 %s\n  实际 %s", c.url, c.want, req.URL)
		} else {
			t.Logf("%-34s → %s", c.url, req.URL)
		}
	}
}

// TestPathParamFillRejects 没有数字的段不该硬塞 payload。
func TestPathParamFillRejects(t *testing.T) {
	ex := model.Exchange{Req: model.Request{URL: "http://t/hello/world"}}
	if _, err := hypothesis.Fill(ex, "path:0", "1'"); err == nil {
		t.Error("没有数字的段竟然替换成功了")
	}
	ex2 := model.Exchange{Req: model.Request{URL: "http://t/item/5"}}
	if _, err := hypothesis.Fill(ex2, "path:9", "1'"); err == nil {
		t.Error("越界的段索引竟然替换成功了")
	}
}

// TestPathParamEndToEnd 端到端：折叠出 path:0 → 生成假设 → 执行 → 确认。
func TestPathParamEndToEnd(t *testing.T) {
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

	// 采集路径参数页面
	var traffic []model.Exchange
	for _, p := range []string{"/item/123", "/item/456", "/thread-12345-1-1.html",
		"/product?id=1", "/search?q=x"} {
		if _, err := rq.Send(model.Request{Method: "GET", URL: srv.URL + p,
			HypothesisID: "harvest", Risk: model.RiskL0, Via: "proxy"}); err != nil {
			t.Fatalf("harvest %s: %v", p, err)
		}
	}
	traffic = rq.Exchanges()
	for i := range traffic {
		traffic[i].Via = "proxy"
	}

	// 折叠结果里必须有 path 参数
	folded := surface.Fold(traffic, 80, 0)
	var pathClusters []string
	for _, c := range folded.Clusters {
		for _, p := range c.Params {
			if hypothesis.IsPathParam(p) {
				pathClusters = append(pathClusters, c.URLTemplate+" ["+p+"]")
			}
		}
	}
	if len(pathClusters) == 0 {
		t.Fatal("折叠结果里没有路径参数簇")
	}
	for _, s := range pathClusters {
		t.Logf("路径参数簇: %s", s)
	}

	// 跑自主循环
	idents := session.Discover(traffic, 2)
	ap := &autopilot.Autopilot{
		RQ: rq, Policy: pe, Planner: autopilot.RulePlanner{},
		Validator: verify.TripleValidator{Reproduce: 2}, Recorder: db, Store: db,
		Roles: idents,
		Opts: autopilot.Opts{MaxRounds: 3, PerRound: 8, Workers: 2,
			MaxRequests: 20000, MaxSeconds: time.Minute, IdleRounds: 1,
			RepeatLimit: 2, TopK: 80, PerHypothesisCap: 20},
	}
	rep, err := ap.Run(context.Background(), traffic)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, r := range rep.Rounds {
		t.Logf("  轮 %d: 计划 %d / 执行 %d / 通过 %d", r.Index, r.Planned, r.Valid, r.Passed)
	}
	found := false
	for _, f := range rep.Findings {
		t.Logf("  ✔ [%s] %s", strings.ToUpper(f.VulnClass), f.Title)
		if strings.Contains(f.Title, "path:") || strings.Contains(f.URL, "/item/") ||
			strings.Contains(f.URL, "/thread-") {
			found = true
		}
	}
	if !found {
		t.Errorf("没有确认路径参数上的漏洞；结论 %d 条", len(rep.Findings))
	}
}

var _ = model.Finding{}
