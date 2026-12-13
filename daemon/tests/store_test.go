package tests

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/orchestrator"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/store"
	"nutex/daemon/internal/verify"
)

// TestStoreRoundTrip 覆盖 Workspace 的基本读写与大响应体溢出。
func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(dir, store.Meta{Name: "t", Target: "http://x", ToolVersion: "test"})
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	small := model.Exchange{
		Req:  model.Request{Method: "GET", URL: "http://x/a?id=1", Risk: model.RiskL0, Via: "proxy"},
		Resp: model.Response{Status: 200, Body: []byte("hello"), URL: "http://x/a?id=1"},
		Via:  "proxy", TS: time.Now(),
	}
	bigBody := bytes.Repeat([]byte("A"), 100*1024)
	big := model.Exchange{
		Req:  model.Request{Method: "GET", URL: "http://x/big", Risk: model.RiskL0},
		Resp: model.Response{Status: 200, Body: bigBody, URL: "http://x/big"},
		Via:  "proxy", TS: time.Now(),
	}
	for _, ex := range []model.Exchange{small, big} {
		if err := db.SaveExchange(ex); err != nil {
			t.Fatalf("save exchange: %v", err)
		}
	}

	got, err := db.Exchanges(0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("期望 2 条，实际 %d", len(got))
	}
	if got[0].Req.URL != small.Req.URL || string(got[0].Resp.Body) != "hello" {
		t.Errorf("小响应往返不一致: %+v", got[0].Req.URL)
	}
	if len(got[1].Resp.Body) != len(bigBody) {
		t.Errorf("大响应溢出后读取长度不一致: %d != %d", len(got[1].Resp.Body), len(bigBody))
	}

	c := &model.Cluster{ID: "c_1", Method: "GET", URLTemplate: "http://x/a?id={num}",
		Params: []string{"id"}, Score: 6.2, Status: "new", StatusCodes: []int{200},
		LenMin: 5, LenMax: 5, RequestCount: 2, SourceHints: []string{"proxy"}}
	if err := db.SaveCluster(c); err != nil {
		t.Fatalf("save cluster: %v", err)
	}
	cs, _ := db.Clusters()
	if len(cs) != 1 || cs[0].Params[0] != "id" || cs[0].Score != 6.2 {
		t.Errorf("簇往返不一致: %+v", cs)
	}

	h := model.Hypothesis{ID: "h_1", ClusterID: "c_1", VulnClass: "sqli",
		Slot: map[string]string{"param": "id"}, Claim: "c", Rationale: "r",
		TestPlan: model.TestPlan{Action: model.ActionDifferential, Profile: "sqli_boolean_v1",
			VariantCount: 3}, Confidence: 0.5, Source: "rule"}
	if err := db.SaveHypothesis(h); err != nil {
		t.Fatalf("save hypothesis: %v", err)
	}
	if err := db.SaveVerdict("h_1", model.Verdict{Kind: model.VerdictPass,
		Reason: "ok", Checks: map[string]bool{"causal": true}}); err != nil {
		t.Fatalf("save verdict: %v", err)
	}
	sigs, err := db.TestedSignatures()
	if err != nil || !sigs["c_1|sqli"] {
		t.Errorf("已测签名不完整: %v %v", sigs, err)
	}

	f := model.Finding{ID: "f_1", HypothesisID: "h_1", ClusterID: "c_1", Title: "SQLi",
		VulnClass: "sqli", Severity: "critical", CVSS: 9.1, URL: "http://x/a?id=1'",
		Triage: "untriaged", TS: time.Now()}
	f.Evidence.Baseline = small
	f.Evidence.Signal = small
	if err := db.SaveFinding(f); err != nil {
		t.Fatalf("save finding: %v", err)
	}
	fs, _ := db.Findings()
	if len(fs) != 1 || fs[0].CVSS != 9.1 {
		t.Errorf("结论往返不一致: %+v", fs)
	}

	db.AppendAudit(model.AuditRecord{Actor: "requester", Action: "http_send",
		URL: "http://x/a", Verdict: "allow", TS: time.Now()})
	if err := db.AddNegative("c_1", "xss", "误报", "operator"); err != nil {
		t.Fatalf("negative: %v", err)
	}
	negs, _ := db.Negatives()
	if negs["c_1|xss"] != 1 {
		t.Errorf("负样本计数错误: %v", negs)
	}

	st := db.Stats()
	if st.Exchanges != 2 || st.Findings != 1 || st.Audit != 1 {
		t.Errorf("统计不一致: %+v", st)
	}
	t.Logf("Workspace %s: 流量 %d / 簇 %d / 结论 %d / 审计 %d / 库 %d bytes",
		st.Workspace, st.Exchanges, st.Clusters, st.Findings, st.Audit, st.DBBytes)
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// TestStorePersistsAcrossReopen 断点续测的核心保证：关掉进程，数据还在。
func TestStorePersistsAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(dir, store.Meta{Target: "http://x", ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	db.SaveExchange(model.Exchange{
		Req:  model.Request{Method: "GET", URL: "http://x/p?id=1", Via: "proxy"},
		Resp: model.Response{Status: 200, Body: []byte("body")}, Via: "proxy", TS: time.Now(),
	})
	db.SaveHypothesis(model.Hypothesis{ID: "h_1", ClusterID: "c_x", VulnClass: "xss",
		Slot: map[string]string{"param": "q"}})
	db.Close()

	db2, err := store.Open(dir, store.Meta{Target: "http://x"})
	if err != nil {
		t.Fatalf("重开失败: %v", err)
	}
	defer db2.Close()

	ex, err := db2.Exchanges(0)
	if err != nil || len(ex) != 1 {
		t.Fatalf("重开后流量丢失: %d %v", len(ex), err)
	}
	sigs, _ := db2.TestedSignatures()
	if !sigs["c_x|xss"] {
		t.Errorf("重开后已测签名丢失: %v", sigs)
	}
	if db2.Meta().Target != "http://x" {
		t.Errorf("Workspace 元数据丢失: %+v", db2.Meta())
	}
}

// TestResumeSkipsAlreadyTested 续测必须跳过已测组合，不重复发包。
func TestResumeSkipsAlreadyTested(t *testing.T) {
	srv := httptest.NewServer(target())
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	var port int
	fmtSscanf(u.Port(), &port)

	dir := t.TempDir()
	g := scope.New(scope.Manifest{Target: srv.URL, ScopeHosts: []string{"127.0.0.1"},
		AllowedPorts: []int{port}, MaxRPS: 400, AllowPrivateIPs: true})
	pl := policy.Default()
	pl.MaxRPS = 400
	pe, _ := policy.New(pl)

	runRound := func(resume bool) *orchestrator.Report {
		db, err := store.Open(dir, store.Meta{Target: srv.URL, ToolVersion: "test"})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer db.Close()

		skip := map[string]bool{}
		var traffic []model.Exchange
		if resume {
			traffic, _ = db.Exchanges(0)
			skip, _ = db.TestedSignatures()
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
		if !resume {
			traffic = crawl(t, srv, rq)
		}

		orch := orchestrator.New(rq, pe, nil, verify.TripleValidator{Reproduce: 2},
			orchestrator.Options{TopK: 80, Workers: 2, PerHypothesisCap: 20, Skip: skip})
		orch.Recorder = db
		rep, err := orch.Run(traffic)
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		return rep
	}

	r1 := runRound(false)
	t.Logf("第一轮: 流量 %d, 假设通过 %d, 判定 %v, 结论 %d",
		r1.Fold.RawExchanges, r1.Stats["hypotheses_valid"], r1.Verdicts, len(r1.Findings))
	if len(r1.Findings) < 3 {
		t.Fatalf("第一轮应确认至少 3 个问题，实际 %d", len(r1.Findings))
	}

	r2 := runRound(true)
	t.Logf("续测轮: 恢复流量 %d, 假设通过 %d, 续测跳过 %d, 判定 %v",
		r2.Fold.RawExchanges, r2.Stats["hypotheses_valid"],
		r2.Stats["hypotheses_skipped_resume"], r2.Verdicts)

	if r2.Fold.RawExchanges != r1.Fold.RawExchanges {
		t.Errorf("恢复的流量数不一致: %d vs %d", r2.Fold.RawExchanges, r1.Fold.RawExchanges)
	}
	if r2.Stats["hypotheses_skipped_resume"] == 0 {
		t.Error("续测没有跳过任何已测组合 —— 会重复发包")
	}
	if r2.Stats["hypotheses_valid"] != 0 {
		t.Errorf("续测不应再生成新假设，实际 %d", r2.Stats["hypotheses_valid"])
	}
	if r2.Probes != 0 {
		t.Errorf("续测不应再发主动探测请求，实际 %d", r2.Probes)
	}
}

// ── 小工具（避免在每个测试文件里重复处理 fmt.Sscanf 的返回值）

func fmtSscanf(s string, out *int) {
	n := 0
	for _, c := range strings.TrimSpace(s) {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	*out = n
}

var _ = http.MethodGet
