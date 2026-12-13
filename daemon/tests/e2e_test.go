package tests

import (
	"encoding/json"
	"fmt"
	"io"
	"html"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nutex/daemon/internal/hypothesis"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/orchestrator"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/surface"
	"nutex/daemon/internal/verify"
)

// ══════════════════════════════════════════ 假目标

var filler = strings.Repeat("<div class='row'><span>item</span><p>lorem ipsum dolor sit amet ", 40)

func vitals(n int) string { return strings.Repeat(filler, n) }

// target 带洞的靶场：SQLi / 反射 XSS / 开放重定向 / 高抖动噪音源。
func target() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/static/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("static content ", 50))
	})
	mux.HandleFunc("/product", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.Contains(id, "'") {
			fmt.Fprintf(w, "<h1>Error</h1><pre>You have an error in your SQL syntax "+
				"near '%s' at line 1</pre>", id)
			return
		}
		if strings.Contains(strings.ToUpper(id), "AND 1=2") {
			fmt.Fprint(w, "<h1>Products</h1><p>No products found.</p>")
			return
		}
		if id == "" || id == "0" {
			fmt.Fprint(w, "<h1>Products</h1><p>No products found.</p>")
			return
		}
		fmt.Fprintf(w, "<h1>Products</h1>%s<div>id=%s</div>", vitals(3), id)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		kw := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.Contains(kw, "<svg onload=") {
			fmt.Fprintf(w, `<h1>Search</h1><div class="res">%s</div>%s`, kw, vitals(1))
			return
		}
		fmt.Fprintf(w, `<h1>Search</h1><div class="res">%s</div>%s`, html.EscapeString(kw), vitals(1))
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		nxt := r.URL.Query().Get("next")
		if strings.HasPrefix(nxt, "//") || strings.HasPrefix(nxt, "http") {
			w.Header().Set("Location", nxt)
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Location", "/home")
		w.WriteHeader(http.StatusFound)
	})
	// 噪音源：反射参数，但每次正文长度随机（模拟广告位/时间戳/推荐位抖动）
	mux.HandleFunc("/random", func(w http.ResponseWriter, r *http.Request) {
		ts := r.URL.Query().Get("ts")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<h1>feed</h1><span>%s</span>%s", ts, vitals(rand.Intn(8)+1))
	})
	// 路径参数靶点
	mux.HandleFunc("/item/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/item/"), "/")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.Contains(id, "'") {
			fmt.Fprintf(w, "<h1>Error</h1><pre>SQLState[42000]: Syntax error near '%s'</pre>", id)
			return
		}
		if strings.Contains(strings.ToUpper(id), "AND 1=2") || id == "" {
			fmt.Fprint(w, "<h1>Item</h1><p>not found</p>")
			return
		}
		fmt.Fprintf(w, "<h1>Item %s</h1>%s", html.EscapeString(id), vitals(2))
	})
	mux.HandleFunc("/thread-", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		base := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/thread-"), ".html")
		tid := strings.Split(base, "-")[0]
		if strings.Contains(tid, "'") {
			fmt.Fprintf(w, "<h1>Error</h1><pre>You have an error in your SQL syntax near '%s'</pre>", tid)
			return
		}
		if strings.Contains(strings.ToUpper(tid), "AND 1=2") {
			fmt.Fprint(w, "<h1>Thread</h1><p>帖子不存在</p>")
			return
		}
		fmt.Fprintf(w, "<h1>Thread %s</h1>%s", html.EscapeString(tid), vitals(2))
	})

	// ── SSRF 靶点：服务端请求外部 URL（模拟"获取远程图片/文件"）
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if target == "" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "<h1>400</h1><p>missing url</p>")
			return
		}
		cl := &http.Client{Timeout: 3 * time.Second}
		resp, err := cl.Get(target)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprintf(w, "<h1>502</h1><p>fetch failed: %s</p>", err)
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		fmt.Fprintf(w, "<h1>远程内容</h1><pre>%s</pre>", body)
	})

	// 业务流靶点
	var orderSeq int64
	mux.HandleFunc("/order/create", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_ = r.ParseForm()
		id := atomic.AddInt64(&orderSeq, 1) + 1000
		price := r.FormValue("price")
		if price == "" {
			price = "100"
		}
		// 注意：这里刻意不校验 price —— 负数、0、超大值一律接受。
		// 这就是"金额可被篡改"的逻辑漏洞。
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"code":0,"order_id":%d,"status":"created","amount":%s}`, id, price)
	})
	mux.HandleFunc("/order/pay", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"code":0,"msg":"paid","order_id":%s}`, r.FormValue("order_id"))
	})
	mux.HandleFunc("/order/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"code":0,"order_id":%s,"status":"paid"}`, r.URL.Query().Get("order_id"))
	})

	mux.HandleFunc("/exec", func(w http.ResponseWriter, r *http.Request) {
		cmd := r.URL.Query().Get("cmd")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if strings.Contains(cmd, ";id") || strings.Contains(cmd, "|id") || strings.Contains(cmd, "$(id)") {
			fmt.Fprint(w, "uid=1000(nutex) gid=1000(nutex)\n")
			return
		}
		fmt.Fprintf(w, "command accepted: %s", cmd)
	})

	mux.HandleFunc("/api/v1/user/list", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"code": 0,
			"data": []map[string]any{{"uid": 1, "mail": "a@x.com"}}})
	})
	// 越权靶点：资源 1-3 属于 A，4-6 属于 B；服务端只校验登录不校验归属
	mux.HandleFunc("/api/invoice", func(w http.ResponseWriter, r *http.Request) {
		sid := ""
		if c, err := r.Cookie("sid"); err == nil {
			sid = c.Value
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if sid == "" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, "<h1>401</h1>")
			return
		}
		id := r.URL.Query().Get("id")
		n, err := strconv.Atoi(id)
		if err != nil || n < 1 || n > 6 {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "<h1>404</h1><p>invoice not found</p>")
			return
		}
		owner := "A"
		if n >= 4 {
			owner = "B"
		}
		fmt.Fprintf(w, `<h1>Invoice #%d</h1><table><tr><td>invoice_id</td><td>%d</td></tr>`+
			`<tr><td>owner</td><td>%s</td></tr><tr><td>amount</td><td>%d.00 CNY</td></tr>`+
			`</table>%s`, n, n, owner, n*137, vitals(1))
	})
	mux.HandleFunc("/user/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<h1>Invoice</h1>%s%s", vitals(2), r.URL.Path)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "<h1>404</h1>")
	})
	return mux
}

// ══════════════════════════════════════════ 工具

func newHarness(t *testing.T, srv *httptest.Server) (*scope.Guard, *policy.Engine, *requester.Requester) {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	var port int
	fmt.Sscanf(u.Port(), "%d", &port)
	g := scope.New(scope.Manifest{
		Target: srv.URL, ScopeHosts: []string{"127.0.0.1"}, AllowedPorts: []int{port},
		MaxRPS: 200, AllowPrivateIPs: true,
	})
	pe, err := policy.New(func() policy.Policy {
		p := policy.Default()
		p.MaxRPS = 400 // 测试里放大，避免 243 条 harvest 被令牌桶拖慢
		return p
	}())
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	rq := requester.New(g, pe, &requester.MemAudit{})
	return g, pe, rq
}

// crawl 模拟代理/爬虫捕获的流量。
func crawl(t *testing.T, srv *httptest.Server, rq *requester.Requester) []model.Exchange {
	t.Helper()
	var urls []struct{ u, via string }
	for i := 0; i < 200; i++ {
		urls = append(urls, struct{ u, via string }{
			fmt.Sprintf("%s/user/%d/invoice/%d%04x", srv.URL, 1000+rand.Intn(90000),
				rand.Intn(9)+1, i), "crawl"})
	}
	for i := 0; i < 20; i++ {
		urls = append(urls, struct{ u, via string }{
			fmt.Sprintf("%s/product?id=%d", srv.URL, rand.Intn(50)+1), "crawl"})
	}
	for i := 0; i < 10; i++ {
		urls = append(urls, struct{ u, via string }{
			fmt.Sprintf("%s/search?q=widget%d", srv.URL, i), "crawl"})
	}
	for i := 0; i < 6; i++ {
		urls = append(urls, struct{ u, via string }{
			fmt.Sprintf("%s/random?ts=%d%d", srv.URL, time.Now().UnixNano(), i), "crawl"})
	}
	urls = append(urls,
		struct{ u, via string }{srv.URL + "/api/v1/user/list?uid=1", "js"},
		struct{ u, via string }{srv.URL + "/redirect?next=/home", "flow"},
	)
	for _, f := range []string{"app.js", "logo.png", "style.css", "font.woff2", "main.js"} {
		urls = append(urls, struct{ u, via string }{srv.URL + "/static/" + f, "crawl"})
	}

	out := make([]model.Exchange, 0, len(urls))
	viaMap := map[string]string{}
	for _, x := range urls {
		viaMap[x.u] = x.via
		if _, err := rq.Send(model.Request{Method: "GET", URL: x.u,
			HypothesisID: "harvest", Risk: model.RiskL0}); err != nil {
			t.Fatalf("harvest %s: %v", x.u, err)
		}
	}
	// 取全部流量（含重定向中间跳）—— 真实代理抓包也是这么看的
	for _, ex := range rq.Exchanges() {
		if v, ok := viaMap[ex.Req.URL]; ok {
			ex.Via = v
		} else {
			ex.Via = "redirect"
		}
		out = append(out, ex)
	}
	return out
}

// ══════════════════════════════════════════ 测试

func TestScopeGuard(t *testing.T) {
	srv := httptest.NewServer(target())
	defer srv.Close()
	g, _, _ := newHarness(t, srv)
	u, _ := url.Parse(srv.URL)
	port := u.Port()

	cases := []struct {
		url   string
		allow bool
		why   string
	}{
		{srv.URL + "/product?id=1", true, "范围内"},
		{"http://127.0.0.1:1/x", false, "端口不在白名单"},
		{"ftp://127.0.0.1/x", false, "协议不允许"},
		{"http://evil.example.com/?r=x", false, "域外"},
		{fmt.Sprintf("http://127.0.0.1:%s/product?id=1#frag", port), true, "同源带 fragment"},
	}
	for _, c := range cases {
		err := g.Check(c.url)
		if c.allow && err != nil {
			t.Errorf("%s 应放行，却被拒: %v", c.url, err)
		}
		if !c.allow && err == nil {
			t.Errorf("%s 应拒绝，却放行（%s）", c.url, c.why)
		}
	}
}

func TestFoldCompression(t *testing.T) {
	srv := httptest.NewServer(target())
	defer srv.Close()
	_, _, rq := newHarness(t, srv)
	traffic := crawl(t, srv, rq)

	res := surface.Fold(traffic, 80, 0)
	t.Logf("原始 %d 条 → 模板 %d → 簇 %d → 选中 %d（%.1f×）耗时 %dms",
		res.Stats.RawExchanges, res.Stats.Templates, res.Stats.Clusters,
		res.Stats.Selected, res.Stats.Compression, res.Stats.DurationMs)
	for _, c := range res.Clusters {
		t.Logf("  %-12s score=%5.1f n=%-4d codes=%v  %s",
			c.ID, c.Score, c.RequestCount, c.StatusCodes, c.URLTemplate)
	}
	if res.Stats.Clusters > 20 {
		t.Fatalf("折叠效果不足：%d 个簇", res.Stats.Clusters)
	}
	for _, c := range res.Clusters {
		if strings.Contains(c.URLTemplate, "/static/") {
			t.Fatalf("静态资源未被剔除: %s", c.URLTemplate)
		}
	}
}

func TestHypothesisSchemaRejectsHallucination(t *testing.T) {
	known := map[string]bool{"c_real1": true}
	base := model.Hypothesis{
		ID: "h_x", ClusterID: "c_real1", VulnClass: "sqli",
		Slot: map[string]string{"param": "id"},
		TestPlan: model.TestPlan{Action: model.ActionDifferential,
			Profile: "sqli_boolean_v1", VariantCount: 3},
		Claim: "c", Rationale: "r", ExpectedEvidence: "e", Confidence: 0.5,
	}
	if err := hypothesis.Validate(base, known, 20); err != nil {
		t.Fatalf("合法假设被误拒: %v", err)
	}

	bad := []struct {
		name string
		mut  func(h *model.Hypothesis)
	}{
		{"伪造 cluster_id", func(h *model.Hypothesis) { h.ClusterID = "c_deadbeef" }},
		{"slot 塞 url", func(h *model.Hypothesis) { h.Slot["url"] = "http://evil.com" }},
		{"枚举外漏洞类", func(h *model.Hypothesis) { h.VulnClass = "aliens" }},
		{"画像与漏洞类不匹配", func(h *model.Hypothesis) { h.TestPlan.Profile = "xss_reflect_v1" }},
		{"画像不存在", func(h *model.Hypothesis) { h.TestPlan.Profile = "magic_v9" }},
		{"成本超上限", func(h *model.Hypothesis) {
			h.CostEstimate = map[string]int{"requests": 5000}
		}},
		{"枚举外动作", func(h *model.Hypothesis) { h.TestPlan.Action = "rm -rf /" }},
	}
	for _, b := range bad {
		h := base
		h.Slot = map[string]string{"param": "id"}
		b.mut(&h)
		if err := hypothesis.Validate(h, known, 20); err == nil {
			t.Errorf("[%s] 竟然通过了校验", b.name)
		} else {
			t.Logf("已拦截 [%s]: %v", b.name, err)
		}
	}
}

func TestPolicyBlocksDestructive(t *testing.T) {
	pe, err := policy.New(policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		req   model.Request
		allow bool
		why   string
	}{
		{model.Request{Method: "GET", URL: "http://t/product?id=1", Risk: model.RiskL1}, true, "L1 只读探测"},
		{model.Request{Method: "GET", URL: "http://t/logout", Risk: model.RiskL1}, false, "敏感路径"},
		{model.Request{Method: "POST", URL: "http://t/api/pay", Risk: model.RiskL1}, false, "支付接口黑名单"},
		{model.Request{Method: "POST", URL: "http://t/comment", Risk: model.RiskL2}, false, "L2 默认禁止"},
		{model.Request{Method: "GET", URL: "http://t/x", Risk: model.RiskL3}, false, "L3 永久禁止"},
	}
	for _, c := range cases {
		d := pe.Decide(c.req)
		if d.Allow != c.allow {
			t.Errorf("%s（%s）: 期望 allow=%v，实际 allow=%v rule=%s",
				c.req.URL, c.why, c.allow, d.Allow, d.Rule)
		}
	}
}

func TestEndToEnd(t *testing.T) {
	srv := httptest.NewServer(target())
	defer srv.Close()
	_, pe, rq := newHarness(t, srv)
	traffic := crawl(t, srv, rq)

	var events []orchestrator.Event
	orch := orchestrator.New(rq, pe, nil,
		verify.TripleValidator{Reproduce: 2}, orchestrator.DefaultOptions())
	orch.Sink = func(e orchestrator.Event) {
		events = append(events, e)
		if e.Kind == "finding" || e.Kind == "blocked" || e.Kind == "phase" {
			t.Logf("[%s] %s", e.Kind, e.Message)
		}
	}

	rep, err := orch.Run(traffic)
	if err != nil {
		t.Fatalf("orchestrator: %v", err)
	}

	t.Logf("折叠: %d → %d 簇 (%.1f×)", rep.Fold.RawExchanges, rep.Fold.Selected, rep.Fold.Compression)
	t.Logf("假设: 草案 %d / 通过 %d / 拒绝 %d",
		rep.Stats["hypotheses_drafted"], rep.Stats["hypotheses_valid"],
		rep.Stats["hypotheses_rejected"])
	t.Logf("判定: %v", rep.Verdicts)
	for _, f := range rep.Findings {
		t.Logf("  ✔ [%s] %s  cvss=%.1f  %s", strings.ToUpper(f.VulnClass), f.Title, f.CVSS, f.URL)
	}

	got := map[string]bool{}
	for _, f := range rep.Findings {
		got[f.VulnClass] = true
	}
	for _, want := range []string{"sqli", "xss", "open_redirect"} {
		if !got[want] {
			t.Errorf("应确认 %s，但未出现", want)
		}
	}
	// 噪音簇（/random，响应长度高频抖动）不得产出 finding
	for _, f := range rep.Findings {
		if strings.Contains(f.URL, "/random") {
			t.Errorf("噪音簇产出了 finding: %s", f.URL)
		}
	}
	if rep.Phase != orchestrator.PhaseReported {
		t.Errorf("最终阶段异常: %s", rep.Phase)
	}
	if rep.Requests == 0 {
		t.Error("没有任何请求记录")
	}
}
