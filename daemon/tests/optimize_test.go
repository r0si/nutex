package tests

import (
	"net/url"
	"strings"
	"testing"

	"nutex/daemon/internal/form"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/surface"
	"nutex/daemon/internal/verify"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url %q: %v", raw, err)
	}
	return u
}

func containsStr(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// 运行配置提取：Nuxt 的内联 config 不是合法 JSON（键没引号），
// 所以只能按「键 → URL」扫，不能先 json.Unmarshal。
func TestExtractRuntimeConfigNuxt(t *testing.T) {
	html := `<html><body><script>` +
		`window.__NUXT__={};window.__NUXT__.config={public:{` +
		`SITE_URL:"https://store.example.com",` +
		`strapi:{url:"https://str.example.com",prefix:"/api",admin:"/admin"},` +
		`tawkEmbedUrl:"https://embed.tawk.to/abc/1"}}` +
		`</script></body></html>`
	base := mustURL(t, "https://store.example.com/")
	cfg := surface.ExtractRuntimeConfig(html, base)

	if cfg.Source != "nuxt" {
		t.Errorf("source = %q, want nuxt", cfg.Source)
	}
	if !containsStr(cfg.BackendHosts, "str.example.com") {
		t.Errorf("backend hosts = %v, want 包含 str.example.com", cfg.BackendHosts)
	}
	if containsStr(cfg.BackendHosts, "store.example.com") {
		t.Errorf("同源主机不该进候选: %v", cfg.BackendHosts)
	}
	if containsStr(cfg.BackendHosts, "embed.tawk.to") {
		t.Errorf("第三方噪声不该进候选: %v", cfg.BackendHosts)
	}
	if cfg.AdminPath != "/admin" {
		t.Errorf("admin = %q, want /admin", cfg.AdminPath)
	}
}

func TestExtractRuntimeConfigNext(t *testing.T) {
	html := `<script id="__NEXT_DATA__" type="application/json">` +
		`{"runtimeConfig":{"public":{"apiBase":"https://api.example.com/v1"}}}</script>`
	base := mustURL(t, "https://shop.example.com/")
	cfg := surface.ExtractRuntimeConfig(html, base)
	if cfg.Source != "next" {
		t.Errorf("source = %q, want next", cfg.Source)
	}
	if cfg.APIBase != "https://api.example.com/v1" {
		t.Errorf("api base = %q", cfg.APIBase)
	}
	if !containsStr(cfg.BackendHosts, "api.example.com") {
		t.Errorf("backend hosts = %v", cfg.BackendHosts)
	}
}

func TestExtractRuntimeConfigIgnoresForeignHosts(t *testing.T) {
	html := `<script>window.__NUXT__={};window.__NUXT__.config={public:{` +
		`ga:"https://www.googletagmanager.com/gtag/js",` +
		`cdn:"https://cdn.jsdelivr.net/npm/x"}}</script>`
	cfg := surface.ExtractRuntimeConfig(html, mustURL(t, "https://shop.example.com/"))
	if !cfg.Empty() {
		t.Errorf("应只收同注册域，实际 %+v", cfg)
	}
}

// 从调用点还原参数名：orders/get 的参数是 email，不是 orderId。
func TestContractsFromJS(t *testing.T) {
	js := `
		const a = await $fetch("/api/orders/get", { method: "GET", params: { email: b.value.trim() } });
		const c = await $fetch("/api/image", { params: { url: u } });
		const d = await fetch(` + "`/api/products/${id}`" + `);
		axios.post("/api/orders/create", { productId: id, coupon: code });
	`
	out := form.ContractsFromJS(js, "https://store.example.com")
	if len(out) == 0 {
		t.Fatal("没有提取到契约")
	}
	got := map[string][]string{}
	for _, c := range out {
		if strings.Contains(c.URL, "${") {
			t.Errorf("含模板变量的路径不该被收录: %s", c.URL)
		}
		got[c.Method+" "+c.URL] = c.Params
	}
	if params, ok := got["GET https://store.example.com/api/orders/get"]; !ok {
		t.Errorf("缺少 orders/get 契约: %+v", got)
	} else if !containsStr(params, "email") {
		t.Errorf("orders/get 参数应为 email，实际 %v", params)
	}
	if params, ok := got["POST https://store.example.com/api/orders/create"]; !ok {
		t.Errorf("缺少 orders/create 契约: %+v", got)
	} else if !containsStr(params, "productId") {
		t.Errorf("orders/create 参数应为 productId，实际 %v", params)
	}
}

// 策略黑名单收窄：查询串里的关键字不该拦住只读探测，
// 但状态变更语义的路径（/logout）即使 GET 也要拦。
func TestPolicyReadOnlyDoesNotMatchQuery(t *testing.T) {
	pe, err := policy.New(policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		req   model.Request
		allow bool
		why   string
	}{
		{model.Request{Method: "GET", URL: "http://t/api/image?path=../../../../etc/passwd", Risk: model.RiskL1}, true, "查询串里的 passwd 是只读探测"},
		{model.Request{Method: "GET", URL: "http://t/api/image?url=https://x/reset-password", Risk: model.RiskL1}, true, "查询串里的 reset-password"},
		{model.Request{Method: "GET", URL: "http://t/auth/reset-password", Risk: model.RiskL1}, true, "只读 GET 不改状态"},
		{model.Request{Method: "POST", URL: "http://t/auth/reset-password", Risk: model.RiskL1}, false, "POST 改密必须拦"},
		{model.Request{Method: "GET", URL: "http://t/logout", Risk: model.RiskL1}, false, "GET 也会登出"},
		{model.Request{Method: "POST", URL: "http://t/api/pay", Risk: model.RiskL1}, false, "支付接口"},
	}
	for _, c := range cases {
		d := pe.Decide(c.req)
		if d.Allow != c.allow {
			t.Errorf("%s %s（%s）: allow=%v rule=%s", c.req.Method, c.req.URL, c.why, d.Allow, d.Rule)
		}
	}
}

// 计划里没有带外回连时，SSRF 走「受限 SSRF」模型，而不是永远判不出来。
func TestModelForSSRFFallsBackToDeputy(t *testing.T) {
	noOOB := model.Hypothesis{VulnClass: "ssrf", TestPlan: model.TestPlan{Profile: "ssrf_v1", OOB: false}}
	if name := verify.ModelFor(noOOB).Name(); name != "ssrf_confused_deputy" {
		t.Errorf("无 OOB 的 ssrf 应走 deputy 模型，实际 %s", name)
	}
	withOOB := model.Hypothesis{VulnClass: "ssrf", TestPlan: model.TestPlan{Profile: "ssrf_v1", OOB: true}}
	if name := verify.ModelFor(withOOB).Name(); name != "ssrf" {
		t.Errorf("有 OOB 的 ssrf 应走带外模型，实际 %s", name)
	}
}

// 受限 SSRF 的因果判定：signal 200 且命中后端特征成立；
// 良性对照（非白名单 host 被拒）必须产生不同签名。
func TestDeputyPredictsBackendMarker(t *testing.T) {
	m := verify.SSRFConfusedDeputy{}
	base := model.Exchange{Resp: model.Response{Status: 200, Body: []byte("<html>no image</html>")}}
	sig := model.Exchange{Resp: model.Response{Status: 200,
		Body: []byte(`{"data":{"hasAdmin":true}} <title>Strapi Admin</title>`)}}
	d := verify.Compare(base, sig)
	ok, why := m.Predicts(d, base, sig)
	if !ok {
		t.Fatalf("应判定成立，实际 false：%s", why)
	}
	benign := model.Exchange{Resp: model.Response{Status: 400, Body: []byte(`{"statusMessage":"invalid"}`)}}
	if same := m.ControlSignature(d, base, sig) == m.ControlSignature(verify.Compare(base, benign), base, benign); same {
		t.Error("signal 与 benign 的控制签名相同，反证不成立")
	}
}

func TestClampToOrigin(t *testing.T) {
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{"/users", "https://t.example.com/users", true},
		{"https://t.example.com/x", "https://t.example.com/x", true},
		{"https://evil.example.com/x", "", false},
		{"//t.example.com/x", "", false},
		{"ftp://t.example.com/x", "", false},
	}
	for _, c := range cases {
		got, ok := surface.ClampToOrigin("https://t.example.com/base", c.raw)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("ClampToOrigin(%q) = (%q,%v), want (%q,%v)", c.raw, got, ok, c.want, c.ok)
		}
	}
}
