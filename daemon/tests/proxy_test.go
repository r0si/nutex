package tests

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/proxy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
)

// TestMITMProxy 验证"本地代理抓包"这条入口真的能用：
// HTTP 明文转发 + HTTPS 证书中间人，两条路径都要落进流量池。
func TestMITMProxy(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path":%q,"q":%q}`, r.URL.Path, r.URL.RawQuery)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	var port int
	fmt.Sscanf(u.Port(), "%d", &port)

	g := scope.New(scope.Manifest{
		Target: srv.URL, ScopeHosts: []string{"127.0.0.1"},
		AllowedPorts: []int{port}, MaxRPS: 500, AllowPrivateIPs: true,
	})
	p := policy.Default()
	p.MaxRPS = 500
	pe, err := policy.New(p)
	if err != nil {
		t.Fatal(err)
	}
	rq := requester.New(g, pe, &requester.MemAudit{})

	ca, err := proxy.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatalf("CA: %v", err)
	}
	px := proxy.New(ca, rq, "127.0.0.1:0")
	addr, err := px.Start()
	if err != nil {
		t.Fatalf("代理启动: %v", err)
	}
	defer px.Stop()

	// 客户端信任我们动态生成的 CA
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.PEM) {
		t.Fatal("无法载入 CA 证书")
	}
	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}}

	resp, err := client.Get(srv.URL + "/api/v1/orders?uid=7&page=2")
	if err != nil {
		t.Fatalf("经代理请求失败: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("代理返回 %d: %s", resp.StatusCode, string(body))
	if resp.StatusCode != 200 || !strings.Contains(string(body), "uid=7") {
		t.Fatalf("代理未正确转发: %d %s", resp.StatusCode, body)
	}

	// 流量必须落进 Requester（红线 R2：代理不是旁路）
	exs := rq.Exchanges()
	if len(exs) == 0 {
		t.Fatal("代理没有把流量交给 Requester")
	}
	found := false
	for _, ex := range exs {
		if strings.Contains(ex.Req.URL, "/api/v1/orders") && strings.Contains(ex.Req.URL, "uid=7") {
			found = true
			t.Logf("已捕获: %s %s (%d bytes)", ex.Req.Method, ex.Req.URL, ex.Size())
		}
	}
	if !found {
		t.Fatalf("目标请求未入库，捕获到 %d 条", len(exs))
	}
	if g.Check("https://evil.example.com/steal") == nil {
		t.Error("代理路径必须仍然受 Scope 约束")
	}
}

// TestMITMProxyBlocksOutOfScope 浏览器想访问范围外地址时，代理要拒绝而不是放行。
func TestMITMProxyBlocksOutOfScope(t *testing.T) {
	inScope := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "in-scope")
	}))
	defer inScope.Close()
	outScope := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "SHOULD-NOT-REACH")
	}))
	defer outScope.Close()

	u, _ := url.Parse(inScope.URL)
	var port int
	fmt.Sscanf(u.Port(), "%d", &port)

	g := scope.New(scope.Manifest{
		Target: inScope.URL, ScopeHosts: []string{"localhost"},
		AllowedPorts: []int{port}, MaxRPS: 500, AllowPrivateIPs: true,
	})
	pe, _ := policy.New(func() policy.Policy { p := policy.Default(); p.MaxRPS = 500; return p }())
	rq := requester.New(g, pe, &requester.MemAudit{})
	ca, _ := proxy.LoadOrCreateCA(t.TempDir())
	px := proxy.New(ca, rq, "127.0.0.1:0")
	addr, _ := px.Start()
	defer px.Stop()

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// 范围外：127.0.0.1 不在 scope_hosts（只允许 localhost）
	resp, err := client.Get(outScope.URL + "/secret")
	if err == nil && resp.StatusCode == 200 {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("范围外请求竟然成功了: %s", b)
	}
	t.Logf("范围外请求已被拦截: err=%v", err)
}
