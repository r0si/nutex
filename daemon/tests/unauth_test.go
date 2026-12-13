package tests

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/tool"
)

func unauthCards(urls ...string) []model.ClusterCard {
	out := make([]model.ClusterCard, 0, len(urls))
	for _, u := range urls {
		out = append(out, model.ClusterCard{Method: "GET", URLTemplate: u, Score: 5})
	}
	return out
}

// TestScanUnauthFindsRealData 真接口未授权返回 JSON → 命中。
func TestScanUnauthFindsRealData(t *testing.T) {
	mux := http.NewServeMux()
	// 真接口：未授权就返回数据
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"users":[{"id":1,"email":"a@b.c","phone":"13800000000"}],"total":1}`)
	})
	// SPA 回落：任意路径都返回同一个 HTML
	const shell = `<!doctype html><html><head><title>App</title></head><body><div id="root"></div><script src="/a.js"></script></body></html>`
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, shell)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.ScanUnauth{
		RQ:        rq,
		Clamps:    func(u string) (string, bool) { return u, true },
		Endpoints: func() []model.ClusterCard { return unauthCards(srv.URL + "/api/users", srv.URL + "/dashboard") },
	})

	out := reg.Call(context.Background(), "scan_unauth", nil)
	if !out.OK {
		t.Fatalf("扫描失败: %s", out.Err)
	}
	t.Logf("%s", out.Summary)

	sc, _ := out.Data["suspect_count"].(int)
	if sc != 1 {
		t.Errorf("应命中 1 个，实际 %d", sc)
	}
	fb, _ := out.Data["fallback"].(int)
	if fb != 1 {
		t.Errorf("/dashboard 应被识别为路由回落，实际 fallback=%d", fb)
	}
}

// TestScanUnauthRejectsFallback SPA 回落不能算未授权漏洞 —— 这是最容易误报的地方。
func TestScanUnauthRejectsFallback(t *testing.T) {
	const shell = `<!doctype html><html><body><div id="app">loading</div></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, shell) // 所有路径都返回同一份
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.ScanUnauth{
		RQ:     rq,
		Clamps: func(u string) (string, bool) { return u, true },
		Endpoints: func() []model.ClusterCard {
			return unauthCards(srv.URL+"/a", srv.URL+"/b", srv.URL+"/c")
		},
	})
	out := reg.Call(context.Background(), "scan_unauth", nil)
	t.Logf("%s", out.Summary)
	if sc, _ := out.Data["suspect_count"].(int); sc != 0 {
		t.Errorf("纯 SPA 不该有命中，实际 %d", sc)
	}
	if fb, _ := out.Data["fallback"].(int); fb < 2 {
		t.Errorf("应识别出多个回落，实际 %d", fb)
	}
	hints := fmt.Sprint(out.Data["judgement_hint"])
	if !strings.Contains(hints, "SPA") {
		t.Errorf("应提示这是 SPA: %s", hints)
	}
}

// TestScanUnauthCountsDenied 401/403 计入 denied，不算可疑。
func TestScanUnauthCountsDenied(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "probe") {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":"unauthorized"}`)
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.ScanUnauth{
		RQ:     rq,
		Clamps: func(u string) (string, bool) { return u, true },
		Endpoints: func() []model.ClusterCard {
			return unauthCards(srv.URL+"/x", srv.URL+"/y")
		},
	})
	out := reg.Call(context.Background(), "scan_unauth", nil)
	t.Logf("%s", out.Summary)
	if d, _ := out.Data["denied"].(int); d != 2 {
		t.Errorf("应记 2 个拒绝，实际 %d", d)
	}
	if sc, _ := out.Data["suspect_count"].(int); sc != 0 {
		t.Errorf("401 不该算可疑，实际 %d", sc)
	}
}

// TestScanUnauthRespectsLimit 扫描数量有上限。
func TestScanUnauthRespectsLimit(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(404)
	}))
	defer srv.Close()
	rq := newTestRequester(t, srv.URL)

	var many []string
	for i := 0; i < 60; i++ {
		many = append(many, fmt.Sprintf("%s/p/%d", srv.URL, i))
	}
	reg := tool.NewRegistry()
	reg.Add(tool.ScanUnauth{
		RQ:        rq,
		Clamps:    func(u string) (string, bool) { return u, true },
		Endpoints: func() []model.ClusterCard { return unauthCards(many...) },
	})
	out := reg.Call(context.Background(), "scan_unauth", map[string]any{"limit": 5.0})
	tested, _ := out.Data["tested"].(int)
	if tested > 5 {
		t.Errorf("limit=5 却扫了 %d 个", tested)
	}
	t.Logf("%s（实际请求 %d 次，含 %d 次基线）", out.Summary, hits, 3)
}

// TestScanUnauthReplacesPlaceholders URL 模板里的占位符要能填上。
func TestScanUnauthReplacesPlaceholders(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "probe") {
			gotPath = r.URL.Path
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.ScanUnauth{
		RQ:        rq,
		Clamps:    func(u string) (string, bool) { return u, true },
		Endpoints: func() []model.ClusterCard { return unauthCards(srv.URL + "/api/user/{num}/detail") },
	})
	reg.Call(context.Background(), "scan_unauth", nil)
	if !strings.Contains(gotPath, "/api/user/1/detail") {
		t.Errorf("占位符没替换，实际 %s", gotPath)
	}
	t.Logf("实际请求路径: %s", gotPath)
}
