package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/store"
)

// 一个"像 Discuz 且漏模板"的靶场：模板明文、配置被执行、.env 被边缘拦、
// install.lock 可读，其余路径统一 200/404 兜底页（用来验证回落识别）。
func staticFixture() http.Handler {
	notFound := strings.Repeat("X", 5403) // 与真实站点的 404 页同量级
	mux := http.NewServeMux()
	mux.HandleFunc("/member.php", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><title>login</title></html>")
	})
	mux.HandleFunc("/template/default/forum/viewthread.htm", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<!--{template common/header}-->\n"+
			"<script>var fid = parseInt('$_G[fid]');</script>\n"+
			"<!--{if $modmenu['thread']}-->x<!--{/if}-->\n")
	})
	mux.HandleFunc("/config/config_global.php", func(w http.ResponseWriter, r *http.Request) {
		// PHP 被执行：正常站点对 .php 返回空正文，而不是源码
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `<title>403 Forbidden</title><p>Denied by http_custom</p><p>RuleID: 20631352</p>`)
	})
	mux.HandleFunc("/data/install.lock", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
	})
	mux.HandleFunc("/config/config_global.php.bak", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "<html><head><title>403 Forbidden</title></head><body><center><h1>403 Forbidden</h1></center><hr><center>nginx</center></body></html>")
	})
	// 兜底：首页返回带 Discuz 特征的 HTML，其余一律 404 兜底页。
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<html><head><title>home</title></head><body>Powered by Discuz!</body></html>")
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, notFound)
	})
	return mux
}

// TestRunStaticLeakEndToEnd 验证：模板源码/安装锁进结论表，
// 被 WAF 拦的 .env、被执行的 .php、404 兜底都不进结论表。
func TestRunStaticLeakEndToEnd(t *testing.T) {
	srv := httptest.NewServer(staticFixture())
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port := 0
	if _, err := fmt.Sscanf(u.Port(), "%d", &port); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	db, err := store.Open(dir, store.Meta{Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	pol, err := policy.New(policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	guard := scope.New(scope.Manifest{
		Target: srv.URL, ScopeHosts: []string{u.Hostname()},
		AllowedPorts: []int{port}, AllowedSchemes: []string{"http"},
		AllowPrivateIPs: true, MaxRPS: 1000,
	})
	rq := requester.New(guard, pol, db)
	// 与 engine.build 一致：每条出站流量都要落库，证据行号才有意义。
	rq.OnExchange = func(ex model.Exchange) int64 {
		seq, err := db.SaveExchangePhase(ex, store.PhaseProbe)
		if err != nil {
			return 0
		}
		return seq
	}

	eng := &Engine{opt: Options{Root: dir, StaticPaths: 16}}
	rt := &runtime{target: srv.URL, db: db, rq: rq, staticLeak: true, staticPaths: 16}
	traffic := []model.Exchange{{Req: model.Request{URL: srv.URL + "/member.php?mod=logging"}}}

	n := eng.runStaticLeak(context.Background(), rt, traffic)
	if n == 0 {
		t.Fatal("静态面没有产出任何结论")
	}

	fs, err := db.Findings()
	if err != nil {
		t.Fatal(err)
	}
	byURL := map[string]model.Finding{}
	for _, f := range fs {
		byURL[f.URL] = f
	}

	tmpl, ok := byURL[srv.URL+"/template/default/forum/viewthread.htm"]
	if !ok {
		t.Fatalf("模板源码泄露未落库，已有结论: %v", keys(byURL))
	}
	if tmpl.VulnClass != "info_leak" || tmpl.Severity != "medium" {
		t.Fatalf("模板结论档位不对: %s/%s", tmpl.VulnClass, tmpl.Severity)
	}
	if tmpl.Evidence.Baseline.Resp.Status != 404 {
		t.Fatalf("证据缺少 404 基线: %d", tmpl.Evidence.Baseline.Resp.Status)
	}
	// 证据行号必须指向真实报文：基线/信号都要落在 exchange 表里且互不相同。
	if tmpl.EvidenceSeq["baseline"] == 0 || tmpl.EvidenceSeq["signal"] == 0 {
		t.Fatalf("证据行号缺失: %v", tmpl.EvidenceSeq)
	}
	if tmpl.EvidenceSeq["baseline"] == tmpl.EvidenceSeq["signal"] {
		t.Fatalf("基线与信号指向同一行: %v", tmpl.EvidenceSeq)
	}
	if _, ok, err := db.ExchangeBySeq(tmpl.EvidenceSeq["signal"]); err != nil || !ok {
		t.Fatalf("信号行号在 exchange 表里不存在: %v", tmpl.EvidenceSeq["signal"])
	}
	if len(tmpl.ReplayRequest) == 0 || tmpl.ReplayRequest[0].URL != srv.URL+"/template/default/forum/viewthread.htm" {
		t.Fatalf("缺少可重放请求")
	}

	lock, ok := byURL[srv.URL+"/data/install.lock"]
	if !ok {
		t.Fatalf("install.lock 存在性未落库: %v", keys(byURL))
	}
	if lock.Severity != "low" {
		t.Fatalf("存在性结论应为 low，实际 %s", lock.Severity)
	}

	for _, bad := range []string{"/.env", "/config/config_global.php", "/config/config_global.php.bak"} {
		if f, ok := byURL[srv.URL+bad]; ok {
			t.Fatalf("%s 不应进结论表（拦截/执行/nginx拒绝），却得到 %s", bad, f.Title)
		}
	}
}

func keys(m map[string]model.Finding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
