package tests

import (
	"strings"
	"testing"

	"nutex/daemon/internal/fingerprint"
	"nutex/daemon/internal/model"
)

// 画像的判据必须来自证据：CMS 从 generator/路径/Cookie 推，edge 从响应头推。
func TestAssetFingerprintDiscuzBehindCloudflare(t *testing.T) {
	home := model.Exchange{
		Req: model.Request{Method: "GET", URL: "https://demo.example/"},
		Resp: model.Response{
			Status: 200,
			Headers: map[string]string{
				"content-type": "text/html; charset=utf-8",
				"server":       "cloudflare",
				"cf-ray":       "8f00-LAX",
				"set-cookie":   "discuz_2132_saltkey=abc; path=/; secure; HttpOnly\ndiscuz_2132_sid=xyz; path=/",
			},
			Body: []byte(`<html><head><title>示例论坛</title>` +
				`<meta name="generator" content="Discuz! X3.4"></head>` +
				`<body><a href="/forum.php">版块</a><a href="/home.php">空间</a>` +
				`<script src="/static/js/jquery-1.12.4.min.js"></script></body></html>`),
		},
	}
	robots := model.Exchange{
		Req:  model.Request{Method: "GET", URL: "https://demo.example/robots.txt"},
		Resp: model.Response{Status: 200, Body: []byte("User-agent: *\nDisallow: /api/\nDisallow: /data/\nSitemap: https://demo.example/sitemap.xml\n")},
	}

	a := fingerprint.Analyze("https://demo.example/", []model.Exchange{home, robots})

	if a.CMS == nil || !strings.HasPrefix(a.CMS.Name, "Discuz") {
		t.Fatalf("CMS = %+v, want Discuz!", a.CMS)
	}
	if a.CMS.Version != "3.4" {
		t.Errorf("CMS 版本 = %q, want 3.4（来自 meta generator）", a.CMS.Version)
	}
	if !strings.Contains(a.CMS.Evidence, "generator") {
		t.Errorf("证据里应写明 generator，实际 %q", a.CMS.Evidence)
	}
	if len(a.CDN) == 0 || a.CDN[0] != "Cloudflare" {
		t.Errorf("CDN = %v, want Cloudflare", a.CDN)
	}
	if a.Title != "示例论坛" {
		t.Errorf("title = %q", a.Title)
	}
	if a.Robots == nil || !a.Robots.Present || len(a.Robots.Disallows) != 2 {
		t.Fatalf("robots = %+v", a.Robots)
	}
	if a.SecurityHeaders["strict-transport-security"] != "缺失" {
		t.Errorf("未配置 HSTS 时应标 缺失，实际 %q", a.SecurityHeaders["strict-transport-security"])
	}
	// Cookie 从全站汇总：saltkey + sid，saltkey 带 HttpOnly
	if len(a.Cookies) != 2 {
		t.Fatalf("cookies = %+v, want 2 条", a.Cookies)
	}
	var salt *fingerprint.Cookie
	for i := range a.Cookies {
		if a.Cookies[i].Name == "discuz_2132_saltkey" {
			salt = &a.Cookies[i]
		}
	}
	if salt == nil || !salt.HttpOnly || !salt.Secure {
		t.Errorf("saltkey 的 HttpOnly/Secure 应被解析出来，实际 %+v", salt)
	}
	// jQuery 版本从静态资源名推
	found := false
	for _, c := range a.Components {
		if c.Name == "jQuery" && c.Version == "1.12.4" {
			found = true
		}
	}
	if !found {
		t.Errorf("components = %+v, want jQuery 1.12.4", a.Components)
	}
}

// 没有证据就不写版本，也不编 CMS。
func TestAssetFingerprintNoEvidence(t *testing.T) {
	ex := model.Exchange{
		Req:  model.Request{Method: "GET", URL: "http://127.0.0.1:18080/"},
		Resp: model.Response{Status: 200, Headers: map[string]string{"content-type": "text/html"}, Body: []byte("<html><title>t</title></html>")},
	}
	a := fingerprint.Analyze("http://127.0.0.1:18080/", []model.Exchange{ex})
	if a.CMS != nil {
		t.Errorf("没有特征时不应识别出 CMS，实际 %+v", a.CMS)
	}
	if a.Host != "127.0.0.1" || a.Port != "18080" {
		t.Errorf("host/port = %s/%s", a.Host, a.Port)
	}
}
