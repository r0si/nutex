package leak

import (
	"strings"
	"testing"

	"nutex/daemon/internal/model"
)

func ex(status int, body string) model.Exchange {
	return model.Exchange{Resp: model.Response{Status: status, Body: []byte(body)}}
}

func cand(class Class, path string) Candidate {
	return Candidate{Path: path, Class: class, Title: "t"}
}

func TestPlanDiscuzCoversDefaultAndLiveTheme(t *testing.T) {
	plan := Plan("discuz", []string{"comiis_example"}, 20)
	paths := map[string]Class{}
	for _, c := range plan {
		paths[c.Path] = c.Class
	}
	for _, want := range []string{
		"/template/default/forum/viewthread.htm",
		"/template/comiis_example/forum/viewthread.htm",
		"/.env",
		"/config/config_global.php.bak",
		"/data/install.lock",
	} {
		if _, ok := paths[want]; !ok {
			t.Fatalf("discuz 计划缺少 %s", want)
		}
	}
	if paths["/template/default/forum/viewthread.htm"] != ClassTemplate {
		t.Fatalf("模板路径的类别不对")
	}
}

func TestPlanLimitAndDedup(t *testing.T) {
	plan := Plan("discuz", []string{"default", "default"}, 5)
	if len(plan) != 5 {
		t.Fatalf("limit 未生效: %d", len(plan))
	}
	seen := map[string]bool{}
	for _, c := range plan {
		if seen[c.Path] {
			t.Fatalf("重复候选: %s", c.Path)
		}
		seen[c.Path] = true
	}
}

func TestDetectDiscuz(t *testing.T) {
	traffic := []model.Exchange{{Req: model.Request{URL: "https://x/member.php?mod=logging"}}}
	if got := Detect(traffic); got != "discuz" {
		t.Fatalf("Discuz 画像识别失败: %s", got)
	}
	if got := Detect(nil); got != "generic" {
		t.Fatalf("空流量应为 generic: %s", got)
	}
}

func TestThemesFrom(t *testing.T) {
	traffic := []model.Exchange{
		{Req: model.Request{URL: "https://x/template/comiis_example/image/a.js"}},
		{Req: model.Request{URL: "https://x/template/comiis_example/image/b.js"}},
		{Req: model.Request{URL: "https://x/other"}},
	}
	got := ThemesFrom(traffic)
	if len(got) != 1 || got[0] != "comiis_example" {
		t.Fatalf("主题还原错误: %v", got)
	}
}

func TestClassifyTemplateSourceLeak(t *testing.T) {
	body := "<!--{template common/header}-->\n<script>var fid = parseInt('$_G[fid]');</script>\n<!--{if $x}-->{template x}<!--{/if}-->"
	v := Classify(cand(ClassTemplate, "/template/default/forum/viewthread.htm"), ex(200, body), model.Exchange{})
	if v.Kind != KindLeak {
		t.Fatalf("模板源码应判定为泄露: %s / %s", v.Kind, v.Reason)
	}
	if v.Markers["<!--{"] == 0 || v.Markers["$_G["] == 0 {
		t.Fatalf("标记计数不对: %v", v.Markers)
	}
}

func TestClassifyFallbackPageIsNotLeak(t *testing.T) {
	// 站点把不存在的路径 200 成同一个 404 页：与基线同长，必须判回落。
	page := strings.Repeat("x", 5403)
	v := Classify(cand(ClassTemplate, "/template/default/forum/viewthread.htm"),
		ex(200, page), ex(404, page))
	if v.Kind != KindFallback {
		t.Fatalf("200 回落不应算泄露: %s / %s", v.Kind, v.Reason)
	}
}

func TestClassifyConfigPHPExecuted(t *testing.T) {
	v := Classify(cand(ClassConfigPHP, "/config/config_global.php"), ex(200, ""), model.Exchange{})
	if v.Kind != KindNone {
		t.Fatalf("PHP 执行后空响应不应算泄露: %s", v.Kind)
	}
	if !strings.Contains(v.Reason, "PHP 已执行") {
		t.Fatalf("原因应说明 PHP 已执行: %s", v.Reason)
	}
}

func TestClassifyConfigPHPSource(t *testing.T) {
	body := "<?php\n$dbhost = 'localhost';\n$db = array();\ndefine('IN_DISCUZ', true);\n"
	v := Classify(cand(ClassConfigPHP, "/config/config_global.php"), ex(200, body), model.Exchange{})
	if v.Kind != KindLeak {
		t.Fatalf("明文 PHP 配置应判定泄露: %s / %s", v.Kind, v.Reason)
	}
}

func TestClassifyEnv(t *testing.T) {
	body := "APP_ENV=production\nDB_HOST=127.0.0.1\n"
	v := Classify(cand(ClassEnv, "/.env"), ex(200, body), model.Exchange{})
	if v.Kind != KindLeak {
		t.Fatalf(".env 应判定泄露: %s", v.Kind)
	}
}

func TestClassifyVCS(t *testing.T) {
	body := "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
	v := Classify(cand(ClassVCS, "/.git/config"), ex(200, body), model.Exchange{})
	if v.Kind != KindLeak {
		t.Fatalf(".git/config 应判定泄露: %s", v.Kind)
	}
}

func TestClassifyWAFBlocked(t *testing.T) {
	body := `<title>403 Forbidden</title><p>Denied by http_custom</p><p>RuleID: 20631352</p>`
	v := Classify(cand(ClassEnv, "/.env"), ex(403, body), model.Exchange{})
	if v.Kind != KindBlocked {
		t.Fatalf("403 应判拦截: %s", v.Kind)
	}
	if !strings.Contains(v.Reason, "WAF") {
		t.Fatalf("应识别为 WAF 拦截: %s", v.Reason)
	}
}

func TestClassifyNginxBlocked(t *testing.T) {
	body := "<html>\n<head><title>403 Forbidden</title></head>\n<body>\n<center><h1>403 Forbidden</h1></center>\n<hr><center>nginx</center>\n"
	v := Classify(cand(ClassDir, "/install/"), ex(403, body), model.Exchange{})
	if v.Kind != KindBlocked || !strings.Contains(v.Reason, "nginx") {
		t.Fatalf("nginx 403 应单独标注: %s / %s", v.Kind, v.Reason)
	}
}

func TestClassifyDirNoListing(t *testing.T) {
	v := Classify(cand(ClassDir, "/data/cache/"), ex(200, ""), model.Exchange{})
	if v.Kind != KindExistence {
		t.Fatalf("空目录 200 应为存在性: %s / %s", v.Kind, v.Reason)
	}
}

func TestClassifyDirListing(t *testing.T) {
	body := "<html><head><title>Index of /data/backup</title></head><body>...</body></html>"
	v := Classify(cand(ClassDir, "/data/backup/"), ex(200, body), model.Exchange{})
	if v.Kind != KindLeak {
		t.Fatalf("目录列表应判泄露: %s / %s", v.Kind, v.Reason)
	}
}

func TestClassifyCrossDomainWildcard(t *testing.T) {
	body := `<?xml version="1.0"?><cross-domain-policy><allow-access-from domain="*.example.com" /></cross-domain-policy>`
	v := Classify(cand(ClassCrossDomain, "/crossdomain.xml"), ex(200, body), model.Exchange{})
	if v.Kind != KindLeak {
		t.Fatalf("通配 crossdomain 应判泄露: %s / %s", v.Kind, v.Reason)
	}
}

func TestClassifyUnclassified200(t *testing.T) {
	body := "<html><body>hello</body></html>"
	v := Classify(cand(ClassPublic, "/robots.txt"), ex(200, body), model.Exchange{})
	if v.Kind != KindNone {
		t.Fatalf("普通公开文件不应判泄露: %s", v.Kind)
	}
}
