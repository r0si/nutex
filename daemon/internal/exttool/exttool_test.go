package exttool

import (
	"strings"
	"testing"
)

// 支持代理的工具必须把代理拼进 argv，不支持的（nmap）保持 nil。
func TestProxyFlags(t *testing.T) {
	for _, d := range Definitions {
		switch d.Name {
		case "sqlmap":
			if d.ProxyFlag == nil {
				t.Fatal("sqlmap 应支持 --proxy")
			}
			if got := strings.Join(d.ProxyFlag("http://127.0.0.1:7897"), " "); !strings.Contains(got, "--proxy=http://127.0.0.1:7897") {
				t.Errorf("sqlmap proxy args = %q", got)
			}
		case "nuclei":
			if d.ProxyFlag == nil {
				t.Fatal("nuclei 应支持 -proxy")
			}
		case "nmap":
			if d.ProxyFlag != nil {
				t.Error("nmap 是原始套接字，不应拼 HTTP 代理参数")
			}
		}
	}
}

func TestProxyFromEnvNormalizes(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("http_proxy", "127.0.0.1:7897")
	t.Setenv("ALL_PROXY", "")
	t.Setenv("all_proxy", "")
	if got := ProxyFromEnv(); got != "http://127.0.0.1:7897" {
		t.Errorf("应补 scheme，实际 %q", got)
	}
}

// whatweb 的文本形态：目标行 + 逗号分隔的 Plugin[value]。
// 解析要能推出 CMS 版本和组件版本，而不是把原文丢给上层。
func TestParseWhatwebText(t *testing.T) {
	out := `https://demo.example [200 OK] Country[US], HTTPServer[nginx/1.24.0], ` +
		`Title[示例论坛], IP[203.0.113.9], Discuz![3.4], jQuery[1.12.4], ` +
		`X-Powered-By[PHP/7.4.33]
ERROR Opening plugin: foo
`
	m := parseWhatweb(out)
	if m["target"] != "https://demo.example" {
		t.Errorf("target = %v", m["target"])
	}
	if m["status"] != "200 OK" {
		t.Errorf("status = %v", m["status"])
	}
	if m["title"] != "示例论坛" {
		t.Errorf("title = %v", m["title"])
	}
	if m["server"] != "nginx/1.24.0" {
		t.Errorf("server = %v", m["server"])
	}
	cms, ok := m["cms"].(map[string]any)
	if !ok || cms["name"] != "Discuz!" || cms["version"] != "3.4" {
		t.Fatalf("cms = %+v", m["cms"])
	}
	comps, ok := m["components"].([]map[string]any)
	if !ok || len(comps) == 0 {
		t.Fatalf("components = %+v", m["components"])
	}
	foundJQ := false
	for _, c := range comps {
		if c["name"] == "jQuery" && c["version"] == "1.12.4" {
			foundJQ = true
		}
	}
	if !foundJQ {
		t.Errorf("没解析出 jQuery 版本: %+v", comps)
	}
}

// JSON 形态（whatweb --log-json）。
func TestParseWhatwebJSON(t *testing.T) {
	raw := `[{"target":"https://demo.example","http_status":200,"plugins":{` +
		`"Discuz!":{"version":["3.5"],"string":["X3.5"]},` +
		`"jQuery":{"version":["3.6.0"]},` +
		`"Country":{"string":["CN"]}}}]`
	m := parseWhatwebJSON(raw)
	if m == nil {
		t.Fatal("JSON 解析失败")
	}
	cms, ok := m["cms"].(map[string]any)
	if !ok || cms["name"] != "Discuz!" || cms["version"] != "3.5" {
		t.Fatalf("cms = %+v", m["cms"])
	}
	if m["target"] != "https://demo.example" {
		t.Errorf("target = %v", m["target"])
	}
}

// 括号里的逗号不能被切开：Title[foo, bar] 仍然是一个插件。
func TestSplitPluginKeepsCommasInsideBrackets(t *testing.T) {
	parts := splitPlugins(`Title[foo, bar], IP[1.2.3.4], Discuz![3.4]`)
	if len(parts) != 3 {
		t.Fatalf("parts = %d: %v", len(parts), parts)
	}
	name, val := splitPlugin(parts[0])
	if name != "Title" || val != "foo, bar" {
		t.Errorf("splitPlugin = (%q,%q)", name, val)
	}
}
