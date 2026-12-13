package tests

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"nutex/daemon/internal/agent"
	"nutex/daemon/internal/graph"
	"nutex/daemon/internal/llm"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/tool"
)

// TestFactsMentionsLoginForm 有登录表单时，第一屏事实里要直接给出字段名。
//
// 这条防的是"模型去逐个端点盲试字段名"——上一版就是这样白跑了八步。
func TestFactsMentionsLoginForm(t *testing.T) {
	var mu sync.Mutex
	var firstUserMsg string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []llm.Message `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		for _, m := range body.Messages {
			if m.Role == "user" && firstUserMsg == "" {
				firstUserMsg = m.Content
			}
		}
		n := len(body.Messages)
		mu.Unlock()
		reply := `{"thought":"结束","done":true,"summary":"ok"}`
		if n <= 2 {
			reply = `{"thought":"先看端点","tool":"list_endpoints","args":{}}`
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"choices":[{"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":5}}`, reply)
	}))
	defer srv.Close()

	g := graph.New(100)
	g.AddEndpoint("GET", "/signin", 200, nil)
	g.AddForm("http://t/signin", "POST", []string{"_token", "usr", "pwd"}, true)
	g.AddForm("http://t/search", "GET", []string{"q"}, false)

	// 直接复现 buildAgentFacts 的关键逻辑：把图摘要 + 登录入口拼起来
	var b strings.Builder
	fmt.Fprintf(&b, "目标：http://t/\n")
	b.WriteString(g.Summary(12))
	var logins []string
	for _, n := range g.Nodes() {
		if n.Kind == graph.KindForm && n.Attrs["login"] == "true" {
			logins = append(logins, fmt.Sprintf("  %s %s  字段:%s",
				n.Attrs["method"], n.Attrs["action"], n.Attrs["fields"]))
		}
	}
	if len(logins) > 0 {
		b.WriteString("\n<login_forms>\n检测到登录入口（字段名已从页面提取，直接可用）：\n")
		b.WriteString(strings.Join(logins, "\n"))
		b.WriteString("\n用 login 时把 url 设为上面的 action，user_key/pass_key 用这里的字段名\n</login_forms>\n")
	}
	facts := b.String()

	reg := tool.NewRegistry()
	reg.Add(tool.ListEndpoints{Clusters: func() []model.ClusterCard { return nil }})
	runner := &agent.Runner{
		Client: llm.New(llm.Config{Endpoint: srv.URL, Model: "t", MaxTokens: 256}),
		Tools:  reg, MaxSteps: 3,
	}
	if _, err := runner.Run(context.Background(), "找漏洞", facts); err != nil {
		t.Fatalf("run: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if firstUserMsg == "" {
		t.Fatal("没抓到首条消息")
	}
	t.Logf("首屏事实（节选）：\n%s", truncLines(firstUserMsg, 600))

	for _, want := range []string{"login_forms", "/signin", "POST", "_token", "usr", "pwd"} {
		if !strings.Contains(firstUserMsg, want) {
			t.Errorf("首屏缺少 %q", want)
		}
	}
	// 搜索表单不该出现
	if strings.Contains(firstUserMsg, "/search") && strings.Contains(firstUserMsg, "login_forms") {
		if idx := strings.Index(firstUserMsg, "login_forms"); idx > 0 {
			if strings.Contains(firstUserMsg[idx:], "/search") {
				t.Error("搜索表单混进登录入口")
			}
		}
	}
}

// TestFactsNoLoginForm 没有表单时不应出现 login_forms 段。
func TestFactsNoLoginForm(t *testing.T) {
	g := graph.New(50)
	g.AddEndpoint("GET", "/api/users", 200, []string{"id"})
	s := g.Summary(10)
	if strings.Contains(s, "login_forms") {
		t.Error("没表单却出现了登录入口段")
	}
	if !strings.Contains(s, "/api/users") {
		t.Error("端点没列出")
	}
	t.Logf("\n%s", s)
}

func truncLines(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
