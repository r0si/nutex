package tests

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"nutex/daemon/internal/agent"
	"nutex/daemon/internal/llm"
	"nutex/daemon/internal/skill"
	"nutex/daemon/internal/tool"
)

// TestSkillAllowedToolsParsed frontmatter 里的 allowed-tools 要解析出来。
func TestSkillAllowedToolsParsed(t *testing.T) {
	c := skill.Load()
	want := map[string][]string{
		"idor":           {"list_sessions", "compare_sessions", "enum_idor", "send_request"},
		"auth-bypass":    {"send_request", "get_response", "list_endpoints", "set_session", "login"},
		"injection-diff": {"send_request", "get_response", "check_oob"},
		"spa-recon":      {"send_request", "get_response", "list_endpoints", "remember"},
	}
	for name, expect := range want {
		s, ok := c.Get(name)
		if !ok {
			t.Errorf("缺技能 %s", name)
			continue
		}
		if strings.Join(s.AllowedTools, ",") != strings.Join(expect, ",") {
			t.Errorf("%s 工具应为 %v，实际 %v", name, expect, s.AllowedTools)
		} else {
			t.Logf("%-16s %v", name, s.AllowedTools)
		}
	}
}

// TestSkillAllowedToolsSeparators 空格/逗号/分号都要能分隔。
func TestSkillAllowedToolsSeparators(t *testing.T) {
	dir := t.TempDir()
	writeSkill(t, dir, "sep", `---
name: sep
description: 分隔符测试
allowed-tools: a,b; c  d
---
正文`)
	c := skill.Load(dir)
	s, ok := c.Get("sep")
	if !ok {
		t.Fatal("没加载到")
	}
	if strings.Join(s.AllowedTools, ",") != "a,b,c,d" {
		t.Errorf("解析结果不对: %v", s.AllowedTools)
	}
	t.Logf("%v", s.AllowedTools)
}

// TestReadSkillReturnsRecommendedTools 展开技能时要把推荐工具带出来。
func TestReadSkillReturnsRecommendedTools(t *testing.T) {
	c := skill.Load()
	reg := tool.NewRegistry()
	reg.Add(tool.ReadSkill{Catalog: c})

	out := reg.Call(context.Background(), "read_skill", map[string]any{"name": "idor"})
	if !out.OK {
		t.Fatalf("失败: %s", out.Err)
	}
	rec, ok := out.Data["recommended_tools"].([]string)
	if !ok || len(rec) == 0 {
		t.Fatalf("没带推荐工具: %v", out.Data)
	}
	if !strings.Contains(out.Summary, "compare_sessions") {
		t.Errorf("摘要应提到推荐工具: %s", out.Summary)
	}
	t.Logf("%s", out.Summary)
}

// TestAgentCarriesSkillHint 模型读了技能后，下一轮观察里要带工具提示。
func TestAgentCarriesSkillHint(t *testing.T) {
	var mu sync.Mutex
	var seen []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []llm.Message `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if len(body.Messages) > 0 {
			seen = append(seen, body.Messages[len(body.Messages)-1].Content)
		}
		n := len(seen)
		mu.Unlock()

		var reply string
		switch n {
		case 1, 2:
			reply = `{"thought":"看IDOR技能","tool":"read_skill","args":{"name":"idor"}}`
		case 3:
			reply = `{"thought":"够了","done":true,"summary":"已了解"}`
		default:
			reply = `{"thought":"结束","done":true,"summary":"ok"}`
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"choices":[{"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":5}}`, reply)
	}))
	defer srv.Close()

	c := skill.Load()
	reg := tool.NewRegistry()
	reg.Add(tool.ReadSkill{Catalog: c})
	runner := &agent.Runner{
		Client: llm.New(llm.Config{Endpoint: srv.URL, Model: "t", MaxTokens: 256}),
		Tools:  reg, MaxSteps: 5,
	}
	res, err := runner.Run(context.Background(), "找越权", "目标：http://t/")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Steps) == 0 || res.Steps[0].Tool != "read_skill" {
		t.Fatalf("第一步应读技能，实际 %+v", res.Steps)
	}
	// 找到读技能之后的观察内容
	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, m := range seen {
		if strings.Contains(m, "skill_hint") && strings.Contains(m, "compare_sessions") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("后续消息里没有 skill_hint：%v", truncAll(seen))
	}
	t.Logf("技能提示已带进上下文（共 %d 次模型调用）", len(seen))
}

func writeSkill(t *testing.T, dir, name, content string) {
	t.Helper()
	sub := dir + string(filepathSeparator()) + name
	if err := mkdirAll(sub); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(sub+string(filepathSeparator())+"SKILL.md", content); err != nil {
		t.Fatal(err)
	}
}

func filepathSeparator() string { return string(os.PathSeparator) }

func mkdirAll(p string) error { return os.MkdirAll(p, 0o755) }

func writeFile(p, c string) error { return os.WriteFile(p, []byte(c), 0o644) }

func truncAll(ss []string) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if len(s) > 120 {
			s = s[:120] + "…"
		}
		out = append(out, s)
	}
	return out
}
