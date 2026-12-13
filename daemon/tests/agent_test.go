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
	"time"

	"nutex/daemon/internal/agent"
	"nutex/daemon/internal/llm"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/tool"
)

// fakeTools 记录被调用的工具与参数。
type fakeTools struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeTools) record(name string, args map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _ := json.Marshal(args)
	f.calls = append(f.calls, name+" "+string(b))
}

// scriptLLM 按预设脚本回放，验证 ReAct 循环的协议。
func scriptLLM(t *testing.T, replies []string, seen *[]string) *llm.Client {
	t.Helper()
	var i int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []llm.Message `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.Messages) > 0 {
			*seen = append(*seen, body.Messages[len(body.Messages)-1].Content)
		}
		reply := `{"thought":"done","done":true,"summary":"结束"}`
		if i < len(replies) {
			reply = replies[i]
			i++
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"choices":[{"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":10}}`, reply)
	}))
	t.Cleanup(srv.Close)
	return llm.New(llm.Config{Endpoint: srv.URL, Model: "test", MaxTokens: 256})
}

// TestAgentToolLoop 模型调工具 → 观察结果回喂 → 下一步能看到观察。
func TestAgentToolLoop(t *testing.T) {
	var seen []string
	client := scriptLLM(t, []string{
		`{"thought":"先看端点","tool":"list_endpoints","args":{"only_with_params":true}}`,
		`{"thought":"够了","done":true,"summary":"已了解形态"}`,
	}, &seen)

	ft := &fakeTools{}
	reg := tool.NewRegistry()
	reg.Add(stubTool{name: "list_endpoints", onRun: func(args map[string]any) tool.Result {
		ft.record("list_endpoints", args)
		return tool.Result{OK: true, Summary: "共 3 个端点，返回 3 个",
			Data: map[string]any{"total": 3}}
	}})

	var events []string
	runner := &agent.Runner{Client: client, Tools: reg, MaxSteps: 6,
		Emit: func(kind, msg string, _ map[string]any) { events = append(events, kind+":"+msg) }}

	res, err := runner.Run(context.Background(), "找漏洞", "目标：http://t/")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Steps) < 2 {
		t.Fatalf("应至少 2 步，实际 %d", len(res.Steps))
	}
	if res.Steps[0].Tool != "list_endpoints" || !res.Steps[0].OK {
		t.Errorf("第一步应成功调用 list_endpoints，实际 %+v", res.Steps[0])
	}
	if res.Steps[0].Observed == "" {
		t.Error("观察结果为空")
	}
	if res.StopReason != "模型判断结束" {
		t.Errorf("停止原因应为模型判断结束，实际 %q", res.StopReason)
	}
	t.Logf("步数 %d，观察回喂次数 %d", len(res.Steps), len(seen))
	for _, e := range events {
		t.Logf("  事件 %s", e)
	}
	// 第二次调用模型时，消息里必须带上第一次的观察
	if len(seen) >= 2 && !strings.Contains(seen[1], "观察结果") {
		t.Errorf("观察结果没有回喂给模型：%s", seen[1])
	}
	if len(ft.calls) != 1 {
		t.Errorf("list_endpoints 应被调用 1 次，实际 %d", len(ft.calls))
	}
}

// TestAgentRejectsUnknownTool 未知工具不能崩，要变成可观察的失败。
func TestAgentRejectsUnknownTool(t *testing.T) {
	var seen []string
	client := scriptLLM(t, []string{
		`{"thought":"乱试","tool":"rm_rf","args":{}}`,
		`{"thought":"结束","done":true,"summary":"ok"}`,
	}, &seen)
	reg := tool.NewRegistry()
	runner := &agent.Runner{Client: client, Tools: reg, MaxSteps: 4}
	res, err := runner.Run(context.Background(), "g", "f")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Steps[0].OK {
		t.Error("未知工具不应成功")
	}
	if !strings.Contains(res.Steps[0].Err, "未知工具") {
		t.Errorf("错误信息不对：%q", res.Steps[0].Err)
	}
}

// TestAgentRecoversFromBadJSON 模型输出非 JSON 时给一次纠正机会。
func TestAgentRecoversFromBadJSON(t *testing.T) {
	var seen []string
	client := scriptLLM(t, []string{
		`我想先看看端点（这不是 JSON）`,
		`{"thought":"好，用工具","tool":"list_endpoints","args":{}}`,
		`{"thought":"结束","done":true,"summary":"ok"}`,
	}, &seen)
	reg := tool.NewRegistry()
	reg.Add(stubTool{name: "list_endpoints", onRun: func(map[string]any) tool.Result {
		return tool.Result{OK: true, Summary: "ok"}
	}})
	runner := &agent.Runner{Client: client, Tools: reg, MaxSteps: 6}
	res, err := runner.Run(context.Background(), "g", "f")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	got := false
	for _, s := range res.Steps {
		if s.Tool == "list_endpoints" {
			got = true
		}
	}
	if !got {
		t.Errorf("纠正后应能调到工具，实际步数 %d", len(res.Steps))
	}
}

// TestAgentMaxSteps 步数用尽必须停，不能无限跑。
func TestAgentMaxSteps(t *testing.T) {
	var seen []string
	loop := make([]string, 20)
	for i := range loop {
		loop[i] = `{"thought":"再来","tool":"list_endpoints","args":{}}`
	}
	client := scriptLLM(t, loop, &seen)
	reg := tool.NewRegistry()
	reg.Add(stubTool{name: "list_endpoints", onRun: func(map[string]any) tool.Result {
		return tool.Result{OK: true, Summary: "ok"}
	}})
	runner := &agent.Runner{Client: client, Tools: reg, MaxSteps: 3}
	res, _ := runner.Run(context.Background(), "g", "f")
	if len(res.Steps) != 3 {
		t.Errorf("应正好 3 步，实际 %d", len(res.Steps))
	}
	if !strings.Contains(res.StopReason, "步数上限") {
		t.Errorf("停止原因不对：%q", res.StopReason)
	}
}

// TestSendRequestClampsToTarget 越界 URL 必须被工具层拒绝。
func TestSendRequestClampsToTarget(t *testing.T) {
	reg := tool.NewRegistry()
	reg.Add(tool.SendRequest{
		RQ: nil,
		Clamps: func(raw string) (string, bool) {
			if strings.Contains(raw, "evil.com") {
				return "", false
			}
			return raw, true
		},
	})
	out := reg.Call(context.Background(), "send_request", map[string]any{"url": "http://evil.com/x"})
	if out.OK {
		t.Error("越界 URL 不应成功")
	}
	if !strings.Contains(out.Summary, "越界") && !strings.Contains(out.Err, "范围") {
		t.Errorf("应明确拒绝，实际 %q / %q", out.Summary, out.Err)
	}
}

type stubTool struct {
	name  string
	onRun func(map[string]any) tool.Result
}

func (s stubTool) Spec() tool.Spec {
	return tool.Spec{Name: s.name, Desc: "stub", Params: map[string]any{"type": "object"}}
}
func (s stubTool) Run(_ context.Context, args map[string]any) tool.Result { return s.onRun(args) }

var _ = model.Exchange{}
var _ = time.Now
