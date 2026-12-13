package tests

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nutex/daemon/internal/tool"
)

// TestTimingDetectsSleep 注入 SLEEP 后真的卡住 → 判时间盲注。
func TestTimingDetectsSleep(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		// 模拟 SQL 拼接：含 SLEEP 就睡 3 秒
		if strings.Contains(strings.ToUpper(id), "SLEEP(") {
			time.Sleep(3 * time.Second)
		}
		fmt.Fprintf(w, `{"id":%q}`, id)
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.TestTiming{RQ: rq, Clamps: func(u string) (string, bool) { return u, true }})

	out := reg.Call(context.Background(), "test_timing", map[string]any{
		"url": srv.URL + "/product?id=1", "param": "id",
	})
	if !out.OK {
		t.Fatalf("失败: %s / %s", out.Summary, out.Err)
	}
	t.Logf("%s", out.Summary)

	if hc, _ := out.Data["hit_count"].(int); hc == 0 {
		t.Error("应检出时间盲注")
	}
	if s, _ := out.Data["suggest_report"].(bool); !s {
		t.Error("应建议提交结论")
	}
	if vc, _ := out.Data["suggest_vuln_class"].(string); vc != "sqli" {
		t.Errorf("建议漏洞类应为 sqli，实际 %s", vc)
	}
	if bs, _ := out.Data["benign_slow"].(bool); bs {
		t.Error("良性对照不该变慢")
	}
}

// TestTimingNoSleep 不睡的目标不能误报。
func TestTimingNoSleep(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"id":%q}`, r.URL.Query().Get("id"))
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.TestTiming{RQ: rq, Clamps: func(u string) (string, bool) { return u, true }})

	out := reg.Call(context.Background(), "test_timing", map[string]any{
		"url": srv.URL + "/p?id=1", "param": "id",
	})
	t.Logf("%s", out.Summary)
	if hc, _ := out.Data["hit_count"].(int); hc != 0 {
		t.Errorf("不该有命中，实际 %d", hc)
	}
	if s, _ := out.Data["suggest_report"].(bool); s {
		t.Error("不该建议提交")
	}
	hints := fmt.Sprint(out.Data["judgement_hint"])
	if !strings.Contains(hints, "不像是时间盲注") {
		t.Errorf("应给出明确否定: %s", hints)
	}
}

// TestTimingBenignControl 目标本身慢且不稳定时，不能据此下结论。
func TestTimingBenignControl(t *testing.T) {
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		// 所有请求都慢 —— 包括良性对照
		time.Sleep(2 * time.Second)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.TestTiming{RQ: rq, Clamps: func(u string) (string, bool) { return u, true }})

	out := reg.Call(context.Background(), "test_timing", map[string]any{
		"url": srv.URL + "/p?id=1", "param": "id",
	})
	t.Logf("%s", out.Summary)
	if s, _ := out.Data["suggest_report"].(bool); s {
		t.Error("良性对照也慢时不该建议提交")
	}
	hints := fmt.Sprint(out.Data["judgement_hint"])
	if !strings.Contains(hints, "不稳定") {
		t.Errorf("应提示响应不稳定: %s", hints)
	}
	t.Logf("请求次数: %d", n)
}

// TestTimingPOSTBody POST 形态也能注入。
func TestTimingPOSTBody(t *testing.T) {
	var slept bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if strings.Contains(strings.ToUpper(r.FormValue("q")), "SLEEP(") {
			slept = true
			time.Sleep(3 * time.Second)
		}
		fmt.Fprintf(w, `{"q":%q}`, r.FormValue("q"))
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.TestTiming{RQ: rq, Clamps: func(u string) (string, bool) { return u, true }})

	out := reg.Call(context.Background(), "test_timing", map[string]any{
		"url": srv.URL + "/search", "param": "q", "method": "POST", "body": "q=hello",
	})
	t.Logf("%s", out.Summary)
	if !slept {
		t.Error("服务端没收到 SLEEP 载荷")
	}
}

// TestTimingMissingParam 缺参数要明确报错。
func TestTimingMissingParam(t *testing.T) {
	rq := newTestRequester(t, "http://127.0.0.1:1")
	reg := tool.NewRegistry()
	reg.Add(tool.TestTiming{RQ: rq})
	out := reg.Call(context.Background(), "test_timing", map[string]any{"url": "http://127.0.0.1:1/x"})
	if out.OK {
		t.Error("缺 param 不该成功")
	}
	if !strings.Contains(out.Err, "param") {
		t.Errorf("错误信息应提到 param: %s", out.Err)
	}
}
