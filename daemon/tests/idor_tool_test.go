package tests

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/tool"
)

// idorFixture 模拟一个没有归属校验的接口：
// 任何已登录用户传 ?id=N 都能读到该资源。
func idorFixture(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 谁是登录用户
		role := ""
		if c, err := r.Cookie("sid"); err == nil {
			role = c.Value
		}
		if role == "" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"login required"}`)
			return
		}
		id := r.URL.Query().Get("id")
		owner := map[string]string{"1": "alice", "2": "alice", "3": "bob"}[id]
		if owner == "" {
			w.WriteHeader(404)
			fmt.Fprintf(w, `{"error":"no such invoice %s"}`, id)
			return
		}
		// 关键：没有校验 owner 是否等于当前用户
		fmt.Fprintf(w, `{"invoice_id":%s,"owner":"%s","amount":1000,"memo":"rent for 2026"}`, id, owner)
	}))
}

// TestCompareSessionsDetectsIDOR 两个身份都能读到同一资源 → 越权。
func TestCompareSessionsDetectsIDOR(t *testing.T) {
	srv := idorFixture(t)
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	rq.AddSession(requester.Session{Role: "alice", Headers: map[string]string{"Cookie": "sid=alice"}})
	rq.AddSession(requester.Session{Role: "bob", Headers: map[string]string{"Cookie": "sid=bob"}})

	reg := tool.NewRegistry()
	reg.Add(tool.CompareSessions{RQ: rq, Clamps: func(u string) (string, bool) { return u, true }})

	out := reg.Call(context.Background(), "compare_sessions", map[string]any{
		"url": srv.URL + "/api/invoice?id=1", "role_a": "alice", "role_b": "bob",
	})
	if !out.OK {
		t.Fatalf("对比失败: %s", out.Err)
	}
	t.Logf("对比结果: %s", out.Summary)

	d := out.Data
	sim, _ := d["similarity"].(float64)
	if sim < 0.85 {
		t.Errorf("同内容应高度相似，实际 %.2f", sim)
	}
	hints := fmt.Sprint(d["judgement_hint"])
	if !strings.Contains(hints, "越权") {
		t.Errorf("应给越权提示，实际: %s", hints)
	}
}

// TestCompareSessionsDetectsControl 有权限控制时不该报越权。
func TestCompareSessionsDetectsControl(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		if err != nil {
			w.WriteHeader(401)
			return
		}
		id := r.URL.Query().Get("id")
		// 正确实现：只有 owner 能看
		if (id == "1" && c.Value != "alice") || (id == "3" && c.Value != "bob") {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"error":"forbidden"}`)
			return
		}
		fmt.Fprintf(w, `{"invoice_id":%s,"owner":"%s","amount":1000}`, id, c.Value)
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	rq.AddSession(requester.Session{Role: "alice", Headers: map[string]string{"Cookie": "sid=alice"}})
	rq.AddSession(requester.Session{Role: "bob", Headers: map[string]string{"Cookie": "sid=bob"}})

	reg := tool.NewRegistry()
	reg.Add(tool.CompareSessions{RQ: rq, Clamps: func(u string) (string, bool) { return u, true }})

	out := reg.Call(context.Background(), "compare_sessions", map[string]any{
		"url": srv.URL + "/api/invoice?id=1", "role_a": "alice", "role_b": "bob",
	})
	t.Logf("对比结果: %s", out.Summary)
	hints := fmt.Sprint(out.Data["judgement_hint"])
	if !strings.Contains(hints, "拒绝") && !strings.Contains(hints, "状态码不同") {
		t.Errorf("有权限控制时不该提示越权，实际: %s", hints)
	}
	if strings.Contains(hints, "疑似缺少资源归属校验") {
		t.Errorf("误报越权: %s", hints)
	}
}

// TestCompareSessionsRejectsSameRole 同一个身份比没有意义。
func TestCompareSessionsRejectsSameRole(t *testing.T) {
	rq := newTestRequester(t, "http://127.0.0.1:1")
	reg := tool.NewRegistry()
	reg.Add(tool.CompareSessions{RQ: rq})
	out := reg.Call(context.Background(), "compare_sessions", map[string]any{
		"url": "http://127.0.0.1:1/x", "role_a": "a", "role_b": "a",
	})
	if out.OK {
		t.Error("同身份不应成功")
	}
	if !strings.Contains(out.Err, "不能相同") {
		t.Errorf("错误信息不对: %s", out.Err)
	}
}

// TestListSessions 列身份不带凭据原文。
func TestListSessions(t *testing.T) {
	rq := newTestRequester(t, "http://127.0.0.1:1")
	rq.AddSession(requester.Session{Role: "b", Headers: map[string]string{"Cookie": "sid=secret-b"}})
	rq.AddSession(requester.Session{Role: "a", Headers: map[string]string{"Authorization": "Bearer secret-a"}})

	reg := tool.NewRegistry()
	reg.Add(tool.ListSessions{Known: func() []tool.SessionInfo {
		var out []tool.SessionInfo
		for _, role := range rq.SessionRoles() {
			out = append(out, tool.SessionInfo{Role: role, Headers: rq.SessionHeaderNames(role)})
		}
		return out
	}})
	out := reg.Call(context.Background(), "list_sessions", nil)
	if !out.OK {
		t.Fatalf("失败: %s", out.Err)
	}
	t.Logf("%s", out.Summary)
	if strings.Contains(fmt.Sprint(out.Data), "secret-a") || strings.Contains(fmt.Sprint(out.Data), "secret-b") {
		t.Error("不应回显凭据原文")
	}
	if !strings.Contains(out.Summary, "a") || !strings.Contains(out.Summary, "b") {
		t.Errorf("应列出两个身份: %s", out.Summary)
	}
}

var _ = model.Exchange{}
