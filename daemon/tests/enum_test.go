package tests

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/tool"
)

// TestEnumerateIDORFindsBulk 接口整体缺归属校验 → 高命中率。
func TestEnumerateIDORFindsBulk(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		if err != nil {
			w.WriteHeader(401)
			return
		}
		_ = c
		// 1..30 都存在，任何登录用户都能读
		var id int
		fmt.Sscanf(r.URL.Query().Get("id"), "%d", &id)
		if id < 1 || id > 30 {
			w.WriteHeader(404)
			return
		}
		fmt.Fprintf(w, `{"invoice":%d,"owner":"alice","amount":1000,"memo":"rent"}`, id)
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	rq.AddSession(requester.Session{Role: "alice", Headers: map[string]string{"Cookie": "sid=alice"}})
	rq.AddSession(requester.Session{Role: "bob", Headers: map[string]string{"Cookie": "sid=bob"}})

	reg := tool.NewRegistry()
	reg.Add(tool.EnumerateIDOR{RQ: rq, Clamps: func(u string) (string, bool) { return u, true }})

	out := reg.Call(context.Background(), "enum_idor", map[string]any{
		"template": srv.URL + "/api/invoice?id={id}",
		"role_a":   "alice", "role_b": "bob",
		"from": 1.0, "to": 20.0,
	})
	if !out.OK {
		t.Fatalf("枚举失败: %s", out.Err)
	}
	t.Logf("%s", out.Summary)

	cnt, _ := out.Data["confirmed_count"].(int)
	if cnt < 15 {
		t.Errorf("应有大量命中，实际 %d", cnt)
	}
	hints := fmt.Sprint(out.Data["judgement_hint"])
	if !strings.Contains(hints, "归属校验") {
		t.Errorf("应提示整体缺校验: %s", hints)
	}
}

// TestEnumerateIDORRespectsAuthz 有权限控制时不能报越权。
func TestEnumerateIDORRespectsAuthz(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		if err != nil {
			w.WriteHeader(401)
			return
		}
		var id int
		fmt.Sscanf(r.URL.Query().Get("id"), "%d", &id)
		// 奇数是 alice 的，偶数是 bob 的；跨身份一律 403
		want := "alice"
		if id%2 == 0 {
			want = "bob"
		}
		if c.Value != want {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"error":"forbidden"}`)
			return
		}
		fmt.Fprintf(w, `{"invoice":%d,"owner":"%s"}`, id, want)
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	rq.AddSession(requester.Session{Role: "alice", Headers: map[string]string{"Cookie": "sid=alice"}})
	rq.AddSession(requester.Session{Role: "bob", Headers: map[string]string{"Cookie": "sid=bob"}})

	reg := tool.NewRegistry()
	reg.Add(tool.EnumerateIDOR{RQ: rq, Clamps: func(u string) (string, bool) { return u, true }})

	out := reg.Call(context.Background(), "enum_idor", map[string]any{
		"template": srv.URL + "/api/invoice?id={id}",
		"role_a":   "alice", "role_b": "bob",
		"from": 1.0, "to": 12.0,
	})
	t.Logf("%s", out.Summary)
	cnt, _ := out.Data["confirmed_count"].(int)
	if cnt > 0 {
		t.Errorf("有权限控制时不该有命中，实际 %d", cnt)
	}
	if h := fmt.Sprint(out.Data["judgement_hint"]); strings.Contains(h, "归属校验") {
		t.Errorf("误报越权: %s", h)
	}
}

// TestEnumerateIDORRespectsBudget 请求预算要守住，不能因为 ID 多就打穿。
func TestEnumerateIDORRespectsBudget(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Set-Cookie", "x=1")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	rq.AddSession(requester.Session{Role: "a", Headers: map[string]string{"Cookie": "sid=a"}})
	rq.AddSession(requester.Session{Role: "b", Headers: map[string]string{"Cookie": "sid=b"}})

	reg := tool.NewRegistry()
	reg.Add(tool.EnumerateIDOR{RQ: rq, Clamps: func(u string) (string, bool) { return u, true },
		MaxRequests: 10})
	out := reg.Call(context.Background(), "enum_idor", map[string]any{
		"template": srv.URL + "/x?id={id}", "role_a": "a", "role_b": "b",
		"from": 1.0, "to": 100.0,
	})
	tested, _ := out.Data["tested"].(int)
	t.Logf("%s（实际请求 %d 次）", out.Summary, hits)
	if tested > 5 {
		t.Errorf("预算 10 个请求应只够 5 个 ID，实际试了 %d", tested)
	}
	if hits > 11 {
		t.Errorf("实际请求数超预算: %d", hits)
	}
}

// TestEnumerateIDORRequiresPlaceholder 模板没有 {id} 要拒绝。
func TestEnumerateIDORRequiresPlaceholder(t *testing.T) {
	rq := newTestRequester(t, "http://127.0.0.1:1")
	reg := tool.NewRegistry()
	reg.Add(tool.EnumerateIDOR{RQ: rq})
	out := reg.Call(context.Background(), "enum_idor", map[string]any{
		"template": "http://127.0.0.1:1/api/x", "role_a": "a", "role_b": "b",
	})
	if out.OK {
		t.Error("没有占位符不应成功")
	}
	if !strings.Contains(out.Err, "{id}") {
		t.Errorf("错误信息应指出缺占位符: %s", out.Err)
	}
}

// TestEnumerateIDORExplicitIDs 直接给 ID 列表也能用。
func TestEnumerateIDORExplicitIDs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"id":%q}`, r.URL.Query().Get("id"))
	}))
	defer srv.Close()
	rq := newTestRequester(t, srv.URL)
	rq.AddSession(requester.Session{Role: "a", Headers: map[string]string{"Cookie": "sid=a"}})
	rq.AddSession(requester.Session{Role: "b", Headers: map[string]string{"Cookie": "sid=b"}})
	reg := tool.NewRegistry()
	reg.Add(tool.EnumerateIDOR{RQ: rq, Clamps: func(u string) (string, bool) { return u, true }})
	out := reg.Call(context.Background(), "enum_idor", map[string]any{
		"template": srv.URL + "/x?id={id}", "role_a": "a", "role_b": "b",
		"ids": []any{101.0, 205.0, 309.0},
	})
	tested, _ := out.Data["tested"].(int)
	if tested != 3 {
		t.Errorf("应正好试 3 个，实际 %d", tested)
	}
	t.Logf("%s", out.Summary)
}
