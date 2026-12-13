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

// accessFixture 区分匿名与登录的四种典型行为。
func accessFixture(t *testing.T) *httptest.Server {
	t.Helper()
	const shell = `<html><body><div id="root"></div></body></html>`
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loggedIn := false
		if c, err := r.Cookie("sid"); err == nil && c.Value == "ok" {
			loggedIn = true
		}
		switch r.URL.Path {
		case "/api/secret": // 认证边界
			if !loggedIn {
				w.WriteHeader(401)
				fmt.Fprint(w, `{"error":"unauthorized"}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"secret":"value-for-user"}`)
		case "/api/public": // 都可访问且内容一致
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"notice":"welcome to our service","version":"1.0"}`)
		case "/api/weird": // 登录后反而被拒
			if loggedIn {
				w.WriteHeader(403)
				fmt.Fprint(w, `{"error":"forbidden"}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"legacy":true}`)
		case "/api/admin": // 两种状态都拒
			w.WriteHeader(403)
			fmt.Fprint(w, `{"error":"need admin"}`)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, shell)
		}
	}))
}

func accessCards(base string) []model.ClusterCard {
	var out []model.ClusterCard
	for _, p := range []string{"/api/secret", "/api/public", "/api/weird", "/api/admin"} {
		out = append(out, model.ClusterCard{Method: "GET", URLTemplate: base + p, Score: 5})
	}
	return out
}

// TestMapAccessClassifies 四种边界都要正确分类。
func TestMapAccessClassifies(t *testing.T) {
	srv := accessFixture(t)
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	rq.AddSession(requester.Session{Role: "u1", Headers: map[string]string{"Cookie": "sid=ok"}})

	reg := tool.NewRegistry()
	reg.Add(tool.MapAccess{
		RQ:        rq,
		Clamps:    func(u string) (string, bool) { return u, true },
		Endpoints: func() []model.ClusterCard { return accessCards(srv.URL) },
		Roles:     func() []string { return rq.SessionRoles() },
	})

	out := reg.Call(context.Background(), "map_access", nil)
	if !out.OK {
		t.Fatalf("失败: %s / %s", out.Summary, out.Err)
	}
	t.Logf("%s", out.Summary)

	// 用计数验证分类
	if b, _ := out.Data["auth_boundary"].(int); b != 1 {
		t.Errorf("认证边界应为 1（/api/secret），实际 %d", b)
	}
	// /api/weird 是 anon=200 → auth=403，属于 regression，不算 open_both
	if o, _ := out.Data["open_both"].(int); o != 1 {
		t.Errorf("都可访问应为 1（/api/public），实际 %d", o)
	}
	if r, _ := out.Data["regression"].(int); r != 1 {
		t.Errorf("登录后反而被拒应为 1（/api/weird），实际 %d", r)
	}
	if l, _ := out.Data["locked"].(int); l != 1 {
		t.Errorf("都拒应为 1（/api/admin），实际 %d", l)
	}

	hints := fmt.Sprint(out.Data["judgement_hint"])
	t.Logf("提示: %s", hints)
	if !strings.Contains(hints, "认证边界") {
		t.Errorf("提示里应提到认证边界")
	}
}

// TestMapAccessRequiresRole 没有身份时必须明确拒绝并说明原因。
func TestMapAccessRequiresRole(t *testing.T) {
	rq := newTestRequester(t, "http://127.0.0.1:1")
	reg := tool.NewRegistry()
	reg.Add(tool.MapAccess{
		RQ:        rq,
		Clamps:    func(u string) (string, bool) { return u, true },
		Endpoints: func() []model.ClusterCard { return nil },
		Roles:     func() []string { return nil },
	})
	out := reg.Call(context.Background(), "map_access", nil)
	if out.OK {
		t.Error("没有身份不该成功")
	}
	if !strings.Contains(out.Summary, "身份") {
		t.Errorf("应说明缺身份: %s", out.Summary)
	}
	t.Logf("%s", out.Summary)
}

// TestMapAccessUnknownRole 指定不存在的身份要说清可用身份。
func TestMapAccessUnknownRole(t *testing.T) {
	rq := newTestRequester(t, "http://127.0.0.1:1")
	rq.AddSession(requester.Session{Role: "a", Headers: map[string]string{"Cookie": "x=1"}})
	reg := tool.NewRegistry()
	reg.Add(tool.MapAccess{
		RQ:        rq,
		Clamps:    func(u string) (string, bool) { return u, true },
		Endpoints: func() []model.ClusterCard { return nil },
		Roles:     func() []string { return rq.SessionRoles() },
	})
	out := reg.Call(context.Background(), "map_access", map[string]any{"role": "nobody"})
	if out.OK {
		t.Error("不存在的身份不该成功")
	}
	if !strings.Contains(out.Summary, "a") {
		t.Errorf("应列出可用身份: %s", out.Summary)
	}
	t.Logf("%s", out.Summary)
}

// TestMapAccessPlaceholders 模板占位符要替换。
func TestMapAccessPlaceholders(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		w.WriteHeader(401)
	}))
	defer srv.Close()
	rq := newTestRequester(t, srv.URL)
	rq.AddSession(requester.Session{Role: "r", Headers: map[string]string{"Cookie": "s=1"}})
	reg := tool.NewRegistry()
	reg.Add(tool.MapAccess{
		RQ:     rq,
		Clamps: func(u string) (string, bool) { return u, true },
		Endpoints: func() []model.ClusterCard {
			return []model.ClusterCard{{Method: "GET", URLTemplate: srv.URL + "/api/user/{num}/x"}}
		},
		Roles: func() []string { return rq.SessionRoles() },
	})
	reg.Call(context.Background(), "map_access", nil)
	for _, p := range seen {
		if strings.Contains(p, "{") {
			t.Errorf("占位符没替换: %s", p)
		}
	}
	if len(seen) < 2 {
		t.Errorf("应该发两次（匿名 + 登录），实际 %d", len(seen))
	}
	t.Logf("请求路径: %v", seen)
}
