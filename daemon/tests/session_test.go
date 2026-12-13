package tests

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/tool"
)

// allPorts 返回 1..65535，供 httptest 随机端口使用。
func allPorts() []int {
	out := make([]int, 0, 65535)
	for i := 1; i <= 65535; i++ {
		out = append(out, i)
	}
	return out
}

// newTestRequester 起一个最小请求器（scope 放开本机）。
func newTestRequester(t *testing.T, target string) *requester.Requester {
	t.Helper()
	g := scope.New(scope.Manifest{
		Target: target, ScopeHosts: []string{"127.0.0.1"},
		// httptest 用随机端口，这里放开全部端口
		AllowedPorts: allPorts(),
		AllowPrivateIPs: true, MaxRPS: 500,
	})
	pl := policy.Default()
	pl.MaxRPS = 500
	pe, _ := policy.New(pl)
	return requester.New(g, pe, nil)
}

// TestSetSessionInjectsHeaders 注入的 Cookie 必须出现在后续请求里。
func TestSetSessionInjectsHeaders(t *testing.T) {
	var gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		fmt.Fprint(w, `{"ok":true,"data":"secret"}`)
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.SetSession{RQ: rq})

	out := reg.Call(context.Background(), "set_session", map[string]any{
		"role": "admin", "cookie": "sessionid=abc123; theme=dark",
	})
	if !out.OK {
		t.Fatalf("注入失败: %s", out.Err)
	}

	// 带身份发请求
	if _, err := rq.Send(model.Request{
		Method: "GET", URL: srv.URL + "/api/me", SessionID: "admin",
		Risk: model.RiskL1, HypothesisID: "t",
	}); err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	if !strings.Contains(gotCookie, "sessionid=abc123") {
		t.Errorf("Cookie 未注入，实际: %q", gotCookie)
	}
	t.Logf("注入生效，服务端收到 Cookie: %s", gotCookie)
}

// TestSetSessionRejectsEmpty 没有凭据时要明确拒绝，不能静默成功。
func TestSetSessionRejectsEmpty(t *testing.T) {
	rq := newTestRequester(t, "http://127.0.0.1:1")
	reg := tool.NewRegistry()
	reg.Add(tool.SetSession{RQ: rq})
	out := reg.Call(context.Background(), "set_session", map[string]any{"role": "x"})
	if out.OK {
		t.Error("空凭据不应成功")
	}
	if !strings.Contains(out.Summary, "参数错误") {
		t.Errorf("错误信息不对: %s", out.Summary)
	}
}

// TestParseSessionHeaders 四种写法的解析。
func TestParseSessionHeaders(t *testing.T) {
	cases := []struct {
		name string
		args map[string]any
		want map[string]string
	}{
		{"cookie", map[string]any{"cookie": "a=1; b=2"}, map[string]string{"Cookie": "a=1; b=2"}},
		{"token", map[string]any{"token": "xyz"}, map[string]string{"Authorization": "Bearer xyz"}},
		{"token 带 Bearer", map[string]any{"token": "Bearer xyz"}, map[string]string{"Authorization": "Bearer xyz"}},
		{"整段 header", map[string]any{"header": "Authorization: Bearer abc\nX-Trace: 1"},
			map[string]string{"Authorization": "Bearer abc", "X-Trace": "1"}},
		{"裸 cookie 行", map[string]any{"header": "sessionid=zz"}, map[string]string{"Cookie": "sessionid=zz"}},
	}
	for _, c := range cases {
		got := tool.ParseSessionHeaders(c.args)
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: 期望 %v，实际 %v", c.name, c.want, got)
		} else {
			t.Logf("%-14s → %v", c.name, got)
		}
	}
}

// TestLoginRegistersSession 登录成功后会话要自动注册。
func TestLoginRegistersSession(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/login" {
			// 探测会先 GET 一次；登录本身必须是 POST
			if r.Method == "GET" {
				fmt.Fprint(w, `<form action="/login" method="post"><input name="username"><input type="password" name="password"></form>`)
				return
			}
			if r.Method != "POST" {
				t.Errorf("登录应该用 POST，实际 %s", r.Method)
			}
			_ = r.ParseForm()
			if r.FormValue("username") != "admin" || r.FormValue("password") != "pw" {
				w.WriteHeader(401)
				fmt.Fprint(w, `{"error":"bad creds"}`)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "tok-1", Path: "/"})
			fmt.Fprint(w, `{"success":true}`)
			return
		}
		// 受保护接口：没 Cookie 就 401
		if c, err := r.Cookie("sessionid"); err != nil || c.Value != "tok-1" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"unauthorized"}`)
			return
		}
		fmt.Fprint(w, `{"ok":true,"secret":"found"}`)
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	var gotRole string
	var gotHeaders map[string]string
	reg := tool.NewRegistry()
	reg.Add(tool.Login{RQ: rq, Base: srv.URL, OnSession: func(role string, h map[string]string) {
		gotRole, gotHeaders = role, h
	}})

	out := reg.Call(context.Background(), "login", map[string]any{
		"url": "/login", "user": "admin", "pass": "pw", "role": "admin",
	})
	if !out.OK {
		t.Fatalf("登录失败: %s / %s", out.Summary, out.Err)
	}
	t.Logf("登录结果: %s", out.Summary)
	if gotRole != "admin" {
		t.Errorf("身份名不对: %q", gotRole)
	}
	if !strings.Contains(fmt.Sprint(gotHeaders), "sessionid=tok-1") {
		t.Errorf("会话头没拿到: %v", gotHeaders)
	}

	// 带身份访问受保护接口
	ex, err := rq.Send(model.Request{
		Method: "GET", URL: srv.URL + "/api/secret", SessionID: "admin",
		Risk: model.RiskL1, HypothesisID: "t",
	})
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	if ex.Resp.Status != 200 {
		t.Fatalf("带会话访问仍失败: %d %s", ex.Resp.Status, ex.Resp.Text())
	}
	if !strings.Contains(ex.Resp.Text(), "found") {
		t.Errorf("没拿到数据: %s", ex.Resp.Text())
	}
	t.Logf("带会话访问成功: %d %s", ex.Resp.Status, ex.Resp.Text())
}

// TestLoginFailsOnBadCreds 凭据错误要如实报错并带响应片段。
func TestLoginFailsOnBadCreds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":"Username and password required","success":false}`)
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.Login{RQ: rq, Base: srv.URL})
	out := reg.Call(context.Background(), "login", map[string]any{
		"url": "/login", "user": "a", "pass": "b",
	})
	if out.OK {
		t.Error("错误凭据不应成功")
	}
	if !strings.Contains(out.Summary, "401") {
		t.Errorf("应带上状态码: %s", out.Summary)
	}
	if !strings.Contains(fmt.Sprint(out.Data["body"]), "Username") {
		t.Errorf("应带上响应片段: %v", out.Data)
	}
	t.Logf("如实报错: %s", out.Summary)
}

// TestLoginJSONFormat 支持 JSON 提交形态。
func TestLoginJSONFormat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ct := r.Header.Get("Content-Type")
		if !strings.Contains(ct, "application/json") {
			t.Errorf("期望 JSON，实际 %s", ct)
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["email"] != "a@b.c" || body["pwd"] != "pw" {
			w.WriteHeader(401)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "j1"})
		fmt.Fprint(w, `{"success":true}`)
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.Login{RQ: rq, Base: srv.URL})
	out := reg.Call(context.Background(), "login", map[string]any{
		"url": "/api/login", "user": "a@b.c", "pass": "pw",
		"user_key": "email", "pass_key": "pwd", "format": "json",
	})
	if !out.OK {
		t.Fatalf("JSON 登录失败: %s", out.Summary)
	}
	t.Logf("JSON 形态登录成功: %s", out.Summary)
}
