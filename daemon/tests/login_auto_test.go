package tests

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"nutex/daemon/internal/tool"
)

// loginFormFixture 一个故意用非常规字段名 + CSRF 的登录页。
// 模型猜不到 usr/pwd/_token 这三个名字，必须从表单读。
func loginFormFixture(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<html><body>
<form action="/signin" method="post">
  <input type="hidden" name="_token" value="csrf-live-777">
  <input type="text" name="usr">
  <input type="password" name="pwd">
  <button type="submit">登录</button>
</form></body></html>`)
			return
		}
		_ = r.ParseForm()
		if r.FormValue("usr") == "demo" && r.FormValue("pwd") == "demo123" &&
			r.FormValue("_token") == "csrf-live-777" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "OK1", Path: "/"})
			fmt.Fprint(w, `{"success":true}`)
			return
		}
		w.WriteHeader(401)
		fmt.Fprintf(w, `{"error":"bad creds","got_user":%q,"got_token":%q}`,
			r.FormValue("usr"), r.FormValue("_token"))
	}))
}

// TestLoginAutoDetectsFields 不传字段名，login 自己从表单读出来。
func TestLoginAutoDetectsFields(t *testing.T) {
	srv := loginFormFixture(t)
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	var role string
	reg := tool.NewRegistry()
	reg.Add(tool.Login{RQ: rq, Base: srv.URL, OnSession: func(r string, h map[string]string) { role = r }})

	// 只给用户名密码 —— 字段名、CSRF 全自动
	out := reg.Call(context.Background(), "login", map[string]any{
		"url": "/signin", "user": "demo", "pass": "demo123",
	})
	if !out.OK {
		t.Fatalf("自动探测登录失败: %s / %s", out.Summary, out.Err)
	}
	if role == "" {
		t.Error("没注册身份")
	}
	t.Logf("%s", out.Summary)
	if !strings.Contains(out.Summary, "csrf") {
		t.Errorf("摘要应说明 CSRF 来源: %s", out.Summary)
	}
}

// TestLoginManualOverride 显式给字段名时以参数为准。
func TestLoginManualOverride(t *testing.T) {
	srv := loginFormFixture(t)
	defer srv.Close()
	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.Login{RQ: rq, Base: srv.URL})

	// 故意给错字段名 → 应该失败
	out := reg.Call(context.Background(), "login", map[string]any{
		"url": "/signin", "user": "demo", "pass": "demo123",
		"user_key": "username", "pass_key": "password", "auto": false,
	})
	if out.OK {
		t.Error("关掉自动探测 + 错字段名不该成功")
	}
	t.Logf("如实失败: %s", out.Summary)

	// 给对字段名 → 成功
	out2 := reg.Call(context.Background(), "login", map[string]any{
		"url": "/signin", "user": "demo", "pass": "demo123",
		"user_key": "usr", "pass_key": "pwd", "csrf": "csrf-live-777", "auto": false,
	})
	if !out2.OK {
		t.Fatalf("手动给全参数应成功: %s", out2.Summary)
	}
	t.Logf("手动成功: %s", out2.Summary)
}

// TestLoginExplicitFormPage 表单在另一个页面时用 form_page 指定。
func TestLoginExplicitFormPage(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/session", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.FormValue("authenticity_token") == "real-tok" &&
			r.FormValue("login") == "u" && r.FormValue("secret") == "p" {
			http.SetCookie(w, &http.Cookie{Name: "s", Value: "1"})
			fmt.Fprint(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":"nope"}`)
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			fmt.Fprint(w, `<form action="/api/session" method="post">
  <input type="hidden" name="authenticity_token" value="real-tok">
  <input name="login"><input type="password" name="secret">
</form>`)
			return
		}
		_ = r.ParseForm()
		if r.FormValue("authenticity_token") == "real-tok" &&
			r.FormValue("login") == "u" && r.FormValue("secret") == "p" {
			http.SetCookie(w, &http.Cookie{Name: "s", Value: "1"})
			fmt.Fprint(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":"nope"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.Login{RQ: rq, Base: srv.URL})
	out := reg.Call(context.Background(), "login", map[string]any{
		"url": "/api/session", "form_page": "/auth", "user": "u", "pass": "p",
	})
	if !out.OK {
		t.Fatalf("form_page 模式失败: %s", out.Summary)
	}
	t.Logf("%s", out.Summary)
}

// TestLoginNoCSRFStillWorks 没有 CSRF 的站点也要能登。
func TestLoginNoCSRFStillWorks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			fmt.Fprint(w, `<form action="/login" method="post">
				<input name="username"><input type="password" name="password"></form>`)
			return
		}
		_ = r.ParseForm()
		if r.FormValue("username") == "a" && r.FormValue("password") == "b" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "z"})
			fmt.Fprint(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(401)
	}))
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.Login{RQ: rq, Base: srv.URL})
	out := reg.Call(context.Background(), "login", map[string]any{
		"url": "/login", "user": "a", "pass": "b",
	})
	if !out.OK {
		t.Fatalf("无 CSRF 站点登录失败: %s", out.Summary)
	}
	t.Logf("%s", out.Summary)
}
