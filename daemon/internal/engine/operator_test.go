package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"

	"nutex/daemon/internal/form"
	"nutex/daemon/internal/graph"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/store"
)

// 操作员账号必须在模型动手之前就登录好：
// 口令只走引擎，不进提示词；身份注册进 Requester，后续请求自动带上会话。
func TestOperatorLoginRegistersSession(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/signin" {
			http.NotFound(w, r)
			return
		}
		_ = r.ParseForm()
		if r.FormValue("user") != "op" || r.FormValue("pwd") != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false}`))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc123", Path: "/"})
		_, _ = w.Write([]byte(`{"token":"ok"}`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	var port int
	fmt.Sscanf(u.Port(), "%d", &port)

	root := t.TempDir()
	db, err := store.Open(filepath.Join(root, "ws"), store.Meta{Target: srv.URL})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer db.Close()

	g := scope.New(scope.Manifest{
		Target: srv.URL, ScopeHosts: []string{"127.0.0.1"},
		AllowedPorts: []int{port}, MaxRPS: 50, AllowPrivateIPs: true,
	})
	pe, err := policy.New(policy.Default())
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	rq := requester.New(g, pe, &requester.MemAudit{})

	eng, err := New(Options{Root: filepath.Join(root, "engine")})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	rt := &runtime{
		target: srv.URL, db: db, rq: rq, wsDir: filepath.Join(root, "ws"),
		creds: []Credential{{
			URL: "/signin", Method: "POST", UserKey: "user", PassKey: "pwd",
			Username: "op", Password: "secret", Role: "operator1",
		}},
	}

	eng.operatorLogin(context.Background(), rt, graph.New(100))

	roles := rq.SessionRoles()
	found := false
	for _, r := range roles {
		if r == "operator1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("操作员身份没注册进 Requester，roles=%v", roles)
	}
	rows, err := db.Sessions()
	if err != nil || len(rows) == 0 {
		t.Fatalf("会话没落库: rows=%v err=%v", rows, err)
	}
}

// 端点规模决定步数预算：契约越多给得越多，但不超过 agent 上限；显式配置优先。
func TestStepBudget(t *testing.T) {
	base := &runtime{}
	low := base.stepBudget()
	if low < 8 || low > 30 {
		t.Fatalf("空目标的预算应在 8..30，实际 %d", low)
	}
	many := &runtime{contracts: []form.Contract{
		{URL: "https://t/api/a", Method: "GET"},
		{URL: "https://t/api/b", Method: "GET"},
		{URL: "https://t/api/c", Method: "GET"},
	}}
	if many.stepBudget() <= low {
		t.Errorf("契约越多预算应越大：%d vs %d", many.stepBudget(), low)
	}
	withCreds := &runtime{creds: []Credential{{Username: "u", Password: "p"}}}
	if withCreds.stepBudget() <= low {
		t.Errorf("有身份时应加预算，实际 %d", withCreds.stepBudget())
	}
	explicit := &runtime{maxSteps: 9}
	if explicit.stepBudget() != 9 {
		t.Errorf("显式 maxSteps 应优先，实际 %d", explicit.stepBudget())
	}
}
