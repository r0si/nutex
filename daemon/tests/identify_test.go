package tests

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"nutex/daemon/internal/engine"
	"nutex/daemon/internal/requester"
)

func requesterSession(role, cookie string) requester.Session {
	return requester.Session{Role: role, Headers: map[string]string{"Cookie": cookie}}
}

func probeIdentities(t *testing.T, rq *requester.Requester, target string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, role := range rq.SessionRoles() {
		if v := engine.ProbeIdentity(rq, target, role); v != "" {
			out[role] = v
		}
	}
	return out
}

func formatIdentityFacts(m map[string]string) string { return engine.FormatIdentityFacts(m) }

// identityFixture 两个身份对应不同用户。
func identityFixture(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sid := ""
		if c, err := r.Cookie("sid"); err == nil {
			sid = c.Value
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/me":
			if sid == "" {
				w.WriteHeader(401)
				fmt.Fprint(w, `{"error":"unauthorized"}`)
				return
			}
			if sid == "alice" {
				fmt.Fprint(w, `{"id":1,"username":"alice","email":"alice@example.com","role":"user"}`)
				return
			}
			fmt.Fprint(w, `{"id":2,"username":"bob","email":"bob@example.com","role":"user"}`)
		default:
			// 其余路径返回 SPA 首页（长 HTML）
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html>"+strings.Repeat("<div>app</div>", 300)+"</html>")
		}
	}))
}

// TestIdentityProbeFindsUsers 两个身份要能识别出不同的用户标识。
func TestIdentityProbeFindsUsers(t *testing.T) {
	srv := identityFixture(t)
	defer srv.Close()

	rq := newTestRequester(t, srv.URL)
	rq.AddSession(requesterSession("alice", "sid=alice"))
	rq.AddSession(requesterSession("bob", "sid=bob"))

	// 直接验证探测逻辑的判据（不依赖 engine 私有方法）
	got := probeIdentities(t, rq, srv.URL)
	t.Logf("识别结果: %v", got)

	if len(got) != 2 {
		t.Fatalf("应识别出 2 个身份，实际 %d", len(got))
	}
	if !strings.Contains(got["alice"], "alice") {
		t.Errorf("alice 的身份不对: %s", got["alice"])
	}
	if !strings.Contains(got["bob"], "bob") {
		t.Errorf("bob 的身份不对: %s", got["bob"])
	}
	if got["alice"] == got["bob"] {
		t.Error("两个身份的标识不该相同")
	}
}

// TestIdentityProbeUnauthorized 未登录时不该识别出身份。
func TestIdentityProbeUnauthorized(t *testing.T) {
	srv := identityFixture(t)
	defer srv.Close()
	rq := newTestRequester(t, srv.URL)
	// 不注册任何身份
	got := probeIdentities(t, rq, srv.URL)
	if len(got) != 0 {
		t.Errorf("没有身份却识别出 %v", got)
	}
}

// TestIdentitySkipsLongResponse 长 HTML 响应不算身份信息。
func TestIdentitySkipsLongResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 所有路径都返回 SPA 首页（含 "id" 字样但是长 HTML）
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><div id="root">`+strings.Repeat("x", 5000)+`</div></html>`)
	}))
	defer srv.Close()
	rq := newTestRequester(t, srv.URL)
	rq.AddSession(requesterSession("r1", "sid=x"))
	got := probeIdentities(t, rq, srv.URL)
	if len(got) != 0 {
		t.Errorf("SPA 首页不该被识别成身份: %v", got)
	}
	t.Log("正确跳过长响应")
}

// TestIdentityFactsMultiple 多个不同用户要提示"可以做越权对比"。
func TestIdentityFactsMultiple(t *testing.T) {
	got := map[string]string{"role1": "id=1 / username=alice", "role2": "id=2 / username=bob"}
	f := formatIdentityFacts(got)
	t.Logf("%s", f)
	if !strings.Contains(f, "不同用户") {
		t.Error("应提示是不同用户")
	}
	if !strings.Contains(f, "alice") || !strings.Contains(f, "bob") {
		t.Error("应列出用户名")
	}
}

// TestIdentityFactsSame 标识相同时要提示谨慎。
func TestIdentityFactsSame(t *testing.T) {
	got := map[string]string{"role1": "id=1 / username=alice", "role2": "id=1 / username=alice"}
	f := formatIdentityFacts(got)
	t.Logf("%s", f)
	if !strings.Contains(f, "需谨慎") && !strings.Contains(f, "无法确认") {
		t.Error("标识相同时应提示谨慎")
	}
}
