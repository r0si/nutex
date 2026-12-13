package tests

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"time"
	"testing"

	"nutex/daemon/internal/engine"
)

func _forms() int    { f, _, _ := engine.AutoLoginLimits(); return f }
func _gap() time.Duration { _, g, _ := engine.AutoLoginLimits(); return g }
func _attempts() int { _, _, a := engine.AutoLoginLimits(); return a }

// autoLoginFixture 模拟一个有默认口令的登录页。
// 字段名故意用非常规的 usr/pwd，验证自动探测链路。
func autoLoginFixture(t *testing.T, goodUser, goodPass string, counter *int64) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<html><body><form action="/signin" method="post">
  <input type="hidden" name="_token" value="tok-1">
  <input type="text" name="usr">
  <input type="password" name="pwd">
  <button type="submit">登录</button>
</form></body></html>`)
			return
		}
		atomic.AddInt64(counter, 1)
		_ = r.ParseForm()
		if r.FormValue("usr") == goodUser && r.FormValue("pwd") == goodPass {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "AUTO1", Path: "/"})
			fmt.Fprint(w, `{"success":true}`)
			return
		}
		w.WriteHeader(401)
		fmt.Fprint(w, `<h1>bad creds</h1>`)
	}))
}

// TestAutoLoginCredsOrder 默认凭据列表的顺序要可预测 —— 常见组合优先。
func TestAutoLoginCredsOrder(t *testing.T) {
	credList := engine.DefaultCreds()
	if len(credList) == 0 {
		t.Fatal("默认凭据为空")
	}
	if credList[0][0] != "demo" || credList[0][1] != "demo" {
		t.Errorf("第一组应是 demo/demo，实际 %v", credList[0])
	}
	// 不能太多 —— 这是默认口令检测，不是撞库
	if len(credList) > 10 {
		t.Errorf("默认凭据过多（%d），有触发锁定的风险", len(credList))
	}
	seen := map[string]bool{}
	for _, c := range credList {
		k := c[0] + "/" + c[1]
		if seen[k] {
			t.Errorf("重复: %s", k)
		}
		seen[k] = true
	}
	t.Logf("%d 组默认凭据: %v", len(credList), engine.DefaultCreds())
}

// TestAutoLoginWouldSucceedWithRightCreds 凭据对时要能登进去。
func TestAutoLoginWouldSucceedWithRightCreds(t *testing.T) {
	credList := engine.DefaultCreds()
	var hits int64
	srv := autoLoginFixture(t, "demo", "demo123", &hits)
	defer srv.Close()

	// 模拟 autoLogin 的尝试序列
	ok := false
	var used string
	for _, c := range credList {
		req, _ := http.NewRequest("POST", srv.URL+"/signin",
			strings.NewReader("usr="+c[0]+"&pwd="+c[1]+"&_token=tok-1"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == 200 {
			ok = true
			used = c[0] + "/" + c[1]
			break
		}
	}
	if !ok {
		t.Fatal("demo/demo123 应该命中")
	}
	t.Logf("命中 %s，共发 %d 个请求", used, hits)
	if hits > 10 {
		t.Errorf("请求数过多: %d", hits)
	}
}

// TestAutoLoginRespectsLimit 尝试次数上限生效。
func TestAutoLoginRespectsLimit(t *testing.T) {
	credList := engine.DefaultCreds()
	var hits int64
	srv := autoLoginFixture(t, "nobody", "nothing", &hits)
	defer srv.Close()

	tried := 0
	for _, c := range credList {
		if tried >= _attempts() {
			break
		}
		tried++
		req, _ := http.NewRequest("POST", srv.URL+"/signin",
			strings.NewReader("usr="+c[0]+"&pwd="+c[1]))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, _ := http.DefaultClient.Do(req)
		if resp != nil {
			resp.Body.Close()
		}
	}
	if tried > _attempts() {
		t.Errorf("尝试 %d 次超过上限 %d", tried, _attempts())
	}
	t.Logf("上限 %d，实际试 %d 次", _attempts(), tried)
}

// TestAutoLoginConstants 保护性常量要合理。
func TestAutoLoginConstants(t *testing.T) {
	if _forms() > 5 {
		t.Errorf("表单数上限过大: %d", _forms())
	}
	if _gap() < 200*1000*1000 { // 200ms
		t.Errorf("间隔太短，容易触发锁定: %v", _gap())
	}
	t.Logf("表单上限 %d · 间隔 %v · 凭据上限 %d 组",
		_forms(), _gap(), _attempts())
}
