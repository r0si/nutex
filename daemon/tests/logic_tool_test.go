package tests

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/tool"
)

// newLogicRequester 允许状态变更（L2）的请求器。
// 默认策略禁止 POST 写操作 —— 那是对的，但测业务逻辑必须显式放开。
func newLogicRequester(t *testing.T, target string) *requester.Requester {
	t.Helper()
	g := scope.New(scope.Manifest{
		Target: target, ScopeHosts: []string{"127.0.0.1"},
		AllowedPorts: allPorts(), AllowPrivateIPs: true, MaxRPS: 500,
	})
	pl := policy.Default()
	pl.MaxRPS = 500
	pl.AllowStateChange = true
	pl.MaxRisk = "L2"
	pl.L2AllowPaths = []string{"/order/", "/cart/"}
	pe, _ := policy.New(pl)
	return requester.New(g, pe, nil)
}

// logicFixture 一个不幂等的下单接口 + 接受负价的结算接口。
func logicFixture(t *testing.T) *httptest.Server {
	t.Helper()
	var seq int64
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/order/create":
			// 每次调用都建新单
			id := atomic.AddInt64(&seq, 1) + 1000
			fmt.Fprintf(w, `{"code":0,"order_id":%d,"status":"created"}`, id)
		case "/order/safe":
			// 幂等：总是返回同一个单号
			fmt.Fprint(w, `{"code":0,"order_id":8888,"status":"exists"}`)
		case "/cart/amount":
			// 不校验价格
			price := r.FormValue("price")
			if price == "" {
				price = "100"
			}
			fmt.Fprintf(w, `{"code":0,"amount":%s,"currency":"CNY"}`, price)
		case "/cart/verify":
			// 校验价格必须为正
			price := r.FormValue("price")
			if strings.HasPrefix(price, "-") || price == "0" {
				w.WriteHeader(400)
				fmt.Fprint(w, `{"error":"invalid amount"}`)
				return
			}
			fmt.Fprintf(w, `{"code":0,"amount":%s}`, price)
		default:
			w.WriteHeader(404)
		}
	}))
}

// TestLogicIdempotencyDetects 不幂等的创建接口要能识别。
func TestLogicIdempotencyDetects(t *testing.T) {
	srv := logicFixture(t)
	defer srv.Close()
	rq := newLogicRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.TestLogic{RQ: rq, Clamps: func(u string) (string, bool) { return u, true }})

	out := reg.Call(context.Background(), "test_logic", map[string]any{
		"url": srv.URL + "/order/create", "kind": "idempotency", "body": "item=1&qty=1",
	})
	if !out.OK {
		t.Fatalf("失败: %s", out.Summary)
	}
	t.Logf("%s", out.Summary)
	if same, _ := out.Data["same_resource"].(bool); same {
		t.Error("两次产生了不同订单号，应判为不幂等")
	}
	if s, _ := out.Data["suggest_report"].(bool); !s {
		t.Error("应建议提交结论")
	}
	if vc, _ := out.Data["suggest_vuln_class"].(string); vc != "logic_flaw" {
		t.Errorf("建议漏洞类应为 logic_flaw，实际 %s", vc)
	}
}

// TestLogicIdempotencySafe 幂等接口不能误报。
func TestLogicIdempotencySafe(t *testing.T) {
	srv := logicFixture(t)
	defer srv.Close()
	rq := newLogicRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.TestLogic{RQ: rq, Clamps: func(u string) (string, bool) { return u, true }})

	out := reg.Call(context.Background(), "test_logic", map[string]any{
		"url": srv.URL + "/order/safe", "kind": "idempotency",
	})
	t.Logf("%s", out.Summary)
	if same, _ := out.Data["same_resource"].(bool); !same {
		t.Error("同一订单号应判为幂等")
	}
	if s, _ := out.Data["suggest_report"].(bool); s {
		t.Error("幂等接口不该建议提交")
	}
}

// TestLogicTamperAccepted 接受负价的接口要能识别。
func TestLogicTamperAccepted(t *testing.T) {
	srv := logicFixture(t)
	defer srv.Close()
	rq := newLogicRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.TestLogic{RQ: rq, Clamps: func(u string) (string, bool) { return u, true }})

	out := reg.Call(context.Background(), "test_logic", map[string]any{
		"url": srv.URL + "/cart/amount", "kind": "tamper",
		"body": "item=1&price=100", "param": "price",
	})
	if !out.OK {
		t.Fatalf("失败: %s / %s", out.Summary, out.Err)
	}
	t.Logf("%s", out.Summary)

	if a, _ := out.Data["accepted"].(bool); !a {
		t.Error("应判定为接受")
	}
	if e, _ := out.Data["echoed"].(bool); !e {
		t.Error("响应里应出现篡改值")
	}
	if s, _ := out.Data["suggest_report"].(bool); !s {
		t.Error("应建议提交结论")
	}
	if bad, _ := out.Data["bad_value"].(string); bad != "-100" {
		t.Errorf("非法值应为 -100，实际 %s", bad)
	}
}

// TestLogicTamperStrict 有校验的接口不能误报。
func TestLogicTamperStrict(t *testing.T) {
	srv := logicFixture(t)
	defer srv.Close()
	rq := newLogicRequester(t, srv.URL)
	reg := tool.NewRegistry()
	reg.Add(tool.TestLogic{RQ: rq, Clamps: func(u string) (string, bool) { return u, true }})

	out := reg.Call(context.Background(), "test_logic", map[string]any{
		"url": srv.URL + "/cart/verify", "kind": "tamper",
		"body": "price=100", "param": "price",
	})
	t.Logf("%s", out.Summary)
	if s, _ := out.Data["suggest_report"].(bool); s {
		t.Error("有校验的接口不该建议提交")
	}
	sig, _ := out.Data["signal"].(map[string]any)
	if st, _ := sig["status"].(int); st != 400 {
		t.Errorf("signal 状态应为 400，实际 %v", st)
	}
}

// TestLogicTamperNoParam 没有指定参数名时明确报错。
func TestLogicTamperNoParam(t *testing.T) {
	rq := newTestRequester(t, "http://127.0.0.1:1")
	reg := tool.NewRegistry()
	reg.Add(tool.TestLogic{RQ: rq})
	out := reg.Call(context.Background(), "test_logic", map[string]any{
		"url": "http://127.0.0.1:1/x", "kind": "tamper",
	})
	if out.OK {
		t.Error("缺 param 不该成功")
	}
	t.Logf("%s", out.Summary)
}

// TestLogicBadKind 非法 kind 要拒绝。
func TestLogicBadKind(t *testing.T) {
	rq := newTestRequester(t, "http://127.0.0.1:1")
	reg := tool.NewRegistry()
	reg.Add(tool.TestLogic{RQ: rq})
	out := reg.Call(context.Background(), "test_logic", map[string]any{
		"url": "http://127.0.0.1:1/x", "kind": "delete-everything",
	})
	if out.OK {
		t.Error("非法 kind 不该成功")
	}
	if !strings.Contains(out.Err, "kind") {
		t.Errorf("错误信息应提到 kind: %s", out.Err)
	}
}
