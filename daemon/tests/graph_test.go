package tests

import (
	"strings"
	"testing"
	"time"

	"nutex/daemon/internal/graph"
)

// TestGraphEndpoints 端点登记幂等，参数建边。
func TestGraphEndpoints(t *testing.T) {
	g := graph.New(100)
	g.AddEndpoint("GET", "/api/users", 200, []string{"id", "page"})
	g.AddEndpoint("GET", "/api/users", 200, []string{"id", "page"}) // 重复

	c := g.Counts()
	if c[graph.KindEndpoint] != 1 {
		t.Errorf("端点应幂等，实际 %d", c[graph.KindEndpoint])
	}
	if c[graph.KindParam] != 2 {
		t.Errorf("应有 2 个参数，实际 %d", c[graph.KindParam])
	}
	t.Logf("计数: %v", c)

	// 参数节点能查到归属
	nodes := g.Nodes()
	found := false
	for _, n := range nodes {
		if n.Kind == graph.KindParam && n.Label == "id" {
			if strings.Contains(n.Attrs["endpoint"], "/api/users") {
				found = true
			}
		}
	}
	if !found {
		t.Error("参数节点没有回指端点")
	}
}

// TestGraphAttempts 探索记录：同组合只保留最后一次。
func TestGraphAttempts(t *testing.T) {
	g := graph.New(100)
	ep := g.AddEndpoint("GET", "/product", 200, []string{"id"})

	if _, ok := g.Tried(ep, "sqli"); ok {
		t.Error("没试过不该返回 true")
	}

	g.Note(ep, "sqli", "fail", "长度变化 0.3% < 15%", 42)
	a, ok := g.Tried(ep, "sqli")
	if !ok {
		t.Fatal("应该记录到")
	}
	if a.Result != "fail" || a.Seq != 42 {
		t.Errorf("记录不对: %+v", a)
	}

	// 再记一次，覆盖
	g.Note(ep, "sqli", "pass", "长度 7712→3410", 50)
	a2, _ := g.Tried(ep, "sqli")
	if a2.Result != "pass" {
		t.Errorf("应被覆盖为 pass，实际 %s", a2.Result)
	}
	if n := len(g.Attempts()); n != 1 {
		t.Errorf("同组合只应一条，实际 %d", n)
	}
	t.Logf("最终: %s → %s", a2.Result, a2.Reason)
}

// TestGraphSummary 摘要要能指导模型 —— 列出带参端点、已排除方向。
func TestGraphSummary(t *testing.T) {
	g := graph.New(100)
	ep1 := g.AddEndpoint("GET", "/product", 200, []string{"id"})
	g.AddEndpoint("GET", "/static/app.js", 200, nil)
	g.AddEndpoint("POST", "/order/create", 200, []string{"price", "qty"})
	g.AddSession("role1", []string{"Cookie"})
	g.AddSession("role2", []string{"Cookie"})
	g.AddFinding("f1", "sqli", "/product?id", "critical")

	g.Note(ep1, "xss", "fail", "payload 被 HTML 转义", 0)
	g.Note(ep1, "sqli", "pass", "长度 7712→3410", 12)

	s := g.Summary(10)
	t.Logf("\n%s", s)

	for _, want := range []string{"端点 3", "参数 3", "身份 2", "结论 1",
		"role1", "role2", "/product", "price", "sqli", "已排除", "payload 被 HTML 转义"} {
		if !strings.Contains(s, want) {
			t.Errorf("摘要缺 %q", want)
		}
	}
	// 带参端点要排在前面
	if strings.Index(s, "/product") > strings.Index(s, "app.js") && strings.Contains(s, "app.js") {
		t.Error("带参端点应排在无参端点之前")
	}
}

// TestGraphMaxNodes 节点上限生效，不能无限增长。
func TestGraphMaxNodes(t *testing.T) {
	g := graph.New(10)
	for i := 0; i < 50; i++ {
		g.AddEndpoint("GET", "/p/"+itoa(i), 200, nil)
	}
	c := g.Counts()
	if c[graph.KindEndpoint] > 10 {
		t.Errorf("应限制在 10 个，实际 %d", c[graph.KindEndpoint])
	}
	t.Logf("限制后: %d 个端点", c[graph.KindEndpoint])
}

// TestGraphConcurrent 并发登记不能崩（agent 是多 worker 的）。
func TestGraphConcurrent(t *testing.T) {
	g := graph.New(500)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func(n int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 100; j++ {
				ep := g.AddEndpoint("GET", "/x/"+itoa(n), 200, []string{"id"})
				g.Note(ep, "sqli", "fail", "no diff", 0)
				g.Counts()
				g.Summary(5)
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if g.Counts()[graph.KindEndpoint] != 8 {
		t.Errorf("应有 8 个端点，实际 %d", g.Counts()[graph.KindEndpoint])
	}
	_ = time.Now
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
