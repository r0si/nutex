package tests

import (
	"encoding/json"
	"testing"

	"nutex/daemon/internal/graph"
)

func jsonMarshal(v any) ([]byte, error)  { return json.Marshal(v) }
func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

// memKV 内存版 KV，测试用。
type memKV struct {
	data map[string][]byte
}

func newMemKV() *memKV { return &memKV{data: map[string][]byte{}} }

func (m *memKV) SaveJSON(key string, v any) error {
	b, err := jsonMarshal(v)
	if err != nil {
		return err
	}
	m.data[key] = b
	return nil
}

func (m *memKV) LoadJSON(key string, v any) bool {
	b, ok := m.data[key]
	if !ok {
		return false
	}
	return jsonUnmarshal(b, v) == nil
}

// TestGraphPersistRoundTrip 图存了再读，节点与探索记录都在。
func TestGraphPersistRoundTrip(t *testing.T) {
	kv := newMemKV()
	g := graph.New(100)
	ep := g.AddEndpoint("GET", "/api/users", 200, []string{"id", "page"})
	g.AddEndpoint("POST", "/order/create", 200, []string{"price"})
	g.AddSession("role1", []string{"Cookie"})
	g.AddFinding("f1", "sqli", "/api/users?id", "high")
	g.Note(ep, "sqli", "fail", "长度未变", 12)
	g.Note(ep, "xss", "pass", "可执行上下文", 15)

	if err := g.SaveTo(kv); err != nil {
		t.Fatalf("保存失败: %v", err)
	}
	t.Logf("落盘 %d 字节", len(kv.data[graph.Key]))

	// 新图加载
	g2 := graph.New(100)
	if !g2.LoadFrom(kv) {
		t.Fatal("加载失败")
	}
	c := g2.Counts()
	if c[graph.KindEndpoint] != 2 || c[graph.KindParam] != 3 ||
		c[graph.KindSession] != 1 || c[graph.KindFinding] != 1 {
		t.Errorf("节点数不对: %v", c)
	}
	if c["attempts"] != 2 {
		t.Errorf("探索记录应为 2，实际 %d", c["attempts"])
	}
	a, ok := g2.Tried(ep, "xss")
	if !ok || a.Result != "pass" || a.Reason != "可执行上下文" {
		t.Errorf("记录没恢复: %+v", a)
	}
	t.Logf("恢复后: %v", c)
}

// TestGraphPersistMerge 已有节点优先保留（本次观测比盘上的新）。
func TestGraphPersistMerge(t *testing.T) {
	kv := newMemKV()
	old := graph.New(100)
	ep := old.AddEndpoint("GET", "/x", 200, nil)
	old.Note(ep, "sqli", "fail", "旧的失败原因", 1)
	_ = old.SaveTo(kv)

	cur := graph.New(100)
	cur.AddEndpoint("GET", "/x", 500, nil) // 本次看到 500
	cur.Note(ep, "sqli", "pass", "新的通过", 9)
	if !cur.LoadFrom(kv) {
		t.Fatal("加载失败")
	}
	a, _ := cur.Tried(ep, "sqli")
	if a.Result != "pass" || a.Reason != "新的通过" {
		t.Errorf("本次记录应优先，实际 %+v", a)
	}
	// 节点数不应翻倍
	if n := cur.Counts()[graph.KindEndpoint]; n != 1 {
		t.Errorf("合并不该产生重复节点，实际 %d", n)
	}
	t.Logf("合并后探索: %s → %s", a.Result, a.Reason)
}

// TestGraphPersistEmpty 空 KV 加载要安全返回 false，不 panic。
func TestGraphPersistEmpty(t *testing.T) {
	g := graph.New(10)
	if g.LoadFrom(newMemKV()) {
		t.Error("空 KV 不该返回 true")
	}
	if g.LoadFrom(nil) {
		t.Error("nil 不该返回 true")
	}
	// 空图保存也不该炸
	if err := g.SaveTo(newMemKV()); err != nil {
		t.Errorf("空图保存失败: %v", err)
	}
}

// TestGraphReset 换目标时清空。
func TestGraphReset(t *testing.T) {
	g := graph.New(50)
	g.AddEndpoint("GET", "/a", 200, []string{"x"})
	g.Note("ep:GET:/a", "sqli", "fail", "", 0)
	g.Reset()
	c := g.Counts()
	if c[graph.KindEndpoint] != 0 || c["attempts"] != 0 {
		t.Errorf("Reset 没清干净: %v", c)
	}
}

// TestGraphStats 统计结构给界面用。
func TestGraphStats(t *testing.T) {
	g := graph.New(50)
	ep := g.AddEndpoint("GET", "/a", 200, []string{"id"})
	g.AddSession("r1", []string{"Cookie"})
	g.Note(ep, "sqli", "fail", "no", 0)
	g.Note(ep, "xss", "pass", "yes", 1)
	s := g.Stats()
	t.Logf("stats: %v", s)
	if s["total_attempts"] != 2 {
		t.Errorf("total_attempts 不对: %v", s["total_attempts"])
	}
	byRes, _ := s["attempts"].(map[string]int)
	if byRes["fail"] != 1 || byRes["pass"] != 1 {
		t.Errorf("结果统计不对: %v", byRes)
	}
	if len(s["recent"].([]graph.Attempt)) != 2 {
		t.Errorf("recent 不对")
	}
}
