package graph

import (
	"sort"
	"time"
)

// KVSink 持久化目标。用接口而不是直接依赖 store ——
// 换存储后端不用改图本身（和 autopilot.Memory 的做法一致）。
type KVSink interface {
	SaveJSON(key string, v any) error
	LoadJSON(key string, v any) bool
}

// Key 落库键名。
const Key = "graph.asset"

// snapshot 落盘形态。
//
// 只存节点与探索记录，边可以按节点属性重建 —— 少一个表就少一份不一致。
type snapshot struct {
	Nodes    []Node    `json:"nodes"`
	Attempts []Attempt `json:"attempts"`
	SavedAt  time.Time `json:"saved_at"`
}

// SaveTo 落盘。
func (g *Graph) SaveTo(kv KVSink) error {
	if kv == nil {
		return nil
	}
	snap := snapshot{
		Nodes:    g.Nodes(),
		Attempts: g.Attempts(),
		SavedAt:  time.Now(),
	}
	return kv.SaveJSON(Key, snap)
}

// LoadFrom 从盘上恢复。返回是否加载到内容。
//
// 合并语义：已有的节点/记录优先保留（本次运行观测到的是更新的），
// 盘上的只在缺失时补进来。
func (g *Graph) LoadFrom(kv KVSink) bool {
	if kv == nil {
		return false
	}
	var snap snapshot
	if !kv.LoadJSON(Key, &snap) || len(snap.Nodes) == 0 {
		return false
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	for _, n := range snap.Nodes {
		if _, exists := g.nodes[n.ID]; exists {
			continue
		}
		if len(g.nodes) >= g.maxNodes {
			break
		}
		node := n
		if node.Attrs == nil {
			node.Attrs = map[string]string{}
		}
		g.nodes[node.ID] = &node
		g.order = append(g.order, node.ID)
		// 参数节点从属性里重建边
		if node.Kind == KindParam {
			if ep := node.Attrs["endpoint"]; ep != "" {
				g.link(ep, node.ID, "accepts")
			}
		}
	}
	for _, a := range snap.Attempts {
		key := a.NodeID + "|" + a.Action
		if _, exists := g.attempts[key]; exists {
			continue
		}
		att := a
		g.attempts[key] = &att
	}
	return true
}

// Reset 清空（换目标时用）。
func (g *Graph) Reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nodes = map[string]*Node{}
	g.edges = map[string]*Edge{}
	g.attempts = map[string]*Attempt{}
	g.order = nil
}

// Stats 给界面/报告用的统计。
func (g *Graph) Stats() map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	byKind := map[string]int{}
	for _, n := range g.nodes {
		byKind[n.Kind]++
	}
	byResult := map[string]int{}
	for _, a := range g.attempts {
		byResult[a.Result]++
	}
	// 最近 10 条探索记录
	recent := make([]Attempt, 0, len(g.attempts))
	for _, a := range g.attempts {
		recent = append(recent, *a)
	}
	sort.Slice(recent, func(i, j int) bool { return recent[i].TS.After(recent[j].TS) })
	if len(recent) > 10 {
		recent = recent[:10]
	}
	return map[string]any{
		"nodes": byKind, "attempts": byResult, "total_attempts": len(g.attempts),
		"recent": recent,
	}
}
