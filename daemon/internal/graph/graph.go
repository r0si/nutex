// Package graph 是资产图与探索图的合并实现。
//
// 参照 ARTEX 的双图模型：
//
//	Asset Graph       对目标知道什么（主机 / 端点 / 参数 / 身份 / 凭据）
//	Exploration Graph 试过什么、结果如何（哪些死路、哪些有戏）
//
// 为什么不能只靠事件流：事件是线性的、只增不改、重启即丢。
// 模型需要的是"当前状态"，比如"这个端点试过 sqli 了，失败原因是长度没变"——
// 这必须是可查询的结构，不是翻日志。
package graph

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Kind 节点类型。
const (
	KindHost     = "host"
	KindEndpoint = "endpoint"
	KindParam    = "param"
	KindSession  = "session"
	KindFinding  = "finding"
	KindForm     = "form"
)

// Node 一个资产节点。
type Node struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Label     string            `json:"label"`
	Attrs     map[string]string `json:"attrs,omitempty"`
	FirstSeen time.Time         `json:"first_seen"`
	LastSeen  time.Time         `json:"last_seen"`
	Hits      int               `json:"hits"`
}

// Edge 两个节点之间的关系。
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"` // contains / accepts / auth_as / leads_to
}

// Attempt 一次探索记录。
type Attempt struct {
	// Key 形如 "ep:GET:/api/users#sqli"
	NodeID string    `json:"node_id"`
	Action string    `json:"action"`
	Result string    `json:"result"` // pass / fail / inconclusive / error
	Reason string    `json:"reason,omitempty"`
	Seq    int64     `json:"seq,omitempty"`
	TS     time.Time `json:"ts"`
}

// Graph 资产 + 探索。
type Graph struct {
	mu       sync.Mutex
	nodes    map[string]*Node
	edges    map[string]*Edge // key: from|kind|to
	attempts map[string]*Attempt
	order    []string
	maxNodes int
}

// New 构造。maxNodes 防止被无限分页站点撑爆。
func New(maxNodes int) *Graph {
	if maxNodes <= 0 {
		maxNodes = 4000
	}
	return &Graph{
		nodes:    map[string]*Node{},
		edges:    map[string]*Edge{},
		attempts: map[string]*Attempt{},
		maxNodes: maxNodes,
	}
}

// EndpointID 端点的稳定 ID：方法 + 归一化 URL。
func EndpointID(method, url string) string {
	return "ep:" + strings.ToUpper(method) + ":" + url
}

// ParamID 参数的稳定 ID。
func ParamID(endpointID, name string) string {
	return "param:" + endpointID + "#" + strings.ToLower(name)
}

// SessionID 身份节点 ID。
func SessionID(role string) string { return "sess:" + role }

// ─────────────────────────────────────────── 写

// AddEndpoint 登记一个观测到的端点（幂等）。
func (g *Graph) AddEndpoint(method, url string, status int, params []string) string {
	g.mu.Lock()
	defer g.mu.Unlock()

	id := EndpointID(method, url)
	n := g.touch(id, KindEndpoint, method+" "+url)
	n.Attrs["method"] = strings.ToUpper(method)
	n.Attrs["url"] = url
	if status > 0 {
		n.Attrs["status"] = fmt.Sprint(status)
	}
	if len(params) > 0 {
		n.Attrs["params"] = strings.Join(params, ",")
	}
	for _, p := range params {
		pid := ParamID(id, p)
		pn := g.touch(pid, KindParam, p)
		pn.Attrs["endpoint"] = id
		g.link(id, pid, "accepts")
	}
	return id
}

// AddSession 登记一个身份。
func (g *Graph) AddSession(role string, headerNames []string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	id := SessionID(role)
	n := g.touch(id, KindSession, role)
	if len(headerNames) > 0 {
		n.Attrs["headers"] = strings.Join(headerNames, ",")
	}
	return id
}

// AddForm 登记一个表单。
//
// 表单是登录与提交类测试的入口：字段名、CSRF 令牌、提交地址都从这里来。
// 没有它，模型只能猜字段名 —— 那是登录失败最常见的原因。
func (g *Graph) AddForm(action, method string, fields []string, isLogin bool) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	id := "form:" + strings.ToUpper(method) + ":" + action
	n := g.touch(id, KindForm, method+" "+action)
	n.Attrs["method"] = strings.ToUpper(method)
	n.Attrs["action"] = action
	if len(fields) > 0 {
		n.Attrs["fields"] = strings.Join(fields, ",")
	}
	if isLogin {
		n.Attrs["login"] = "true"
	}
	return id
}

// AddFinding 登记一条确认结论。
func (g *Graph) AddFinding(id, class, where, severity string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	fid := "find:" + id
	n := g.touch(fid, KindFinding, class+" @ "+where)
	n.Attrs["class"] = class
	n.Attrs["where"] = where
	n.Attrs["severity"] = severity
}

// Note 记录一次探索结果。
//
// 这是探索图的核心：同一组合只保留最后一次，并累计次数。
func (g *Graph) Note(nodeID, action, result, reason string, seq int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := nodeID + "|" + action
	a, ok := g.attempts[key]
	if !ok {
		a = &Attempt{NodeID: nodeID, Action: action}
		g.attempts[key] = a
	}
	a.Result = result
	a.Reason = reason
	a.Seq = seq
	a.TS = time.Now()
	g.touch(nodeID, "", nodeID)
}

// ─────────────────────────────────────────── 读

// Tried 这个组合试过吗，结果如何。
func (g *Graph) Tried(nodeID, action string) (Attempt, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a, ok := g.attempts[nodeID+"|"+action]
	if !ok {
		return Attempt{}, false
	}
	return *a, true
}

// Counts 各类节点数量。
func (g *Graph) Counts() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string]int{}
	for _, n := range g.nodes {
		out[n.Kind]++
	}
	out["attempts"] = len(g.attempts)
	return out
}

// Summary 生成给模型看的资产摘要。
//
// 比一句"27 个端点"有用得多：列出带参端点、已试组合、最近的失败原因。
// maxEndpoints 控制列多少条 —— 太长会挤掉观察数据。
func (g *Graph) Summary(maxEndpoints int) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if maxEndpoints <= 0 {
		maxEndpoints = 12
	}

	var eps, params, sessions, findings []*Node
	for _, n := range g.nodes {
		switch n.Kind {
		case KindEndpoint:
			eps = append(eps, n)
		case KindParam:
			params = append(params, n)
		case KindSession:
			sessions = append(sessions, n)
		case KindFinding:
			findings = append(findings, n)
		}
	}
	sort.Slice(eps, func(i, j int) bool { return eps[i].ID < eps[j].ID })
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ID < sessions[j].ID })
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })

	var b strings.Builder
	fmt.Fprintf(&b, "资产：端点 %d · 参数 %d · 身份 %d · 结论 %d · 已试组合 %d\n",
		len(eps), len(params), len(sessions), len(findings), len(g.attempts))

	if len(sessions) > 0 {
		names := make([]string, 0, len(sessions))
		for _, s := range sessions {
			names = append(names, s.Label)
		}
		fmt.Fprintf(&b, "身份：%s\n", strings.Join(names, ", "))
	}

	// 带参数的端点优先列 —— 那才是能测的地方
	var withParam []*Node
	for _, e := range eps {
		if e.Attrs["params"] != "" {
			withParam = append(withParam, e)
		}
	}
	list := withParam
	if len(list) == 0 {
		list = eps
	}
	if len(list) > 0 {
		fmt.Fprintf(&b, "\n端点（%d 个带参 / 共 %d 个）：\n", len(withParam), len(eps))
		for i, e := range list {
			if i >= maxEndpoints {
				fmt.Fprintf(&b, "  …还有 %d 个\n", len(list)-maxEndpoints)
				break
			}
			ps := e.Attrs["params"]
			if ps == "" {
				ps = "无参数"
			}
			fmt.Fprintf(&b, "  %s %s  [%s]\n", e.Attrs["method"], e.Attrs["url"], ps)
		}
	}

	// 已试组合：按结果分组，让模型知道哪些路走不通
	if len(g.attempts) > 0 {
		var fails, passes []*Attempt
		for _, a := range g.attempts {
			switch a.Result {
			case "fail":
				fails = append(fails, a)
			case "pass":
				passes = append(passes, a)
			}
		}
		sort.Slice(fails, func(i, j int) bool { return fails[i].TS.After(fails[j].TS) })
		if len(passes) > 0 {
			b.WriteString("\n已验证可用的方向：\n")
			for i, a := range passes {
				if i >= 5 {
					break
				}
				fmt.Fprintf(&b, "  %s → %s\n", a.NodeID, a.Reason)
			}
		}
		if len(fails) > 0 {
			b.WriteString("\n已排除的方向（不要再试）：\n")
			for i, a := range fails {
				if i >= 8 {
					break
				}
				fmt.Fprintf(&b, "  %s · %s → %s\n", a.NodeID, a.Action, trunc(a.Reason, 60))
			}
		}
	}

	var forms []*Node
	for _, n := range g.nodes {
		if n.Kind == KindForm {
			forms = append(forms, n)
		}
	}
	if len(forms) > 0 {
		sort.Slice(forms, func(i, j int) bool { return forms[i].ID < forms[j].ID })
		b.WriteString("\n表单：\n")
		for i, f := range forms {
			if i >= 5 {
				break
			}
			tag := ""
			if f.Attrs["login"] == "true" {
				tag = " [登录表单]"
			}
			fmt.Fprintf(&b, "  %s %s  字段:%s%s\n",
				f.Attrs["method"], f.Attrs["action"], f.Attrs["fields"], tag)
		}
	}

	if len(findings) > 0 {
		b.WriteString("\n已确认结论：\n")
		for i, f := range findings {
			if i >= 6 {
				break
			}
			fmt.Fprintf(&b, "  [%s] %s @ %s\n", f.Attrs["severity"], f.Attrs["class"], f.Attrs["where"])
		}
	}
	return b.String()
}

// Nodes 全部节点（导出/落库用）。
func (g *Graph) Nodes() []Node {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Attempts 全部探索记录。
func (g *Graph) Attempts() []Attempt {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Attempt, 0, len(g.attempts))
	for _, a := range g.attempts {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS.After(out[j].TS) })
	return out
}

// ─────────────────────────────────────────── 内部

// touch 取或建节点，并刷新 LastSeen。
// 节点数超上限后不再新增（防止无限分页撑爆内存）。
func (g *Graph) touch(id, kind, label string) *Node {
	if n, ok := g.nodes[id]; ok {
		n.LastSeen = time.Now()
		n.Hits++
		return n
	}
	if len(g.nodes) >= g.maxNodes {
		// 退化成临时节点，不进 map
		return &Node{ID: id, Kind: kind, Label: label, Attrs: map[string]string{}}
	}
	n := &Node{
		ID: id, Kind: kind, Label: label,
		Attrs: map[string]string{}, FirstSeen: time.Now(), LastSeen: time.Now(), Hits: 1,
	}
	g.nodes[id] = n
	g.order = append(g.order, id)
	return n
}

func (g *Graph) link(from, to, kind string) {
	key := from + "|" + kind + "|" + to
	if _, ok := g.edges[key]; ok {
		return
	}
	g.edges[key] = &Edge{From: from, To: to, Kind: kind}
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
