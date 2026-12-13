// Package tool 是模型可以调用的动作层。
//
// 设计参照 ARTEX 的 worker / CyberStrikeAI 的 MCP 工具：
// 模型不再只能在"折叠好的候选里选一个"，而是可以
//
//	看资产 → 发请求 → 读响应 → 再决定下一步
//
// 三条不可让步的约束：
//  1. 所有出网请求仍走 Requester（Scope / Policy / 限速 / 审计一个不少）
//  2. 工具只能碰当前目标的资产，不能指定任意 URL 之外的资源
//  3. 每个工具的返回值都是**可观察的事实**，不是结论 —— 结论必须由验证器产
package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/skill"
	"nutex/daemon/internal/surface"
)

// Spec 工具声明。模型看到的只有 Name / Desc / Params。
type Spec struct {
	Name   string         `json:"name"`
	Desc   string         `json:"desc"`
	Params map[string]any `json:"params"` // JSON Schema 片段
}

// Result 一次调用的观察结果。
type Result struct {
	OK      bool           `json:"ok"`
	Summary string         `json:"summary"`         // 一行摘要，给模型看
	Data    map[string]any `json:"data,omitempty"`  // 结构化数据
	Err     string         `json:"error,omitempty"`
}

// Tool 一个可调用动作。
type Tool interface {
	Spec() Spec
	Run(ctx context.Context, args map[string]any) Result
}

// Registry 工具集。每个 target 一套。
type Registry struct {
	tools map[string]Tool
	order []string
}

// NewRegistry 构造空注册表。
func NewRegistry() *Registry { return &Registry{tools: map[string]Tool{}} }

// Add 注册工具。
func (r *Registry) Add(t Tool) {
	n := t.Spec().Name
	if _, ok := r.tools[n]; !ok {
		r.order = append(r.order, n)
	}
	r.tools[n] = t
}

// Specs 返回全部工具声明（顺序稳定）。
func (r *Registry) Specs() []Spec {
	out := make([]Spec, 0, len(r.order))
	for _, n := range r.order {
		out = append(out, r.tools[n].Spec())
	}
	return out
}

// Call 执行一次调用。
func (r *Registry) Call(ctx context.Context, name string, args map[string]any) Result {
	t, ok := r.tools[name]
	if !ok {
		return Result{OK: false, Err: "未知工具 " + name, Summary: "工具不存在"}
	}
	if args == nil {
		args = map[string]any{}
	}
	return t.Run(ctx, args)
}

// ─────────────────────────────────────────── 参数辅助

func str(args map[string]any, k string) string {
	v, _ := args[k]
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case fmt.Stringer:
		return strings.TrimSpace(x.String())
	case float64:
		return fmt.Sprintf("%.0f", x)
	}
	return ""
}

func intArg(args map[string]any, k string, def int) int {
	v, ok := args[k]
	if !ok {
		return def
	}
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		var n int
		if _, err := fmt.Sscanf(x, "%d", &n); err == nil {
			return n
		}
	}
	return def
}

// ─────────────────────────────────────────── list_endpoints

// ListEndpoints 让模型看到当前攻击面。
type ListEndpoints struct {
	Clusters func() []model.ClusterCard
	Limit    int
	// HasSession 有没有已注册身份 —— 影响是否推荐越权类工具
	HasSession func() bool
}

func (t ListEndpoints) Spec() Spec {
	return Spec{
		Name: "list_endpoints",
		Desc: "列出当前已观测到的请求集合（端点 + 参数 + 风险分 + 建议用哪个工具）。在决定测什么之前先调用它。",
		Params: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{"type": "string", "description": "可选：按 URL 或参数名过滤"},
				"only_with_params": map[string]any{"type": "boolean", "description": "只看带参数的端点"},
			},
		},
	}
}

func (t ListEndpoints) Run(_ context.Context, args map[string]any) Result {
	all := t.Clusters()
	q := strings.ToLower(str(args, "query"))
	onlyP := false
	if v, ok := args["only_with_params"].(bool); ok {
		onlyP = v
	}
	limit := t.Limit
	if limit <= 0 {
		limit = 25
	}
	hasSession := t.HasSession != nil && t.HasSession()

	var picked []model.ClusterCard
	for _, c := range all {
		if onlyP && len(c.Params) == 0 {
			continue
		}
		if q != "" {
			hay := strings.ToLower(c.URLTemplate + " " + strings.Join(c.Params, " "))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		picked = append(picked, c)
	}
	sort.Slice(picked, func(i, j int) bool { return picked[i].Score > picked[j].Score })
	if len(picked) > limit {
		picked = picked[:limit]
	}

	rows := make([]map[string]any, 0, len(picked))
	for _, c := range picked {
		rows = append(rows, map[string]any{
			"cluster_id": c.ClusterID, "method": c.Method, "url": c.URLTemplate,
			"params": c.Params, "score": c.Score,
			"try": suggestTools(c, hasSession),
		})
	}
	return Result{
		OK: true, Summary: fmt.Sprintf("共 %d 个端点，返回 %d 个", len(all), len(rows)),
		Data: map[string]any{"total": len(all), "endpoints": rows},
	}
}

// ─────────────────────────────────────────── send_request

// SendRequest 发一次请求并返回状态码/长度/片段。
//
// 这是最危险的工具：它给了模型"自由发请求"的能力。
// 但它仍然走 Requester，所以 Scope / Policy / 熔断 / 审计全部生效 ——
// 模型能决定"发什么"，不能决定"绕过护栏"。
type SendRequest struct {
	RQ     *requester.Requester
	Clamps func(url string) (string, bool) // 把模型给的 URL 收敛到当前目标；false 表示拒绝
	MaxBody int
	// OnResult 每发一次请求就回调，用于登记到资产图。
	OnResult func(method, url string, status int, bytes int)
}

func (t SendRequest) Spec() Spec {
	return Spec{
		Name: "send_request",
		Desc: "向目标发一个 HTTP 请求，返回状态码、响应长度和正文片段。URL 会先做 scope 校验。",
		Params: map[string]any{
			"type": "object",
			"required": []string{"url"},
			"properties": map[string]any{
				"url":     map[string]any{"type": "string", "description": "完整 URL，或 /path 形式（自动补当前目标）"},
				"method":  map[string]any{"type": "string", "enum": []string{"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"}},
				"headers": map[string]any{"type": "object", "description": "附加请求头"},
				"body":    map[string]any{"type": "string", "description": "请求体（表单或 JSON 原文）"},
				"session": map[string]any{"type": "string",
					"description": "用哪个身份发（默认已注入的身份）。传 none 表示强制匿名，用于对照未登录可见面"},
			},
		},
	}
}

func (t SendRequest) Run(ctx context.Context, args map[string]any) Result {
	url := str(args, "url")
	if url == "" {
		return Result{OK: false, Err: "缺少 url", Summary: "参数错误"}
	}
	if t.Clamps != nil {
		u, ok := t.Clamps(url)
		if !ok {
			return Result{OK: false, Err: "URL 不在当前目标范围内", Summary: "拒绝：越界"}
		}
		url = u
	}
	method := strings.ToUpper(str(args, "method"))
	if method == "" {
		method = "GET"
	}
	headers := map[string]string{}
	if hm, ok := args["headers"].(map[string]any); ok {
		for k, v := range hm {
			if s, ok := v.(string); ok {
				headers[k] = s
			}
		}
	}
	req := model.Request{
		Method: method, URL: url, Headers: headers,
		Body: []byte(str(args, "body")), HypothesisID: "agent", Risk: model.RiskL1,
		SessionID: str(args, "session"),
		Via:       "agent",
	}
	ex, err := t.RQ.Send(req)
	if err != nil {
		return Result{OK: false, Err: err.Error(), Summary: "请求被拒或失败: " + err.Error()}
	}
	if t.OnResult != nil {
		t.OnResult(method, url, ex.Resp.Status, ex.Size())
	}
	body := ex.Resp.Text()
	max := t.MaxBody
	if max <= 0 {
		max = 900
	}
	snippet := body
	if len(snippet) > max {
		snippet = snippet[:max] + "…"
	}
	return Result{
		OK: ex.Resp.Status > 0,
		Summary: fmt.Sprintf("%s %s → %d，%d 字节",
			method, url, ex.Resp.Status, ex.Size()),
		Data: map[string]any{
			"seq": ex.Seq, "status": ex.Resp.Status, "bytes": ex.Size(),
			"content_type": ex.Resp.Header("content-type"), "snippet": snippet,
		},
	}
}

// ─────────────────────────────────────────── get_response

// GetResponse 读一条历史响应的正文（模型不必把大响应一次性吃进上下文）。
type GetResponse struct {
	Fetch func(seq int64) (model.Exchange, bool)
}

func (t GetResponse) Spec() Spec {
	return Spec{
		Name: "get_response",
		Desc: "按 seq 读取一条已记录的请求/响应全文（默认截断到 2000 字符）。",
		Params: map[string]any{
			"type": "object", "required": []string{"seq"},
			"properties": map[string]any{
				"seq":   map[string]any{"type": "number"},
				"limit": map[string]any{"type": "number", "description": "最多返回多少字符，默认 8000（一次读够，别反复读同一个 seq）"},
			},
		},
	}
}

func (t GetResponse) Run(_ context.Context, args map[string]any) Result {
	seq := int64(intArg(args, "seq", 0))
	if seq <= 0 {
		return Result{OK: false, Err: "seq 无效", Summary: "参数错误"}
	}
	ex, ok := t.Fetch(seq)
	if !ok {
		return Result{OK: false, Err: "未找到该 seq", Summary: "未找到"}
	}
	limit := intArg(args, "limit", 8000)
	body := ex.Resp.Text()
	if len(body) > limit {
		body = body[:limit] + "…"
	}
	return Result{
		OK: true, Summary: fmt.Sprintf("#%d %s %s → %d", seq, ex.Req.Method, ex.Req.URL, ex.Resp.Status),
		Data: map[string]any{"url": ex.Req.URL, "status": ex.Resp.Status, "body": body},
	}
}

// ─────────────────────────────────────────── check_oob

// CheckOOB 查带外回连。SSRF/盲注的强证据只能从这里来。
type CheckOOB struct {
	Poll func(canary string, timeoutSec int) []model.OOBCallback
}

func (t CheckOOB) Spec() Spec {
	return Spec{
		Name: "check_oob",
		Desc: "查询某个 canary 是否收到目标发起的带外回连（SSRF、盲注的强证据）。",
		Params: map[string]any{
			"type": "object", "required": []string{"canary"},
			"properties": map[string]any{
				"canary":  map[string]any{"type": "string"},
				"timeout": map[string]any{"type": "number", "description": "等待秒数，默认 5"},
			},
		},
	}
}

func (t CheckOOB) Run(_ context.Context, args map[string]any) Result {
	canary := str(args, "canary")
	if canary == "" || t.Poll == nil {
		return Result{OK: false, Err: "canary 为空或未配置带外服务", Summary: "不可用"}
	}
	to := intArg(args, "timeout", 5)
	recs := t.Poll(canary, to)
	if len(recs) == 0 {
		return Result{OK: true, Summary: "超时未收到回连", Data: map[string]any{"hits": 0}}
	}
	return Result{
		OK: true, Summary: fmt.Sprintf("收到 %d 次回连，来自 %s", len(recs), recs[0].Remote),
		Data: map[string]any{"hits": len(recs), "first_path": recs[0].Path, "remote": recs[0].Remote},
	}
}

// ─────────────────────────────────────────── remember

// Remember 让模型把关键事实写进短期记忆。纯内存，不发请求。
type Remember struct{}

func (Remember) Spec() Spec {
	return Spec{
		Name: "remember",
		Desc: "记录一条已经确认的事实，后续每一步都会带上它。用于避免重复探索。",
		Params: map[string]any{
			"type": "object", "required": []string{"fact"},
			"properties": map[string]any{
				"fact": map[string]any{"type": "string", "description": "一句话事实"},
			},
		},
	}
}

// Run 由 agent 拦截处理，这里只做兜底。
func (Remember) Run(_ context.Context, args map[string]any) Result {
	return Result{OK: true, Summary: "已记住：" + str(args, "fact")}
}

// ─────────────────────────────────────────── 汇编

// Build 组装一个目标的完整工具集。
type Deps struct {
	RQ         *requester.Requester
	Clusters   func() []model.ClusterCard
	Fetch      func(seq int64) (model.Exchange, bool)
	Poll       func(canary string, timeoutSec int) []model.OOBCallback
	Clamp      func(url string) (string, bool)
	Base       string
	OnSession  func(role string, headers map[string]string)
	Sessions   func() []SessionInfo
	Skills     *skill.Catalog
	OnResult   func(method, url string, status, bytes int)
	Recent     func(limit int) []PageRef
	SessionRoles func() []string
	HasSession func() bool
	SaveFinding func(f model.Finding) error
	FindingExists func(url, vulnClass, param string) bool
	ClusterOf func(url string) string
}

// Build 返回注册好的工具集。
func Build(d Deps) *Registry {
	r := NewRegistry()
	r.Add(ListEndpoints{Clusters: d.Clusters, HasSession: d.HasSession})
	r.Add(SendRequest{RQ: d.RQ, Clamps: d.Clamp, OnResult: d.OnResult})
	r.Add(GetResponse{Fetch: d.Fetch})
	r.Add(Remember{})
	r.Add(Login{RQ: d.RQ, Base: d.Base, Clamps: d.Clamp, OnSession: d.OnSession})
	r.Add(SetSession{RQ: d.RQ, OnSession: d.OnSession})
	r.Add(ListSessions{Known: d.Sessions})
	r.Add(CompareSessions{RQ: d.RQ, Clamps: d.Clamp})
	r.Add(EnumerateIDOR{RQ: d.RQ, Clamps: d.Clamp})
	if d.Skills != nil {
		r.Add(ListSkills{Catalog: d.Skills})
		r.Add(ReadSkill{Catalog: d.Skills})
	}
	r.Add(ListForms{Fetch: d.Fetch, Recent: d.Recent})
	r.Add(ScanUnauth{RQ: d.RQ, Clamps: d.Clamp, Endpoints: d.Clusters})
	r.Add(MapAccess{RQ: d.RQ, Clamps: d.Clamp, Endpoints: d.Clusters, Roles: d.SessionRoles})
	r.Add(TestLogic{RQ: d.RQ, Clamps: d.Clamp})
	r.Add(TestTiming{RQ: d.RQ, Clamps: d.Clamp})
	// 外部工具：指纹/WAF/端口/注入/模板漏扫，按需调用而不是在引擎里重写
	r.Add(ExternalTools{})
	r.Add(ExternalRun{Base: d.Base, Clamp: d.Clamp})
	if d.SaveFinding != nil {
		r.Add(ReportFinding{Save: d.SaveFinding, Exists: d.FindingExists, ClusterOf: d.ClusterOf})
	}
	if d.Poll != nil {
		r.Add(CheckOOB{Poll: d.Poll})
	}
	return r
}

// SpecsJSON 工具声明序列化（塞进 prompt 或 tools 字段）。
func SpecsJSON(specs []Spec) string {
	b, _ := json.MarshalIndent(specs, "", "  ")
	return string(b)
}

// 确保 surface 被引用（ClusterCard 来自 model，这里仅做编译期提示）
var _ = surface.NormalizeURL
