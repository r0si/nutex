package tool

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/requester"
)

// ─────────────────────────────────────────── enum_idor

// 枚举的硬上限。越权的价值在于"批量存在"，但请求预算是有限的：
// 多少 ID 就该停，由这里决定，不由模型决定。
const (
	maxIDORItems      = 40  // 单次最多枚举多少个 ID
	maxIDORRangeSpan  = 200 // from..to 的跨度上限
	defaultIDORSimil  = 0.85
)

// EnumerateIDOR 在一个 URL 模板上批量对比两个身份。
//
// 动机：单个 compare_sessions 只能验一个 ID，模型要点很多步才能确认
// "这个接口整体缺归属校验"。批量做一次，把事实一次摆清。
//
// 判据与单条一致，但多了一个维度：**命中的比例**。
// 50 个里只有 1 个能读到，可能是巧合（公共资源）；
// 40 个里 38 个都能读到，那基本可以确定接口没做归属校验。
type EnumerateIDOR struct {
	RQ          *requester.Requester
	Clamps      func(url string) (string, bool)
	MaxItems    int
	MaxRequests int
}

func (t EnumerateIDOR) Spec() Spec {
	return Spec{
		Name: "enum_idor",
		Desc: "在一个 URL 模板上批量对比两个身份，找出 B 也能读到 A 资源的 ID。模板用 {id} 占位。",
		Params: map[string]any{
			"type": "object", "required": []string{"template", "role_a", "role_b"},
			"properties": map[string]any{
				"template": map[string]any{"type": "string",
					"description": "URL 模板，用 {id} 表示资源 ID，如 /api/invoice?id={id} 或 /api/users/{id}"},
				"role_a": map[string]any{"type": "string", "description": "资源所有者身份"},
				"role_b": map[string]any{"type": "string", "description": "另一个身份"},
				"from":   map[string]any{"type": "number", "description": "起始 ID，默认 1"},
				"to":     map[string]any{"type": "number", "description": "结束 ID，默认 20"},
				"ids":    map[string]any{"type": "array", "items": map[string]any{"type": "number"},
					"description": "也可以直接给一批 ID（优先于 from/to）"},
				"min_similarity": map[string]any{"type": "number",
					"description": "判定相同的相似度阈值，默认 0.85"},
			},
		},
	}
}

func (t EnumerateIDOR) Run(ctx context.Context, args map[string]any) Result {
	tmpl := str(args, "template")
	roleA, roleB := str(args, "role_a"), str(args, "role_b")
	if tmpl == "" || roleA == "" || roleB == "" {
		return Result{OK: false, Err: "template / role_a / role_b 都必填", Summary: "参数错误"}
	}
	if roleA == roleB {
		return Result{OK: false, Err: "两个身份不能相同", Summary: "参数错误"}
	}
	if !strings.Contains(tmpl, "{id}") {
		return Result{OK: false, Err: "模板里没有 {id} 占位符", Summary: "参数错误：模板需要 {id}"}
	}

	// ── 组装要试的 ID 列表
	ids := t.pickIDs(args)
	if len(ids) == 0 {
		return Result{OK: false, Err: "没有可枚举的 ID", Summary: "参数错误"}
	}

	// ── 请求预算：每个 ID 两个请求
	budget := t.MaxRequests
	if budget <= 0 {
		budget = 120
	}
	if len(ids)*2 > budget {
		ids = ids[:budget/2]
	}

	minSim := defaultIDORSimil
	if v, ok := args["min_similarity"].(float64); ok && v > 0 {
		minSim = v
	}

	type hit struct {
		ID         int     `json:"id"`
		StatusA    int     `json:"status_a"`
		StatusB    int     `json:"status_b"`
		BytesA     int     `json:"bytes_a"`
		BytesB     int     `json:"bytes_b"`
		Similarity float64 `json:"similarity"`
	}

	var (
		confirmed []hit
		denied    int
		notFound  int
		errors    int
		sameBoth  int // 两边都能看（可能是公共资源，也可能是越权）
	)

	send := func(role, url string) (model.Exchange, bool) {
		ex, err := t.RQ.Send(model.Request{
			Method: "GET", URL: url, SessionID: role,
			HypothesisID: "agent-idor-enum", Risk: model.RiskL1, Via: "agent",
		})
		if err != nil {
			return model.Exchange{}, false
		}
		return ex, true
	}

	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			break
		}
		raw := strings.ReplaceAll(tmpl, "{id}", strconv.Itoa(id))
		url := raw
		if t.Clamps != nil {
			u, ok := t.Clamps(url)
			if !ok {
				continue
			}
			url = u
		}

		exA, okA := send(roleA, url)
		exB, okB := send(roleB, url)
		if !okA || !okB {
			errors++
			continue
		}

		switch {
		case exA.Resp.Status == 404 || exB.Resp.Status == 404:
			notFound++
			continue
		case exB.Resp.Status == 401 || exB.Resp.Status == 403:
			denied++
			continue
		}

		sim := similarity(exA.Resp.Text(), exB.Resp.Text())
		if exA.Resp.Status == 200 && exB.Resp.Status == 200 && sim >= minSim {
			sameBoth++
			confirmed = append(confirmed, hit{
				ID: id, StatusA: exA.Resp.Status, StatusB: exB.Resp.Status,
				BytesA: exA.Size(), BytesB: exB.Size(), Similarity: sim,
			})
			if len(confirmed) >= maxIDORItems {
				break
			}
		}
	}

	tested := len(ids)
	var hints []string
	suggest := false
	switch {
	case len(confirmed) >= 10 || (tested > 0 && float64(len(confirmed))/float64(tested) >= 0.5):
		hints = append(hints,
			"命中比例很高 —— 该接口整体缺少资源归属校验（水平越权）")
		hints = append(hints,
			"→ 调用 report_finding 提交，vuln_class=idor，evidence 里带上命中数（如 "+fmt.Sprint(len(confirmed))+"/"+fmt.Sprint(tested)+"）")
		suggest = true
	case len(confirmed) > 0:
		hints = append(hints,
			fmt.Sprintf("%d/%d 命中 —— 部分资源可跨身份读取，建议再试更大范围确认", len(confirmed), tested))
		hints = append(hints, "→ 扩大到 20+ 个 ID 再确认；比例够高就可以 report_finding")
	case denied > 0:
		hints = append(hints, "B 被拒绝 —— 该接口有权限控制")
	case notFound > 0 && sameBoth == 0:
		hints = append(hints, "枚举的 ID 大多不存在，换一批 ID 或换接口")
	}

	return Result{
		OK: true,
		Summary: fmt.Sprintf("%s | 试了 %d 个 ID：命中 %d · 被拒 %d · 不存在 %d · 出错 %d%s",
			tmpl, tested, len(confirmed), denied, notFound, errors,
			func() string { if suggest { return "  ← 建议 report_finding 提交" }; return "" }()),
		Data: map[string]any{
			"template": tmpl, "tested": tested,
			"confirmed": confirmed, "confirmed_count": len(confirmed),
			"denied": denied, "not_found": notFound, "errors": errors,
			"judgement_hint": hints,
			"suggest_report": suggest,
			"suggest_vuln_class": func() string { if suggest { return "idor" }; return "" }(),
		},
	}
}

// pickIDs 决定要枚举哪些 ID。
//
// 优先用显式给的 ids；否则用 from..to。
// 都很大时截断 —— 宁可少试几个，也不要一次打穿预算。
func (t EnumerateIDOR) pickIDs(args map[string]any) []int {
	limit := t.MaxItems
	if limit <= 0 {
		limit = 20
	}

	if raw, ok := args["ids"].([]any); ok && len(raw) > 0 {
		out := make([]int, 0, len(raw))
		for _, v := range raw {
			switch n := v.(type) {
			case float64:
				out = append(out, int(n))
			case string:
				if x, err := strconv.Atoi(n); err == nil {
					out = append(out, x)
				}
			}
			if len(out) >= limit {
				break
			}
		}
		return out
	}

	from := intArg(args, "from", 1)
	to := intArg(args, "to", 20)
	if from < 0 {
		from = 0
	}
	if to < from {
		to = from
	}
	if to-from > maxIDORRangeSpan {
		to = from + maxIDORRangeSpan
	}
	out := make([]int, 0, limit)
	for i := from; i <= to && len(out) < limit; i++ {
		out = append(out, i)
	}
	return out
}
