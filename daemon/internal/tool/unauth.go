package tool

import (
	"context"
	"fmt"
	"strings"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/requester"
)

// ─────────────────────────────────────────── scan_unauth

const (
	maxUnauthScan   = 24 // 单次最多扫多少个端点
	unauthBaselineN = 3  // 用几个不存在路径建立"回落基线"
)

// ScanUnauth 未授权访问扫描：不带任何身份去请求端点，找出真实返回数据的。
//
// 判定难点不在"状态码 200"，而在**区分真数据和 SPA 回落**。
// 现代前端对任意路径都返回 200 + 首页 HTML，只看到 200 就报漏洞会全是误报。
//
// 做法：先用几个肯定不存在的路径建立"回落基线"，再逐端点比对。
// 与基线高度相似 = 路由回落，跳过；明显不同且 200 = 可疑。
type ScanUnauth struct {
	RQ     *requester.Requester
	Clamps func(url string) (string, bool)
	// Endpoints 取当前候选端点
	Endpoints func() []model.ClusterCard
	// HasSessions 当前是否已有身份（有身份时人工确认是否真要测未授权）
	HasSessions func() int
}

func (ScanUnauth) Spec() Spec {
	return Spec{
		Name: "scan_unauth",
		Desc: "不带身份遍历端点，找出未授权就能访问的真实数据。会自动排除 SPA 路由回落造成的假 200。",
		Params: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{"type": "string", "description": "可选：只扫 URL 含该子串的端点"},
				"limit": map[string]any{"type": "number", "description": "最多扫几个端点，默认 20"},
			},
		},
	}
}

func (t ScanUnauth) Run(ctx context.Context, args map[string]any) Result {
	if t.RQ == nil {
		return Result{OK: false, Err: "请求器未就绪", Summary: "内部错误"}
	}
	if t.Endpoints == nil {
		return Result{OK: false, Err: "没有端点来源", Summary: "内部错误"}
	}
	cards := t.Endpoints()
	if len(cards) == 0 {
		return Result{OK: true, Summary: "还没有可用端点", Data: map[string]any{"tested": 0}}
	}

	limit := intArg(args, "limit", 20)
	if limit <= 0 || limit > maxUnauthScan {
		limit = 20
	}
	q := strings.ToLower(str(args, "query"))

	// ── 建立回落基线
	baseline, ok := t.baseline(ctx)
	if !ok {
		return Result{OK: false, Err: "无法建立基线", Summary: "基线请求失败"}
	}

	type hit struct {
		URL     string `json:"url"`
		Status  int    `json:"status"`
		Bytes   int    `json:"bytes"`
		Diff    string `json:"why_suspicious"`
		Snippet string `json:"snippet,omitempty"`
	}

	var (
		suspects []hit
		tried    int
		fallback int
		denied   int
	)

	for _, c := range cards {
		if tried >= limit {
			break
		}
		if err := ctx.Err(); err != nil {
			break
		}
		if q != "" && !strings.Contains(strings.ToLower(c.URLTemplate), q) {
			continue
		}
		url := strings.ReplaceAll(c.URLTemplate, "{num}", "1")
		url = strings.ReplaceAll(url, "{str}", "1")
		url = strings.ReplaceAll(url, "{id}", "1")
		url = strings.ReplaceAll(url, "{n}", "1")
		for strings.Contains(url, "{") {
			// 剩下的占位符统一填 1
			i := strings.Index(url, "{")
			j := strings.Index(url[i:], "}")
			if j < 0 {
				break
			}
			url = url[:i] + "1" + url[i+j+1:]
		}
		if t.Clamps != nil {
			u, ok := t.Clamps(url)
			if !ok {
				continue
			}
			url = u
		}

		tried++
		ex, err := t.RQ.Send(model.Request{
			Method: c.Method, URL: url, HypothesisID: "agent-unauth",
			Risk: model.RiskL0, Via: "agent",
		})
		if err != nil {
			denied++
			continue
		}
		switch {
		case ex.Resp.Status == 401 || ex.Resp.Status == 403:
			denied++
			continue
		case ex.Resp.Status >= 400:
			continue
		}

		body := ex.Resp.Text()
		sim := similarity(body, baseline.body)
		// 与回落页高度相似 → 这是假的 200
		if sim >= 0.85 {
			fallback++
			continue
		}
		// 正文太短且没有结构，也不像真数据
		if len(body) < 40 {
			continue
		}

		why := "状态 " + fmt.Sprint(ex.Resp.Status) + " 且响应与路由回落明显不同"
		ct := strings.ToLower(ex.Resp.Header("content-type"))
		if strings.Contains(ct, "json") {
			why += "；返回 JSON"
		}
		suspects = append(suspects, hit{
			URL: url, Status: ex.Resp.Status, Bytes: ex.Size(),
			Diff: why, Snippet: snippet(body, 200),
		})
	}

	var hints []string
	switch {
	case len(suspects) > 0:
		hints = append(hints, fmt.Sprintf(
			"发现 %d 个端点未带身份就返回了非回落内容 —— 逐一确认是否含敏感数据", len(suspects)))
		hints = append(hints, "注意：公共资源（帮助页、公告）也会命中，看响应里有没有用户/订单/凭据相关字段")
	case fallback > 0 && denied == 0:
		hints = append(hints, "所有端点都与路由回落一致 —— 这是纯 SPA，接口在 JS 里，先 scan 接口清单")
	case denied > 0:
		hints = append(hints, "端点返回 401/403 —— 认证生效，需要凭据")
	}

	return Result{
		OK: true,
		Summary: fmt.Sprintf("扫了 %d 个端点：可疑 %d · 路由回落 %d · 拒绝 %d",
			tried, len(suspects), fallback, denied),
		Data: map[string]any{
			"tested": tried, "suspects": suspects, "suspect_count": len(suspects),
			"fallback": fallback, "denied": denied,
			"baseline_bytes": len(baseline.body),
			"judgement_hint": hints,
		},
	}
}

type unauthBaseline struct {
	body string
}

// baseline 用几个肯定不存在的路径建立回落基线。
//
// 路径带随机后缀，避免命中真实资源。
func (t ScanUnauth) baseline(ctx context.Context) (unauthBaseline, bool) {
	var b unauthBaseline
	cards := t.Endpoints()
	if t.Clamps == nil || len(cards) == 0 {
		return b, false
	}
	// 从端点里取一个 base，拼上不存在的路径
	base := cards[0].URLTemplate
	if i := strings.Index(base, "://"); i > 0 {
		if j := strings.Index(base[i+3:], "/"); j > 0 {
			base = base[:i+3+j]
		}
	}
	for i := 0; i < unauthBaselineN; i++ {
		probe := base + "/__nutex_probe_" + fmt.Sprint(i) + "_not_exist__"
		if ctx.Err() != nil {
			return b, false
		}
		ex, err := t.RQ.Send(model.Request{
			Method: "GET", URL: probe, HypothesisID: "agent-unauth-baseline",
			Risk: model.RiskL0, Via: "agent",
		})
		if err != nil {
			continue
		}
		if ex.Resp.Status == 200 && len(ex.Resp.Text()) > 0 {
			b.body = ex.Resp.Text()
			return b, true
		}
	}
	// 拿不到 200 也算成功 —— 说明不存在路径不回 200，那 200 就是真数据
	b.body = ""
	return b, true
}
