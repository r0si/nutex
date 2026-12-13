package tool

import (
	"context"
	"fmt"
	"strings"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/requester"
)

// ─────────────────────────────────────────── map_access

const maxAccessMap = 24

// MapAccess 权限边界测绘：同一批端点，分别用匿名身份和登录身份请求，把差异摆出来。
//
// 与 scan_unauth 的区别：
//
//	scan_unauth  只问"未登录能看到什么"
//	map_access   问"登录前后差在哪"，这才是权限边界
//
// 四种有意义的差异：
//
//	anon=401 auth=200  认证边界（正常，但确认了接口真实存在且可控）
//	anon=200 auth=200  未登录就能读 —— 要么公开资源，要么未授权访问（看内容）
//	anon=200 auth=403  登录后反而被拒 —— 权限模型异常，值得记下
//	anon=401 auth=401  身份不够，需要更高权限
type MapAccess struct {
	RQ     *requester.Requester
	Clamps func(url string) (string, bool)
	// Endpoints 候选端点
	Endpoints func() []model.ClusterCard
	// Roles 当前已注册身份
	Roles func() []string
}

func (MapAccess) Spec() Spec {
	return Spec{
		Name: "map_access",
		Desc: "同一批端点分别用匿名和登录身份请求，输出权限边界矩阵。用于确认哪些接口真的受保护。",
		Params: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"role":  map[string]any{"type": "string", "description": "用哪个身份对比，默认第一个"},
				"query": map[string]any{"type": "string", "description": "只测 URL 含该子串的端点"},
				"limit": map[string]any{"type": "number", "description": "最多测几个端点，默认 15"},
			},
		},
	}
}

func (t MapAccess) Run(ctx context.Context, args map[string]any) Result {
	if t.RQ == nil || t.Endpoints == nil {
		return Result{OK: false, Err: "请求器或端点来源未就绪", Summary: "内部错误"}
	}
	var roles []string
	if t.Roles != nil {
		roles = t.Roles()
	}
	if len(roles) == 0 {
		return Result{
			OK: false, Err: "没有已注册身份",
			Summary: "需要先登录或注入会话 —— 没有身份就没法对比匿名与登录的差异",
		}
	}
	role := str(args, "role")
	if role == "" {
		role = roles[0]
	}
	found := false
	for _, r := range roles {
		if r == role {
			found = true
			break
		}
	}
	if !found {
		return Result{OK: false, Err: "身份不存在: " + role,
			Summary: fmt.Sprintf("没有身份 %s，可用：%s", role, strings.Join(roles, ", "))}
	}

	limit := intArg(args, "limit", 15)
	if limit <= 0 || limit > maxAccessMap {
		limit = 15
	}
	q := strings.ToLower(str(args, "query"))

	cards := t.Endpoints()
	if len(cards) == 0 {
		return Result{OK: true, Summary: "还没有可用端点", Data: map[string]any{"tested": 0}}
	}

	type row struct {
		URL    string `json:"url"`
		Anon   int    `json:"anon_status"`
		Auth   int    `json:"auth_status"`
		Delta  string `json:"delta"`
		Note   string `json:"note"`
		BytesA int    `json:"anon_bytes"`
		BytesB int    `json:"auth_bytes"`
	}

	var (
		rows     []row
		boundary int // 401 → 200
		open     int // 200 → 200
		odd      int // 200 → 403
		locked   int // 两边都拒
		tested   int
	)

	for _, c := range cards {
		if tested >= limit || ctx.Err() != nil {
			break
		}
		if q != "" && !strings.Contains(strings.ToLower(c.URLTemplate), q) {
			continue
		}
		url := fillPlaceholders(c.URLTemplate)
		if t.Clamps != nil {
			u, ok := t.Clamps(url)
			if !ok {
				continue
			}
			url = u
		}
		tested++

		// 匿名侧必须显式 "none"：注入了默认身份后，空 SessionID 会带上登录态，
		// 这一侧的对照就废了（等于拿登录态和登录态比）。
		anon, errA := t.RQ.Send(model.Request{
			Method: c.Method, URL: url, HypothesisID: "agent-access-anon",
			Risk: model.RiskL0, Via: "agent", SessionID: "none",
		})
		auth, errB := t.RQ.Send(model.Request{
			Method: c.Method, URL: url, SessionID: role, HypothesisID: "agent-access-auth",
			Risk: model.RiskL0, Via: "agent",
		})
		if errA != nil || errB != nil {
			continue
		}

		r := row{URL: url, Anon: anon.Resp.Status, Auth: auth.Resp.Status,
			BytesA: anon.Size(), BytesB: auth.Size()}

		switch {
		case isDeny(r.Anon) && r.Auth == 200:
			r.Delta = "auth-boundary"
			r.Note = "未登录被拒，登录后可访问 —— 认证层生效"
			boundary++
		case r.Anon == 200 && r.Auth == 200:
			sim := similarity(anon.Resp.Text(), auth.Resp.Text())
			if sim >= 0.9 {
				r.Delta = "public-or-leak"
				r.Note = fmt.Sprintf("两者内容一致（相似度 %.2f）—— 公开资源，或未授权访问（看含不含用户数据）", sim)
			} else {
				r.Delta = "content-differs"
				r.Note = fmt.Sprintf("都 200 但内容不同（相似度 %.2f）—— 登录态返回了不同数据", sim)
			}
			open++
		case r.Anon == 200 && isDeny(r.Auth):
			r.Delta = "regression"
			r.Note = "未登录能访问，登录后反而被拒 —— 权限模型异常，值得记录"
			odd++
		case isDeny(r.Anon) && isDeny(r.Auth):
			r.Delta = "locked"
			r.Note = "两种状态都被拒 —— 需要更高权限的身份"
			locked++
		case r.Anon == 404 && r.Auth == 404:
			r.Delta = "missing"
			r.Note = "端点不存在（可能是模板占位符填错）"
		default:
			r.Delta = "other"
			r.Note = fmt.Sprintf("%d → %d", r.Anon, r.Auth)
		}
		rows = append(rows, r)
	}

	var hints []string
	if boundary > 0 {
		hints = append(hints, fmt.Sprintf(
			"%d 个端点存在认证边界 —— 这些是登录后才能测的面（越权、业务逻辑）", boundary))
	}
	if open > 0 {
		hints = append(hints, fmt.Sprintf(
			"%d 个端点登录前后都能访问 —— 逐个看响应里有没有用户/订单/凭据字段，有就是未授权", open))
	}
	if odd > 0 {
		hints = append(hints, fmt.Sprintf("%d 个端点登录后反而被拒 —— 权限模型异常", odd))
	}
	if locked > 0 {
		hints = append(hints, fmt.Sprintf("%d 个端点两种身份都被拒 —— 需要更高权限账号", locked))
	}

	return Result{
		OK: true,
		Summary: fmt.Sprintf("对比身份 %s：认证边界 %d · 都可访问 %d · 异常 %d · 都拒 %d（共测 %d）",
			role, boundary, open, odd, locked, tested),
		Data: map[string]any{
			"role": role, "tested": tested, "rows": rows,
			"auth_boundary": boundary, "open_both": open, "regression": odd, "locked": locked,
			"judgement_hint": hints,
		},
	}
}

func isDeny(code int) bool { return code == 401 || code == 403 }

// fillPlaceholders 把模板占位符换成 1，便于实际请求。
func fillPlaceholders(u string) string {
	for _, ph := range []string{"{num}", "{str}", "{id}", "{n}", "{path}", "{v}"} {
		u = strings.ReplaceAll(u, ph, "1")
	}
	for strings.Contains(u, "{") {
		i := strings.Index(u, "{")
		j := strings.Index(u[i:], "}")
		if j < 0 {
			break
		}
		u = u[:i] + "1" + u[i+j+1:]
	}
	return u
}
