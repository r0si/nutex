package engine

import (
	"context"
	"fmt"
	"strings"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/requester"
)

// 常见的"我是谁"接口。用来确认每个身份对应哪个用户 ——
// 越权判定的前提是"两个身份确实是不同的人"，否则同读一个资源不算越权。
// 实测：收尾阶段花了 3 步在查这个，最后还是没查清。
var identityProbes = []string{
	"/api/me", "/api/user", "/api/profile", "/me", "/api/v1/me", "/user/info",
}

// identifySessions 为每个已注册身份找出它的用户标识。
//
// 只认 200 且正文较短的响应（长响应大概率是页面而非用户信息）。
// 结果形如 {"role1": "uid=1 / alice", "role2": "uid=2 / bob"}。
func (e *Engine) identifySessions(ctx context.Context, rt *runtime) map[string]string {
	out := map[string]string{}
	roles := rt.rq.SessionRoles()
	if len(roles) == 0 {
		return out
	}
	if len(roles) > 4 {
		roles = roles[:4] // 身份多时只认前几个，避免请求数失控
	}

	for _, role := range roles {
		if ctx.Err() != nil {
			return out
		}
		for _, path := range identityProbes {
			url := strings.TrimRight(rt.target, "/") + path
			ex, err := rt.rq.Send(model.Request{
				Method: "GET", URL: url, SessionID: role,
				HypothesisID: "identify", Risk: model.RiskL0, Via: "agent",
				Headers: map[string]string{"Accept": "application/json"},
			})
			if err != nil || ex.Resp.Status != 200 {
				continue
			}
			body := ex.Resp.Text()
			// 太长的不像用户信息（可能是 SPA 首页回落）
			if len(body) > 2000 || len(body) < 4 {
				continue
			}
			// 含用户类字段才算
			if !looksLikeIdentity(body) {
				continue
			}
			out[role] = summarizeIdentity(body)
			break // 一个身份确认一次就够
		}
	}
	return out
}

// looksLikeIdentity 判断响应像不像"当前用户信息"。
func looksLikeIdentity(body string) bool {
	l := strings.ToLower(body)
	for _, k := range []string{`"user`, `"name`, `"email`, `"uid`, `"id"`, `"role`, `"account`, `"username`} {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}

// summarizeIdentity 从响应里抠出能区分身份的关键字段。
func summarizeIdentity(body string) string {
	var parts []string
	for _, key := range []string{"id", "uid", "user_id", "username", "user", "email", "name", "role"} {
		if v := jsonFieldAny(body, key); v != "" {
			parts = append(parts, key+"="+v)
			if len(parts) >= 3 {
				break
			}
		}
	}
	if len(parts) == 0 {
		s := strings.TrimSpace(body)
		if len(s) > 60 {
			s = s[:60] + "…"
		}
		return s
	}
	return strings.Join(parts, " / ")
}

// jsonFieldAny 从 JSON 文本里取字段（尽量不引依赖）。
func jsonFieldAny(body, key string) string {
	for _, pat := range []string{
		`"` + key + `":"`, `"` + key + `": "`,
	} {
		if i := strings.Index(body, pat); i >= 0 {
			rest := body[i+len(pat):]
			end := strings.IndexAny(rest, `",}`)
			if end < 0 {
				end = len(rest)
			}
			return strings.TrimSpace(rest[:end])
		}
	}
	// 数字型
	if i := strings.Index(body, `"`+key+`":`); i >= 0 {
		rest := body[i+len(`"`+key+`":`):]
		rest = strings.TrimLeft(rest, " ")
		end := strings.IndexAny(rest, `,}`)
		if end < 0 {
			end = len(rest)
		}
		v := strings.TrimSpace(rest[:end])
		if _, err := fmt.Sscanf(v, "%d", new(int)); err == nil {
			return v
		}
	}
	return ""
}

// identityFacts 生成给模型的身份说明。
func identityFacts(idents map[string]string) string {
	if len(idents) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n各身份对应的用户（已自动识别）：\n")
	roles := make([]string, 0, len(idents))
	for r := range idents {
		roles = append(roles, r)
	}
	sortStrings(roles)
	distinct := map[string]bool{}
	for _, r := range roles {
		fmt.Fprintf(&b, "  %s → %s\n", r, idents[r])
		distinct[idents[r]] = true
	}
	if len(distinct) >= 2 {
		b.WriteString("  这些身份确实是不同用户 —— 可以做水平越权对比。\n")
	} else {
		b.WriteString("  注意：识别出的用户标识相同或不足 2 个 —— 无法确认是不同用户，越权判定需谨慎。\n")
	}
	return b.String()
}

func sortStrings(s []string) {
	for i := 0; i < len(s); i++ {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}

// ProbeIdentity 供测试调用：对单个身份试一遍自省接口。
func ProbeIdentity(rq *requester.Requester, target, role string) string {
	tmp := &runtime{target: target, rq: rq}
	e := &Engine{}
	got := e.identifySessions(context.Background(), tmp)
	return got[role]
}

// FormatIdentityFacts 供测试调用。
func FormatIdentityFacts(m map[string]string) string { return identityFacts(m) }
