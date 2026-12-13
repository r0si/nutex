package engine

import (
	"context"
	"fmt"
	"hash/fnv"
	"net/url"
	"strings"

	"nutex/daemon/internal/agent"
	"nutex/daemon/internal/form"
	"nutex/daemon/internal/graph"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/orchestrator"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/session"
	"nutex/daemon/internal/surface"
	"nutex/daemon/internal/tool"
)

// operatorLogin 用操作员提供的账号登录。
//
// 为什么放在引擎层而不是交给模型：
// 登录能不能成决定后面所有需要认证的测试有没有意义，这个前置条件不该赌模型的随机选择；
// 而且口令不该出现在提示词里 —— 自动登录只把「成功/失败」和身份名暴露给模型。
func (e *Engine) operatorLogin(ctx context.Context, rt *runtime, gph *graph.Graph) {
	login := tool.Login{
		RQ:   rt.rq,
		Base: rt.target,
		Clamps: func(raw string) (string, bool) {
			return surface.ClampToOrigin(rt.target, raw)
		},
		OnSession: func(role string, headers map[string]string) {
			_ = rt.db.SaveSession(role, headers)
			gph.AddSession(role, headerNames(headers))
		},
	}

	for _, c := range rt.creds {
		if ctx.Err() != nil {
			return
		}
		args := map[string]any{
			"url": c.URL, "user": c.Username, "pass": c.Password,
			"role": c.Role, "csrf": "",
		}
		if c.UserKey != "" {
			args["user_key"] = c.UserKey
		}
		if c.PassKey != "" {
			args["pass_key"] = c.PassKey
		}
		if strings.EqualFold(c.Method, "GET") {
			// 少数实现把凭据放在 GET 里；Login 目前只做表单/JSON 提交，
			// 这里不静默改写请求方法，只提示操作员换端点。
			e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
				"操作员账号 %s 指定了 GET，登录工具只支持表单/JSON 提交，已跳过", c.URL)})
			continue
		}
		e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
			"用操作员账号登录 %s（身份名 %s）", c.URL, c.Role)})

		out := login.Run(ctx, args)
		if out.OK {
			e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
				"操作员账号登录成功：身份 %s 已注册，后续请求会带着它", c.Role)})
			gph.Note("form:POST:"+c.URL, "operator-login", "pass", "provided by operator", 0)
			continue
		}
		reason := out.Summary
		if out.Err != "" {
			reason = out.Err
		}
		e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
			"操作员账号登录失败（%s）：%s —— 继续用匿名视角测，且可用 set_session 注入 Cookie", c.URL, reason)})
		gph.Note("form:POST:"+c.URL, "operator-login", "fail", reason, 0)
	}

	if roles := rt.rq.SessionRoles(); len(roles) > 0 {
		for _, r := range roles {
			gph.AddSession(r, rt.rq.SessionHeaderNames(r))
		}
	}
}

// extractRuntimeConfig 从已采集的 HTML 页面里还原后端地址。
//
// 只看前 5 个 HTML 响应：配置几乎总在首页或登录页，翻全站只会拖慢启动。
func extractRuntimeConfig(traffic []model.Exchange, target string) surface.RuntimeConfig {
	base, err := url.Parse(target)
	if err != nil {
		base = nil
	}
	var cfg surface.RuntimeConfig
	seen := 0
	for _, ex := range traffic {
		if seen >= 5 {
			break
		}
		ct := strings.ToLower(ex.Resp.Header("content-type"))
		if ct != "" && !strings.Contains(ct, "html") {
			continue
		}
		body := ex.Resp.Text()
		if body == "" {
			continue
		}
		seen++
		cfg = cfg.Merge(surface.ExtractRuntimeConfig(body, base))
	}
	return cfg
}

// mergeContractsInto 把 JS 里还原出来的契约补进卡片。
//
// 已观测到的簇优先：契约只补「从没抓到过」的端点，避免同一路径出现两张卡。
// 分数给 5.5 —— 高于纯静态资源（地板 0），低于真实带参观测（6+），
// 这样 list_endpoints 的排序里它排在需要关注的位置，但不会挤掉真实流量。
func mergeContractsInto(cards []model.ClusterCard, contracts []form.Contract) []model.ClusterCard {
	known := map[string]bool{}
	for _, c := range cards {
		known[strings.ToUpper(c.Method)+" "+c.URLTemplate] = true
	}
	for _, ct := range contracts {
		tmpl, params := surface.NormalizeURL(ct.URL)
		key := strings.ToUpper(ct.Method) + " " + tmpl
		if known[key] {
			// 已有卡片但缺参数名时，用契约补上
			for i := range cards {
				if strings.ToUpper(cards[i].Method)+" "+cards[i].URLTemplate != key {
					continue
				}
				cards[i].Params = unionStrings(cards[i].Params, params)
			}
			continue
		}
		known[key] = true
		cards = append(cards, model.ClusterCard{
			ClusterID:   "c_js_" + shortHash(key),
			Method:      strings.ToUpper(ct.Method),
			URLTemplate: tmpl,
			Params:      params,
			Requests:    0,
			Sources:     []string{"js"},
			Score:       5.5,
		})
	}
	return cards
}

// stepBudget 单 agent 的步数预算。
//
// 定值 24 在 29 个端点的目标上只够每个 worker 碰 2-3 个端点（实测两轮都撞上限退出）。
// 这里按「端点规模 + 是否有身份」自动放大，上限仍是 agent.MaxSteps，
// 操作员也可以用 StartOpts.MaxSteps 显式覆盖。
func (rt *runtime) stepBudget() int {
	if rt.maxSteps > 0 {
		return rt.maxSteps
	}
	n := 12 + 2*len(rt.contracts)
	if len(rt.creds) > 0 {
		n += 4
	}
	if n > agent.MaxSteps {
		n = agent.MaxSteps
	}
	if n < 8 {
		n = 8
	}
	return n
}

func shortHash(s string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return fmt.Sprintf("%08x", h.Sum32())
}

// dedupeIdents 丢掉与已注册身份「同一份凭证」的发现结果。
//
// 判据是身份指纹（requester.IdentityKey）：只认 auth/token 类 Cookie，
// 忽略 sid / lastvisit 这些易变项。同一份 Cookie 换个名字也还是同一个人，
// 拿它做越权对照只会得到相似度 1.00 的假洞。
func dedupeIdents(idents []session.Ident, rq *requester.Requester) []session.Ident {
	if rq == nil {
		return idents
	}
	seen := map[string]string{} // 指纹 -> 角色名
	for _, role := range rq.SessionRoles() {
		if fp := rq.SessionIdentity(role); fp != "" {
			seen[fp] = role
		}
	}
	out := make([]session.Ident, 0, len(idents))
	for _, id := range idents {
		fp := requester.IdentityKey(id.Headers)
		if fp == "" {
			out = append(out, id)
			continue
		}
		if role, ok := seen[fp]; ok && role != id.Role {
			continue // 与已有身份同凭证，跳过
		}
		seen[fp] = id.Role
		out = append(out, id)
	}
	return out
}

// distinctIdentities 真正的身份个数（按凭证指纹去重）。
func distinctIdentities(rq *requester.Requester) int {
	if rq == nil {
		return 0
	}
	seen := map[string]bool{}
	for _, role := range rq.SessionRoles() {
		if fp := rq.SessionIdentity(role); fp != "" {
			seen[fp] = true
		}
	}
	return len(seen)
}

// idorGuard 拦住「一个身份也想报越权」的结论。
//
// 越权的前提是两个不同的人；同一 Cookie 的两个角色名、或者匿名 vs 登录，
// 都不是越权证据（后者只是「需要登录」）。
func idorGuard(rq *requester.Requester, f model.Finding) error {
	if f.VulnClass != "idor" {
		return nil
	}
	if distinctIdentities(rq) >= 2 {
		return nil
	}
	return fmt.Errorf("idor 需要两个不同身份：当前只有 %d 个（同一 Cookie 的不同角色名不算）", distinctIdentities(rq))
}

func unionStrings(a, b []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(a)+len(b))
	for _, s := range append(append([]string{}, a...), b...) {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
