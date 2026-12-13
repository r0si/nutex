package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"nutex/daemon/internal/form"
	"nutex/daemon/internal/graph"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/orchestrator"
	"nutex/daemon/internal/tool"
)

// 默认凭据。刻意做小：这是"演示/出厂默认口令"检测，不是撞库。
// 数量与间隔都受限，避免触发账号锁定 —— 锁定会让后续测试全部失效。
var defaultCreds = [][2]string{
	{"demo", "demo"},
	{"demo", "demo123"},
	{"admin", "admin"},
	{"admin", "password"},
	{"admin", "admin123"},
	{"test", "test"},
}

const (
	maxAutoLoginForms   = 3                     // 最多对几个登录表单尝试
	autoLoginGap        = 400 * time.Millisecond // 每次尝试之间的间隔
	autoLoginMaxAttempt = 6                     // 每个表单最多试几组
)

// concatJS 把一批响应里的 JS 拼成一个大字符串。
//
// 为什么必须拼：现代打包器把登录页（字段名）和 api 模块（路径）拆成两个 chunk。
// 单看任何一个都缺一半 —— 字段在一个文件、路径在另一个文件，
// 只有合起来才能推出完整的登录端点。实测踩过。
func concatJS(screens []model.Exchange, baseURL string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = 2 << 20
	}
	var b strings.Builder
	for _, ex := range screens {
		ct := strings.ToLower(ex.Resp.Header("content-type"))
		if !strings.Contains(ct, "javascript") {
			continue
		}
		body := ex.Resp.Text()
		if b.Len()+len(body) > maxBytes {
			break
		}
		b.WriteString(body)
		b.WriteString("\n;\n")
	}
	return b.String()
}

// autoLogin 对发现的登录表单尝试默认凭据。
//
// 为什么放在工具层而不是靠模型自觉：
// 模型有随机性，同样的输入两次可能选不同路径（实测：一次 24 步都没试登录）。
// 登录能不能成，决定了后面越权测试有没有意义 —— 这种前置条件不该赌。
//
// 边界：
//   - 只试 6 组常见默认值，不撞库
//   - 每次尝试间隔 400ms，避免账号锁定
//   - 失败不阻塞后续流程
func (e *Engine) autoLogin(ctx context.Context, rt *runtime, gph *graph.Graph, screens []model.Exchange) {
	// 找出登录表单
	type target struct {
		action string
		method string
		user   string
		pass   string
		csrf   string
		page   string
	}
	var forms []target
	for _, ex := range screens {
		ct := strings.ToLower(ex.Resp.Header("content-type"))
		if ct != "" && !strings.Contains(ct, "html") {
			continue
		}
		for _, f := range form.Extract(ex.Resp.Text(), ex.Req.URL) {
			if !form.IsLoginForm(f) {
				continue
			}
			u, p, c := form.LoginFields(f)
			if u == "" || p == "" {
				continue
			}
			forms = append(forms, target{f.Action, f.Method, u, p, c, ex.Req.URL})
			if len(forms) >= maxAutoLoginForms {
				break
			}
		}
		if len(forms) >= maxAutoLoginForms {
			break
		}
	}
	// 没有 HTML 表单时，从 JS bundle 里找（SPA）
	if len(forms) == 0 {
		jsScreens := screens
		if all, err := rt.db.Exchanges(0); err == nil && len(all) > len(screens) {
			jsScreens = all
		}
		js := concatJS(jsScreens, rt.target, 0)
		if js != "" {
			// 只取置信度最高的一个。
			// JS 里的候选可能有五六个（/login /tokens /sessions ...），
			// 逐个试等于把凭据发给一堆无关接口 —— 只打最像登录的那个。
			for _, jl := range form.LoginFromJS(js, rt.target) {
				if jl.Confidence < 0.8 {
					continue
				}
				f := jl.AsForm(rt.target)
				u, p2, c := form.LoginFields(f)
				if u == "" || p2 == "" {
					continue
				}
				forms = append(forms, target{f.Action, f.Method, u, p2, c, rt.target})
				break // 只取第一个（已按置信度排序）
			}
		}
	}
	if len(forms) == 0 {
		return
	}

	clamp := func(raw string) (string, bool) { return raw, true }
	loginTool := tool.Login{RQ: rt.rq, Base: rt.target, Clamps: clamp}

	for i, f := range forms {
		if err := ctx.Err(); err != nil {
			return
		}
		e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
			"检测到登录表单 %s %s（字段 %s/%s），尝试默认凭据", f.method, f.action, f.user, f.pass)})

		tried := 0
		success := false
		for _, c := range defaultCreds {
			if tried >= autoLoginMaxAttempt {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(autoLoginGap):
			}
			tried++

			out := loginTool.Run(ctx, map[string]any{
				"url": f.action, "user": c[0], "pass": c[1],
				"role": "autologin" + fmt.Sprint(i+1),
				"csrf": "",
			})
			if out.OK {
				success = true
				e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
					"默认凭据命中：%s / %s → 已注册身份 autologin%d", c[0], c[1], i+1)})
				_ = rt.db.SaveSession("autologin"+fmt.Sprint(i+1),
					map[string]string{"Cookie": "auto"})
				// 记录成功事实
				gph.Note("form:"+strings.ToUpper(f.method)+":"+f.action, "default-login",
					"pass", c[0]+"/"+c[1], 0)
				// 身份入图
				if roles := rt.rq.SessionRoles(); len(roles) > 0 {
					for _, r := range roles {
						gph.AddSession(r, rt.rq.SessionHeaderNames(r))
					}
				}
				break
			}
		}
		if !success {
			gph.Note("form:"+strings.ToUpper(f.method)+":"+f.action, "default-login",
				"fail", fmt.Sprintf("试了 %d 组默认凭据均被拒", tried), 0)
			e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
				"默认凭据未命中（试了 %d 组），需要操作员提供账号", tried)})
		}
	}
}

// DefaultCreds 返回默认凭据列表的副本（只读，供测试与界面展示）。
func DefaultCreds() [][2]string {
	out := make([][2]string, len(defaultCreds))
	copy(out, defaultCreds)
	return out
}

// AutoLoginLimits 返回保护性限制：表单数 / 尝试间隔 / 每表单尝试次数。
func AutoLoginLimits() (forms int, gap time.Duration, attempts int) {
	return maxAutoLoginForms, autoLoginGap, autoLoginMaxAttempt
}
