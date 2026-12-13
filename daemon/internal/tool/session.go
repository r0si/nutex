package tool

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"nutex/daemon/internal/form"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/requester"
)

// ─────────────────────────────────────────── set_session

// SetSession 注入一份已有的会话（Cookie / Authorization）。
//
// 为什么需要它：很多目标的接口必须登录后才有意义，
// 而自动完成一次 OAuth / SSO 登录往往不可靠 —— 验证码、两步验证、
// 无头浏览器指纹，任何一个都能卡住。正确做法是操作员在浏览器里登录一次，
// 把 Cookie 或 Authorization 头递进来，引擎带着它继续测。
//
// 边界：凭据只进 Requester 的会话池，不写日志、不进报告、不回显原文。
type SetSession struct {
	RQ        *requester.Requester
	OnSession func(role string, headers map[string]string)
}

func (t SetSession) Spec() Spec {
	return Spec{
		Name: "set_session",
		Desc: "注入登录态（Cookie 或 Bearer Token）。注入后所有请求自动带上，用于测登录后的接口。",
		Params: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"role":   map[string]any{"type": "string", "description": "身份名，如 admin / user1，默认 login"},
				"cookie": map[string]any{"type": "string", "description": "Cookie 值，如 sessionid=abc; theme=dark"},
				"token":  map[string]any{"type": "string", "description": "Bearer Token"},
				"header": map[string]any{"type": "string", "description": "整段请求头，一行一个，如 Authorization: Bearer xxx"},
			},
		},
	}
}

func (t SetSession) Run(_ context.Context, args map[string]any) Result {
	role := str(args, "role")
	if role == "" {
		role = "login"
	}
	headers := ParseSessionHeaders(args)
	if len(headers) == 0 {
		return Result{OK: false, Err: "没有可用的 Cookie / Token", Summary: "参数错误：三者至少给一个"}
	}
	if t.RQ != nil {
		t.RQ.AddSession(requester.Session{Role: role, Headers: headers})
	}
	if t.OnSession != nil {
		t.OnSession(role, headers)
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	return Result{
		OK:      true,
		Summary: fmt.Sprintf("已注入身份 %s（%s），后续请求会自动带上", role, strings.Join(names, ", ")),
		Data:    map[string]any{"role": role, "header_names": names},
	}
}

// ParseSessionHeaders 从入参组装请求头。
//
// 接受四种写法：cookie 原文、token、整段 header 文本、headers 对象。
func ParseSessionHeaders(args map[string]any) map[string]string {
	headers := map[string]string{}

	if c := str(args, "cookie"); c != "" {
		headers["Cookie"] = requester.MinimizeCookie(c)
	}
	if tok := str(args, "token"); tok != "" {
		headers["Authorization"] = "Bearer " + strings.TrimPrefix(tok, "Bearer ")
	}
	if h := str(args, "header"); h != "" {
		for _, line := range strings.Split(h, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if i := strings.IndexByte(line, ':'); i > 0 {
				k, v := strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
				if strings.EqualFold(k, "Cookie") {
					v = requester.MinimizeCookie(v)
				}
				headers[k] = v
				continue
			}
			// 没有冒号的整行当 Cookie
			headers["Cookie"] = requester.MinimizeCookie(line)
		}
	}
	if hm, ok := args["headers"].(map[string]any); ok {
		for k, v := range hm {
			if s, ok := v.(string); ok {
				if strings.EqualFold(k, "Cookie") {
					s = requester.MinimizeCookie(s)
				}
				headers[k] = s
			}
		}
	}
	return headers
}

// ─────────────────────────────────────────── login

// Login 用凭据真登录，成功后把 Set-Cookie 注册进 Requester。
//
// 支持 form / json 两种提交形态。登录成功判定：
//   - 状态码 2xx/3xx 且响应头有 Set-Cookie，或
//   - 响应体里出现 token / success 之类的关键字
type Login struct {
	RQ *requester.Requester
	// Base 当前目标的根地址。给了它，/login 这种相对路径会自动补全，
	// 不依赖调用方一定提供 Clamps。
	Base      string
	Clamps    func(url string) (string, bool)
	OnSession func(role string, headers map[string]string)
}

func (t Login) Spec() Spec {
	return Spec{
		Name: "login",
		Desc: "用用户名/密码登录目标，成功后自动保存会话。form 与 json 两种形态都支持。",
		Params: map[string]any{
			"type": "object",
			"required": []string{"url"},
			"properties": map[string]any{
				"url":      map[string]any{"type": "string", "description": "登录接口路径，如 /login"},
				"user":     map[string]any{"type": "string", "description": "用户名"},
				"pass":     map[string]any{"type": "string", "description": "密码"},
				"user_key": map[string]any{"type": "string", "description": "用户名字段名，默认 username"},
				"pass_key": map[string]any{"type": "string", "description": "密码字段名，默认 password"},
				"format":   map[string]any{"type": "string", "enum": []string{"form", "json"}, "description": "提交形态，默认 form"},
				"role":     map[string]any{"type": "string", "description": "注册成的身份名，默认 login"},
				"form_page": map[string]any{"type": "string",
					"description": "表单所在页面。不填会自动 GET 提交地址去找表单与 CSRF"},
				"auto": map[string]any{"type": "boolean",
					"description": "自动从表单推断字段名与 CSRF 令牌，默认开"},
				"csrf": map[string]any{"type": "string", "description": "CSRF 令牌值（已知时直接给）"},
				"csrf_name": map[string]any{"type": "string", "description": "CSRF 参数名，如 _token"},
			},
		},
	}
}

func (t Login) Run(_ context.Context, args map[string]any) Result {
	target := str(args, "url")
	if target == "" {
		return Result{OK: false, Err: "缺少 url", Summary: "参数错误"}
	}
	if strings.HasPrefix(target, "/") && t.Base != "" {
		if b, err := url.Parse(t.Base); err == nil {
			target = b.Scheme + "://" + b.Host + target
		}
	}
	if t.Clamps != nil {
		u, ok := t.Clamps(target)
		if !ok {
			return Result{OK: false, Err: "URL 不在当前目标范围内", Summary: "拒绝：越界"}
		}
		target = u
	}
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		return Result{OK: false, Err: "URL 不是绝对地址: " + target, Summary: "参数错误：需要完整 URL"}
	}
	user, pass := str(args, "user"), str(args, "pass")
	if user == "" || pass == "" {
		return Result{OK: false, Err: "缺少用户名或密码", Summary: "参数错误"}
	}
	uk, pk := str(args, "user_key"), str(args, "pass_key")
	if uk == "" {
		uk = "username"
	}
	if pk == "" {
		pk = "password"
	}
	format := str(args, "format")
	if format == "" {
		format = "form"
	}
	role := str(args, "role")
	if role == "" {
		role = "login"
	}

	// 自动探测：字段名与 CSRF 令牌从页面读，不靠猜
	auto := true
	if v, ok := args["auto"].(bool); ok {
		auto = v
	}
	// JSON 接口没有 HTML 表单可读，默认跳过探测（除非显式要求）
	if format == "json" {
		if _, explicit := args["auto"]; !explicit {
			auto = false
		}
	}
	// 给了 csrf 值但没给名字时，仍需探一次拿名字 —— 名字错了等于没带
	if str(args, "csrf") != "" && str(args, "csrf_name") == "" && format != "json" {
		auto = true
	}
	var notes []string
	csrfName, csrfValue := str(args, "csrf_name"), str(args, "csrf")
	if auto && t.RQ != nil {
		probe := target
		if fp := str(args, "form_page"); fp != "" {
			if strings.HasPrefix(fp, "/") && t.Base != "" {
				if b, err := url.Parse(t.Base); err == nil {
					probe = b.Scheme + "://" + b.Host + fp
				}
			} else {
				probe = fp
			}
		}
		if ex, err := t.RQ.Send(model.Request{
			Method: "GET", URL: probe, HypothesisID: "agent-login-probe",
			Risk: model.RiskL0, Via: "agent",
			Headers: map[string]string{"Accept": "text/html,application/json"},
		}); err == nil && ex.Resp.Status > 0 {
			html := ex.Resp.Text()
			forms := form.Extract(html, probe)
			for _, f := range forms {
				if !form.IsLoginForm(f) {
					continue
				}
				fu, fp2, fc := form.LoginFields(f)
				if str(args, "user_key") == "" && fu != "" {
					uk = fu
					notes = append(notes, "字段名从表单推断: user="+fu)
				}
				if str(args, "pass_key") == "" && fp2 != "" {
					pk = fp2
					notes = append(notes, "pass="+fp2)
				}
				if csrfName == "" && fc != "" {
					csrfName = fc
					notes = append(notes, "csrf 字段="+fc)
				}
				break
			}
			if csrfValue == "" {
				for _, c := range form.ExtractCSRF(html, forms) {
					if csrfName == "" || c.Name == csrfName {
						csrfName, csrfValue = c.Name, c.Value
						notes = append(notes, "csrf 令牌已取:"+c.Name+"("+c.Source+")")
						break
					}
				}
			}
		}
	}

	var body []byte
	ct := "application/x-www-form-urlencoded"
	if format == "json" {
		ct = "application/json"
		body = []byte(fmt.Sprintf(`{%q:%q,%q:%q}`, uk, user, pk, pass))
	} else {
		v := url.Values{}
		v.Set(uk, user)
		v.Set(pk, pass)
		if csrfName != "" && csrfValue != "" {
			v.Set(csrfName, csrfValue)
		}
		body = []byte(v.Encode())
	}

	if t.RQ == nil {
		return Result{OK: false, Err: "请求器未就绪", Summary: "内部错误"}
	}
	ex, err := t.RQ.Send(model.Request{
		Method: "POST", URL: target, Body: body,
		Headers: map[string]string{
			"Content-Type": ct,
			"Accept":       "application/json, text/html, */*",
		},
		HypothesisID: "agent-login", Risk: model.RiskL1, Via: "agent",
	})
	if err != nil {
		return Result{OK: false, Err: err.Error(), Summary: "登录请求失败: " + err.Error()}
	}

	// 从 Set-Cookie 里取会话
	headers := map[string]string{}
	if raw := ex.Resp.Header("set-cookie"); raw != "" {
		var pairs []string
		for _, seg := range strings.Split(raw, "\n") {
			if kv := strings.TrimSpace(strings.SplitN(seg, ";", 2)[0]); kv != "" {
				pairs = append(pairs, kv)
			}
		}
		if len(pairs) > 0 {
			headers["Cookie"] = strings.Join(pairs, "; ")
		}
	}

	text := strings.ToLower(ex.Resp.Text())
	gotToken := strings.Contains(text, "token") || strings.Contains(text, "success")
	ok := (ex.Resp.Status >= 200 && ex.Resp.Status < 400) && (len(headers) > 0 || gotToken)

	if !ok {
		return Result{
			OK: false,
			Summary: fmt.Sprintf("登录失败：HTTP %d，%s", ex.Resp.Status, snippet(ex.Resp.Text(), 160)),
			Err:     "凭据被拒或字段名不对",
			Data:    map[string]any{"status": ex.Resp.Status, "body": snippet(ex.Resp.Text(), 400)},
		}
	}

	if len(headers) > 0 {
		t.RQ.AddSession(requester.Session{Role: role, Headers: headers})
		if t.OnSession != nil {
			t.OnSession(role, headers)
		}
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	return Result{
		OK:      true,
		Summary: fmt.Sprintf("登录成功（HTTP %d），已注册身份 %s，会话头：%s%s",
			ex.Resp.Status, role, strings.Join(names, ","),
			func() string { if len(notes) > 0 { return "；" + strings.Join(notes, "；") }; return "" }()),
		Data:    map[string]any{"status": ex.Resp.Status, "role": role, "session_headers": names,
			"body": snippet(ex.Resp.Text(), 300)},
	}
}

func snippet(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
