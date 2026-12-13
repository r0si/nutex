package form

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// SPA 的登录表单是 JS 渲染的，HTML 里没有 <form>。
// 但登录逻辑一定在 bundle 里，而且形态很固定：
//
//	// 字段名 + 编码
//	let r = new URLSearchParams;
//	r.append(`username`, t.username)
//	r.append(`password`, t.password)
//	fetch(S.auth.login, {
//	  method: `POST`,
//	  headers: {"Content-Type": `application/x-www-form-urlencoded`},
//	  body: r.toString()
//	})
//
//	// 或者 JSON 形态
//	{username:``, password:``, rememberMe:!1}
//
// 从这些片段能推出：提交地址、方法、字段名、编码方式。
// 有了这四项，login 工具就能一次命中，不用猜。

var (
	// URLSearchParams.append(`field`, ...) / .set(...)
	appendRe = regexp.MustCompile("(?i)\\.(?:append|set)\\(\\s*[`'\"]([A-Za-z_][\\w.-]{0,40})[`'\"]\\s*,")
	// 对象字面量里的字段：{username:``, password:``}
	// 右值可以是空串、布尔、null，也可以是变量名（{username:u, password:p}）
	objFieldRe = regexp.MustCompile("(?i)([A-Za-z_][\\w.-]{0,40})\\s*:\\s*(?:``|''|\"\"|!1|!0|null|[A-Za-z_$][\\w$.]*)")
	// 对象简写：{email, password} —— 没有冒号，单独处理
	objShorthandRe = regexp.MustCompile(`\{([^{}]{1,300})\}`)
	identRe        = regexp.MustCompile(`[A-Za-z_][\w]{1,39}`)
	// Content-Type
	ctypeFormRe = regexp.MustCompile("(?i)application/x-www-form-urlencoded")
	ctypeJSONRe = regexp.MustCompile("(?i)application/json")
	// 路径字符串：`/api/auth/login` 或 "/login"
	pathRe = regexp.MustCompile("[`'\"](/(?:[A-Za-z0-9_\\-.]{1,40}/){0,4}(?:login|signin|sign-in|authenticate|auth|session|token)[A-Za-z0-9_\\-./]{0,30})[`'\"]")
	// 方法
	methodRe = regexp.MustCompile("(?i)method\\s*:\\s*[`'\"](POST|PUT)[`'\"]")
)

// JSLogin 从 JS 源码里推断出的登录端点。
type JSLogin struct {
	// Action 提交路径（可能是相对路径，调用方自行补全）
	Action string `json:"action"`
	// Method POST / PUT
	Method string `json:"method"`
	// Fields 字段名
	Fields []string `json:"fields"`
	// Enctype form / json
	Enctype string `json:"enctype"`
	// Confidence 置信度 0-1，低于 0.5 的不要用
	Confidence float64 `json:"confidence"`
}

// LoginFromJS 从一段 JS 里提取登录端点。
//
// 判据（三条同时满足才算）：
//  1. 找到含 login/signin/auth 的路径
//  2. 找到密码类字段
//  3. 找到用户名类字段
//
// 只有路径没有字段的，说明这段代码只是路由定义，不是提交逻辑 —— 丢弃。
func LoginFromJS(js, baseURL string) []JSLogin {
	// 路径
	paths := map[string]bool{}
	for _, m := range pathRe.FindAllStringSubmatch(js, -1) {
		paths[m[1]] = true
	}
	if len(paths) == 0 {
		return nil
	}

	// 字段
	fields := map[string]bool{}
	for _, m := range appendRe.FindAllStringSubmatch(js, -1) {
		n := strings.ToLower(m[1])
		if isUserField(n) || isPassField(n) || isCSRFName(n) || n == "remember" || n == "remember_me" {
			fields[m[1]] = true
		}
	}
	for _, m := range objFieldRe.FindAllStringSubmatch(js, -1) {
		n := strings.ToLower(m[1])
		if isUserField(n) || isPassField(n) || isCSRFName(n) || n == "remember" || n == "rememberMe" {
			fields[m[1]] = true
		}
	}
	// 对象简写：{email, password:pass} 里的 email 没有冒号
	for _, m := range objShorthandRe.FindAllStringSubmatch(js, -1) {
		for _, id := range identRe.FindAllString(m[1], -1) {
			n := strings.ToLower(id)
			if isUserField(n) || isPassField(n) || isCSRFName(n) {
				fields[id] = true
			}
		}
	}
	if len(fields) == 0 {
		return nil
	}

	// 必须有密码字段 —— 没有就不是登录
	hasPass := false
	for f := range fields {
		if isPassField(strings.ToLower(f)) {
			hasPass = true
			break
		}
	}
	if !hasPass {
		return nil
	}

	// 编码
	enctype := "form"
	ctype := ctypeFormRe.MatchString(js)
	isJSON := ctypeJSONRe.MatchString(js)
	switch {
	case ctype:
		enctype = "form"
	case isJSON && !ctype:
		enctype = "json"
	}

	// 方法
	method := "POST"
	if m := methodRe.FindStringSubmatch(js); len(m) == 2 {
		method = strings.ToUpper(m[1])
	}

	fieldList := make([]string, 0, len(fields))
	for f := range fields {
		fieldList = append(fieldList, f)
	}
	sort.Strings(fieldList)

	// 字段是否齐全：至少一个用户名类 + 一个密码类
	hasUser := false
	for f := range fields {
		if isUserField(strings.ToLower(f)) {
			hasUser = true
			break
		}
	}
	explicitCT := ctype || isJSON

	var out []JSLogin
	for p := range paths {
		lower := strings.ToLower(p)
		// 打分：路径语义权重最大 —— /login 和 /tokens 完全不同，
		// 只靠"有字段 + 有 Content-Type"区分不开（实测两者只差 0.1）。
		conf := 0.4
		if explicitCT {
			conf += 0.2
		}
		if hasUser {
			conf += 0.2
		}
		// 加分与减分必须分开判断。
		// 用 switch 的话 /api/auth/extend 会先命中 "auth" 就跳出，
		// 永远走不到 extend 的减分 —— 实测就是这个把它顶到了 0.9。
		switch {
		case strings.Contains(lower, "login"), strings.Contains(lower, "signin"),
			strings.Contains(lower, "sign-in"), strings.Contains(lower, "authenticate"):
			conf += 0.2 // 强信号
		case strings.Contains(lower, "auth"):
			conf += 0.1
		}
		if strings.Contains(lower, "token") || strings.Contains(lower, "session") ||
			strings.Contains(lower, "refresh") || strings.Contains(lower, "extend") ||
			strings.Contains(lower, "logout") {
			conf -= 0.2 // 弱相关，往里塞凭据是误发
		}
		if conf < 0 {
			conf = 0
		}
		if conf > 1 {
			conf = 1
		}
		out = append(out, JSLogin{
			Action: resolveJSPath(p, baseURL), Method: method,
			Fields: fieldList, Enctype: enctype, Confidence: conf,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		return out[i].Action < out[j].Action
	})
	return out
}

// AsForm 转成普通 Form，便于统一处理。
func (j JSLogin) AsForm(pageURL string) Form {
	f := Form{
		Action: j.Action, Method: j.Method, PageURL: pageURL,
		Enctype: "application/x-www-form-urlencoded",
	}
	if j.Enctype == "json" {
		f.Enctype = "application/json"
	}
	for _, name := range j.Fields {
		fl := Field{Name: name, Type: "text"}
		n := strings.ToLower(name)
		switch {
		case isPassField(n):
			fl.Type = "password"
		case isCSRFName(n):
			fl.Type = "hidden"
		case isUserField(n):
			fl.Type = "text"
		}
		f.Fields = append(f.Fields, fl)
	}
	f.SubmitText = "SPA 登录"
	return f
}

// resolveJSPath 把相对路径补成绝对地址。
func resolveJSPath(p, baseURL string) string {
	if baseURL == "" {
		return p
	}
	b, err := url.Parse(baseURL)
	if err != nil {
		return p
	}
	ref, err := url.Parse(p)
	if err != nil {
		return p
	}
	abs := b.ResolveReference(ref)
	abs.Fragment = ""
	return abs.String()
}
