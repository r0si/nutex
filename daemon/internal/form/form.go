// Package form 从 HTML 里提取表单结构。
//
// 为什么值得单独做一层：登录失败的常见原因不是密码错，而是**字段名错**
// 或**没带 CSRF token**。上一版 agent 试着猜 `username`/`user`/`email`
// 猜了八次，全部返回「字段缺失」——如果一开始就把表单解析出来，
// 一次就能对上。
package form

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Field 一个表单字段。
type Field struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"` // text / password / hidden / submit / checkbox / file
	Value       string   `json:"value,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Required    bool     `json:"required,omitempty"`
	Options     []string `json:"options,omitempty"` // select 的选项
}

// Form 一个表单。
type Form struct {
	// Action 绝对 URL
	Action string `json:"action"`
	// Method GET / POST
	Method string `json:"method"`
	// Enctype 提交编码，默认 application/x-www-form-urlencoded
	Enctype string `json:"enctype,omitempty"`
	// Fields 全部字段
	Fields []Field `json:"fields"`
	// SubmitText 提交按钮文案，可用于判断这是登录表单还是搜索表单
	SubmitText string `json:"submit_text,omitempty"`
	// PageURL 表单所在页面
	PageURL string `json:"page_url"`
}

// CSRF 页面里发现的令牌。
type CSRF struct {
	// Name 参数名，如 csrf_token / _token / authenticity_token
	Name string `json:"name"`
	// Value 值
	Value string `json:"value"`
	// Source meta / input / header
	Source string `json:"source"`
}

var (
	formRe  = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	inputRe = regexp.MustCompile(`(?is)<input\b([^>]*)>`)
	selectRe = regexp.MustCompile(`(?is)<select\b([^>]*)>(.*?)</select>`)
	optionRe = regexp.MustCompile(`(?is)<option\b([^>]*)>(.*?)</option>`)
	buttonRe = regexp.MustCompile(`(?is)<button\b([^>]*)>(.*?)</button>`)
	metaRe   = regexp.MustCompile(`(?is)<meta\b([^>]*)>`)
	attrRe   = regexp.MustCompile(`(?is)([a-z_:][-a-z0-9_:.]*)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))`)
	tagStrip = regexp.MustCompile(`(?s)<[^>]*>`)
)

// Extract 从 HTML 里提取全部表单。
//
// pageURL 用来把 action 转成绝对地址、以及判断 action 为空时提交回当前页。
func Extract(html, pageURL string) []Form {
	base, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	var out []Form
	for _, m := range formRe.FindAllStringSubmatch(html, -1) {
		attrs := parseAttrs(m[1])
		inner := m[2]

		f := Form{
			Action:  resolveAction(base, attrs["action"]),
			Method:  strings.ToUpper(orDefault(attrs["method"], "GET")),
			Enctype: attrs["enctype"],
			PageURL: pageURL,
		}

		// input
		for _, im := range inputRe.FindAllStringSubmatch(inner, -1) {
			a := parseAttrs(im[1])
			name := a["name"]
			if name == "" {
				continue
			}
			f.Fields = append(f.Fields, Field{
				Name:        name,
				Type:        strings.ToLower(orDefault(a["type"], "text")),
				Value:       a["value"],
				Placeholder: a["placeholder"],
				Required:    hasAttr(im[1], "required"),
			})
		}
		// select
		for _, sm := range selectRe.FindAllStringSubmatch(inner, -1) {
			a := parseAttrs(sm[1])
			name := a["name"]
			if name == "" {
				continue
			}
			var opts []string
			for _, om := range optionRe.FindAllStringSubmatch(sm[2], -1) {
				oa := parseAttrs(om[1])
				v := oa["value"]
				if v == "" {
					v = strings.TrimSpace(stripTags(om[2]))
				}
				if v != "" {
					opts = append(opts, v)
				}
			}
			f.Fields = append(f.Fields, Field{Name: name, Type: "select", Options: opts})
		}
		// 提交按钮文案
		for _, bm := range buttonRe.FindAllStringSubmatch(inner, -1) {
			txt := strings.TrimSpace(stripTags(bm[2]))
			if txt != "" {
				f.SubmitText = txt
				break
			}
		}
		if f.SubmitText == "" {
			for _, fl := range f.Fields {
				if fl.Type == "submit" && fl.Value != "" {
					f.SubmitText = fl.Value
					break
				}
			}
		}

		if len(f.Fields) == 0 {
			continue
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Action < out[j].Action })
	return out
}

// ExtractCSRF 从页面里找 CSRF 令牌。
//
// 三种来源都覆盖：meta 标签、hidden input、以及常见命名的字段。
func ExtractCSRF(html string, forms []Form) []CSRF {
	var out []CSRF
	seen := map[string]bool{}

	add := func(name, value, source string) {
		if name == "" || value == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, CSRF{Name: name, Value: value, Source: source})
	}

	// meta name="csrf-token" content="..."
	for _, m := range metaRe.FindAllStringSubmatch(html, -1) {
		a := parseAttrs(m[1])
		n := strings.ToLower(a["name"])
		if n == "csrf-token" || n == "csrf-param" || n == "_csrf" {
			add(orDefault(a["name"], "_csrf"), a["content"], "meta")
		}
	}
	// hidden input
	for _, f := range forms {
		for _, fl := range f.Fields {
			if fl.Type == "hidden" && isCSRFName(fl.Name) && fl.Value != "" {
				add(fl.Name, fl.Value, "input")
			}
		}
	}
	return out
}

// isCSRFName 判断字段名像不像 CSRF 令牌。
func isCSRFName(name string) bool {
	n := strings.ToLower(name)
	n = strings.ReplaceAll(n, "-", "_")
	switch n {
	case "csrf", "csrf_token", "csrftoken", "_csrf", "_token",
		"authenticity_token", "xsrf_token", "__requestverificationtoken",
		"token", "nonce":
		return true
	}
	return strings.Contains(n, "csrf") || strings.Contains(n, "xsrf")
}

// 判断这个表单像不像登录表单。
func IsLoginForm(f Form) bool {
	hasPassword := false
	hasUser := false
	for _, fl := range f.Fields {
		if fl.Type == "password" {
			hasPassword = true
		}
		if isUserField(strings.ToLower(fl.Name)) {
			hasUser = true
		}
	}
	return hasPassword && hasUser
}

// IsLoginFieldSet 只看字段名判断是不是登录表单。
//
// 给 SPA 用：从 JS 推断出的字段没有 type 信息，只能靠名字。
func IsLoginFieldSet(names []string) bool {
	hasUser, hasPass := false, false
	for _, n := range names {
		l := strings.ToLower(n)
		if isUserField(l) {
			hasUser = true
		}
		if isPassField(l) {
			hasPass = true
		}
	}
	return hasUser && hasPass
}

// LoginFields 从表单里推断用户名/密码字段名。
//
// 返回 (userField, passField, csrfField)。
// 这对 login 工具很关键：字段名对了，一次就能登进去。
func LoginFields(f Form) (string, string, string) {
	var user, pass, csrf string
	for _, fl := range f.Fields {
		n := strings.ToLower(fl.Name)
		switch {
		case fl.Type == "password" || strings.Contains(n, "pass") || strings.Contains(n, "pwd"):
			if pass == "" {
				pass = fl.Name
			}
		case isCSRFName(fl.Name):
			if csrf == "" {
				csrf = fl.Name
			}
		case isUserField(n):
			if user == "" {
				user = fl.Name
			}
		}
	}
	return user, pass, csrf
}

// 用户名字段白名单。
//
// 用精确列表而不是 Contains：JS 里满地都是 CSS 属性对象
// （animationName / className / baseClassName），
// Contains("name") 会把它们全部误判成用户名字段 —— 实测踩过。
var userFieldNames = map[string]bool{
	"usr": true, "uid": true, "uname": true, "acct": true, "account": true,
	"login": true, "email": true, "user": true, "username": true,
	"user_name": true, "loginname": true, "emailaddress": true,
	"userid": true, "user_id": true, "loginid": true, "account_name": true,
}

// 密码字段白名单。
//
// 同样不能用 Contains("pass") —— passive / passport / passThrough 都会中。
var passFieldNames = map[string]bool{
	"pass": true, "pwd": true, "passwd": true, "password": true,
	"pass_word": true, "secret": true, "passphrase": true, "pwd1": true,
	"password1": true, "newpassword": true, "oldpassword": true,
}

// fieldKey 规范化字段名，取出真正表达语义的部分。
//
//	user[email]     → email
//	user[password]  → password
//	items[0][name]  → 0   （嵌套数组，取第一层）
//	username        → username
func fieldKey(n string) string {
	l := strings.ToLower(strings.TrimSpace(n))
	if i := strings.IndexByte(l, '['); i > 0 {
		if j := strings.IndexByte(l[i:], ']'); j > 1 {
			inner := l[i+1 : i+j]
			if k := strings.IndexByte(inner, '['); k > 0 {
				inner = inner[:k]
			}
			if inner != "" {
				return inner
			}
		}
	}
	return l
}

// isUserField 判断字段名是不是用户名。
func isUserField(n string) bool {
	n = fieldKey(n)
	if userFieldNames[n] {
		return true
	}
	// 常见的复合写法：user_email / login_email / userAccount
	for _, p := range []string{"user_", "user-", "login_", "account_", "email_"} {
		if strings.HasPrefix(n, p) && drawSafeSuffix(n[len(p):]) {
			return true
		}
	}
	return false
}

// isPassField 判断字段名是不是密码。
func isPassField(n string) bool {
	return passFieldNames[fieldKey(n)]
}

// drawSafeSuffix 后缀必须像字段名（字母数字下划线），且不太长。
func drawSafeSuffix(s string) bool {
	if len(s) == 0 || len(s) > 20 {
		return false
	}
	for _, r := range s {
		if !(r == '_' || r == '-' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// ─────────────────────────────────────────── 内部

// parseAttrs 解析标签属性。
func parseAttrs(raw string) map[string]string {
	out := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(raw, -1) {
		name := strings.ToLower(m[1])
		val := m[3]
		if val == "" {
			val = m[4]
		}
		if val == "" {
			val = m[5]
		}
		if _, exists := out[name]; !exists {
			out[name] = strings.TrimSpace(unescapeHTML(val))
		}
	}
	return out
}

func hasAttr(raw, name string) bool {
	lower := strings.ToLower(raw)
	return strings.Contains(lower, " "+name) || strings.Contains(lower, "\t"+name)
}

func resolveAction(base *url.URL, action string) string {
	action = strings.TrimSpace(action)
	if action == "" {
		// 空 action = 提交回当前页
		return base.String()
	}
	ref, err := url.Parse(action)
	if err != nil {
		return action
	}
	abs := base.ResolveReference(ref)
	abs.Fragment = ""
	return abs.String()
}

func stripTags(s string) string { return tagStrip.ReplaceAllString(s, "") }

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func unescapeHTML(s string) string {
	r := strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'")
	return r.Replace(s)
}
