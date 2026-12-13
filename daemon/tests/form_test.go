package tests

import (
	"strings"
	"testing"

	"nutex/daemon/internal/form"
)

const loginPage = `<!doctype html><html><head>
<meta name="csrf-token" content="tok-abc-123">
</head><body>
<form action="/session" method="post" class="login">
  <input type="hidden" name="authenticity_token" value="hidden-tok-9">
  <label>账号</label>
  <input type="text" name="user[email]" placeholder="you@example.com" required>
  <label>密码</label>
  <input type="password" name="user[password]" required>
  <label><input type="checkbox" name="remember" value="1"> 记住我</label>
  <button type="submit">登 录</button>
</form>
<form action="/search" method="get">
  <input type="text" name="q" placeholder="搜索">
  <input type="submit" value="搜索">
</form>
</body></html>`

// TestExtractForms 表单结构要完整提取。
func TestExtractForms(t *testing.T) {
	forms := form.Extract(loginPage, "https://app.example.com/login")
	if len(forms) != 2 {
		t.Fatalf("应有 2 个表单，实际 %d", len(forms))
	}
	var login, search *form.Form
	for i := range forms {
		if strings.Contains(forms[i].Action, "/session") {
			login = &forms[i]
		} else {
			search = &forms[i]
		}
	}
	if login == nil || search == nil {
		t.Fatal("表单识别错了")
	}

	if login.Method != "POST" {
		t.Errorf("登录表单应为 POST，实际 %s", login.Method)
	}
	if login.Action != "https://app.example.com/session" {
		t.Errorf("action 应转绝对地址，实际 %s", login.Action)
	}
	if !strings.Contains(login.SubmitText, "登") {
		t.Errorf("提交文案没提出来: %q", login.SubmitText)
	}
	t.Logf("登录表单: %s %s  字段 %d 个  按钮 %q",
		login.Method, login.Action, len(login.Fields), login.SubmitText)
	for _, f := range login.Fields {
		t.Logf("   %-18s type=%-9s value=%q required=%v", f.Name, f.Type, f.Value, f.Required)
	}

	if search.Method != "GET" {
		t.Errorf("搜索表单应为 GET")
	}
}

// TestLoginFields 要能推断出准确的字段名 —— 这是登录成败的关键。
func TestLoginFields(t *testing.T) {
	forms := form.Extract(loginPage, "https://app.example.com/login")
	var login form.Form
	for _, f := range forms {
		if form.IsLoginForm(f) {
			login = f
			break
		}
	}
	if login.Action == "" {
		t.Fatal("没识别出登录表单")
	}
	user, pass, csrf := form.LoginFields(login)
	t.Logf("推断字段: user=%q pass=%q csrf=%q", user, pass, csrf)
	if user != "user[email]" {
		t.Errorf("用户名字段应为 user[email]，实际 %q", user)
	}
	if pass != "user[password]" {
		t.Errorf("密码字段应为 user[password]，实际 %q", pass)
	}
	if csrf != "authenticity_token" {
		t.Errorf("CSRF 字段应为 authenticity_token，实际 %q", csrf)
	}
}

// TestExtractCSRF meta 与 hidden 两种来源都要抓。
func TestExtractCSRF(t *testing.T) {
	forms := form.Extract(loginPage, "https://app.example.com/login")
	csrfs := form.ExtractCSRF(loginPage, forms)
	if len(csrfs) < 2 {
		t.Fatalf("应至少 2 个令牌，实际 %d", len(csrfs))
	}
	byName := map[string]form.CSRF{}
	for _, c := range csrfs {
		byName[c.Name] = c
		t.Logf("%-20s source=%-6s value=%q", c.Name, c.Source, c.Value)
	}
	if c, ok := byName["csrf-token"]; !ok || c.Value != "tok-abc-123" {
		t.Errorf("meta 令牌没抓到: %+v", byName)
	}
	if c, ok := byName["authenticity_token"]; !ok || c.Source != "input" {
		t.Errorf("hidden input 令牌没抓到: %+v", byName)
	}
}

// TestFormEmptyAction 空 action 应提交回当前页。
func TestFormEmptyAction(t *testing.T) {
	html := `<form method="post"><input name="u"><input type="password" name="p"></form>`
	forms := form.Extract(html, "https://t.com/admin/login?next=%2Fx")
	if len(forms) != 1 {
		t.Fatal("没解析出来")
	}
	if forms[0].Action != "https://t.com/admin/login?next=%2Fx" {
		t.Errorf("空 action 应回填当前页，实际 %s", forms[0].Action)
	}
	t.Logf("action=%s", forms[0].Action)
}

// TestSelectOptions select 的选项要提出来。
func TestSelectOptions(t *testing.T) {
	html := `<form action="/x" method="post">
	  <select name="role"><option value="a">管理员</option><option value="b">普通</option></select>
	  <input name="submit" type="submit" value="提交">
	</form>`
	forms := form.Extract(html, "https://t.com/")
	if len(forms) != 1 {
		t.Fatal("没解析出来")
	}
	var sel *form.Field
	for i := range forms[0].Fields {
		if forms[0].Fields[i].Type == "select" {
			sel = &forms[0].Fields[i]
		}
	}
	if sel == nil {
		t.Fatal("select 没提取")
	}
	if strings.Join(sel.Options, ",") != "a,b" {
		t.Errorf("选项应为 a,b 实际 %v", sel.Options)
	}
	t.Logf("select %s 选项 %v", sel.Name, sel.Options)
}

// TestNotLoginForm 搜索框不能被误判成登录。
func TestNotLoginForm(t *testing.T) {
	html := `<form action="/search"><input name="q"></form>`
	forms := form.Extract(html, "https://t.com/")
	for _, f := range forms {
		if form.IsLoginForm(f) {
			t.Error("搜索表单被误判为登录")
		}
	}
}
