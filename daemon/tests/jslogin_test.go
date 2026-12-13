package tests

import (
	"strings"
	"testing"

	"nutex/daemon/internal/form"
)

// sovereignLikeJS 真实形态：Vite 打包的 SPA 登录页。
// 用拼接而不是 raw string —— Go 的 raw string 里放不下反引号。
var sovereignLikeJS = "" +
	"import{a as b}from\"./chunk-x.js\";\n" +
	"const S={auth:{login:`/login`,logout:`/logout`,me:`/api/me`}};\n" +
	"function LoginPage(){\n" +
	"  const [v,setV]=useState({username:``,password:``,rememberMe:!1});\n" +
	"  const onSubmit=async t=>{\n" +
	"    let r=new URLSearchParams;\n" +
	"    r.append(`username`,t.username);\n" +
	"    r.append(`password`,t.password);\n" +
	"    t.rememberMe&&r.append(`remember_me`,`on`);\n" +
	"    let res=await fetch(S.auth.login,{method:`POST`,\n" +
	"      headers:{\"Content-Type\":`application/x-www-form-urlencoded`},\n" +
	"      body:r.toString(),credentials:`include`});\n" +
	"  };\n" +
	"}\n"

// jsonLoginJS JSON 形态。
var jsonLoginJS = "" +
	"const client=axios.create({baseURL:\"/api\"});\n" +
	"export const login=(email,pass)=>client.post(\"/api/auth/login\"," +
	"{email,password:pass},{headers:{\"Content-Type\":\"application/json\"}});\n"

// routerOnlyJS 只有路由定义、没有提交逻辑 —— 不该被当成登录端点。
var routerOnlyJS = "" +
	"const routes=[{path:\"/login\",component:LoginPage}," +
	"{path:\"/signin\",component:SignIn}];\n"

// TestLoginFromJSFormEncoding 从 URLSearchParams 形态提取。
func TestLoginFromJSFormEncoding(t *testing.T) {
	got := form.LoginFromJS(sovereignLikeJS, "https://t.com/login")
	if len(got) == 0 {
		t.Fatal("没提取到登录端点")
	}
	g := got[0]
	t.Logf("action=%s method=%s enctype=%s fields=%v conf=%.2f",
		g.Action, g.Method, g.Enctype, g.Fields, g.Confidence)

	if g.Method != "POST" {
		t.Errorf("方法应为 POST，实际 %s", g.Method)
	}
	if g.Enctype != "form" {
		t.Errorf("编码应为 form，实际 %s", g.Enctype)
	}
	if !strings.Contains(g.Action, "/login") {
		t.Errorf("action 应指向 /login，实际 %s", g.Action)
	}
	joined := strings.Join(g.Fields, ",")
	for _, want := range []string{"username", "password"} {
		if !strings.Contains(joined, want) {
			t.Errorf("缺字段 %s（实际 %v）", want, g.Fields)
		}
	}
	if g.Confidence < 0.5 {
		t.Errorf("置信度过低: %.2f", g.Confidence)
	}
}

// TestLoginFromJSJSON JSON 形态要识别出 application/json。
func TestLoginFromJSJSON(t *testing.T) {
	got := form.LoginFromJS(jsonLoginJS, "https://t.com/")
	if len(got) == 0 {
		t.Fatal("没提取到")
	}
	g := got[0]
	t.Logf("action=%s enctype=%s fields=%v", g.Action, g.Enctype, g.Fields)
	if g.Enctype != "json" {
		t.Errorf("应识别为 json，实际 %s", g.Enctype)
	}
	if !strings.Contains(strings.Join(g.Fields, ","), "email") {
		t.Errorf("应识别 email 字段: %v", g.Fields)
	}
}

// TestLoginFromJSRouterOnly 只有路由定义时要拒绝 —— 否则会把模型带偏。
func TestLoginFromJSRouterOnly(t *testing.T) {
	got := form.LoginFromJS(routerOnlyJS, "https://t.com/")
	if len(got) != 0 {
		t.Errorf("路由定义不该被当成登录端点: %+v", got)
	}
}

// TestLoginFromJSNoPassword 有路径但没密码字段 → 拒绝。
func TestLoginFromJSNoPassword(t *testing.T) {
	js := "fetch(\"/api/login\",{method:\"POST\",body:JSON.stringify({name:x})})"
	got := form.LoginFromJS(js, "https://t.com/")
	if len(got) != 0 {
		t.Errorf("没有密码字段不该产出: %+v", got)
	}
}

// TestJSLoginAsForm 转成 Form 后 type 推断正确。
func TestJSLoginAsForm(t *testing.T) {
	got := form.LoginFromJS(sovereignLikeJS, "https://t.com/")
	if len(got) == 0 {
		t.Fatal("没提取到")
	}
	f := got[0].AsForm("https://t.com/login")
	if f.Method != "POST" || f.Enctype != "application/x-www-form-urlencoded" {
		t.Errorf("Form 转换不对: %+v", f)
	}
	var pass int
	for _, fl := range f.Fields {
		if fl.Type == "password" {
			pass++
		}
	}
	if pass != 1 {
		t.Errorf("应有 1 个 password 字段，实际 %d", pass)
	}
	t.Logf("Form: %s %s  enctype=%s  字段 %d 个", f.Method, f.Action, f.Enctype, len(f.Fields))
}

// TestIsLoginFieldSet SPA 字段没有 type，只能靠名字判断。
func TestIsLoginFieldSet(t *testing.T) {
	yes := [][]string{
		{"username", "password"},
		{"email", "pwd"},
		{"usr", "pass"},
	}
	no := [][]string{
		{"q"},
		{"password"},
		{"username"},
		{"search", "page"},
	}
	for _, f := range yes {
		if !form.IsLoginFieldSet(f) {
			t.Errorf("%v 应判为登录字段", f)
		}
	}
	for _, f := range no {
		if form.IsLoginFieldSet(f) {
			t.Errorf("%v 不该判为登录字段", f)
		}
	}
	t.Logf("正例 %d 组 / 反例 %d 组 全部正确", len(yes), len(no))
}
