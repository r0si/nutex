package tool

import (
	"context"
	"fmt"
	"strings"

	"nutex/daemon/internal/form"
	"nutex/daemon/internal/model"
)

// ─────────────────────────────────────────── list_forms

// ListForms 列出页面里发现的表单。
//
// 意义：login 工具要字段名和 CSRF 令牌，猜是猜不准的。
// 先把表单摆出来，模型照着填，一次就能对上。
type ListForms struct {
	// Fetch 按 seq 取响应（复用已有的响应存储）
	Fetch func(seq int64) (model.Exchange, bool)
	// Recent 列出最近的观测响应，供模型挑选
	Recent func(limit int) []PageRef
}

// PageRef 一个可作为表单来源的页面。
type PageRef struct {
	Seq    int64  `json:"seq"`
	URL    string `json:"url"`
	Status int    `json:"status"`
}

func (ListForms) Spec() Spec {
	return Spec{
		Name: "list_forms",
		Desc: "列出已抓取页面里的表单：提交地址、方法、字段名、CSRF 令牌。登录前先用它，别猜字段名。",
		Params: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"seq": map[string]any{"type": "number",
					"description": "指定某个响应；不填则扫描最近抓到的页面"},
				"only_login": map[string]any{"type": "boolean",
					"description": "只看登录表单"},
			},
		},
	}
}

func (t ListForms) Run(_ context.Context, args map[string]any) Result {
	seq := int64(intArg(args, "seq", 0))
	onlyLogin, _ := args["only_login"].(bool)

	type formOut struct {
		Action     string       `json:"action"`
		Method     string       `json:"method"`
		Fields     []form.Field `json:"fields"`
		IsLogin    bool         `json:"is_login"`
		LoginUser  string       `json:"login_user_field,omitempty"`
		LoginPass  string       `json:"login_pass_field,omitempty"`
		CSRFField  string       `json:"csrf_field,omitempty"`
		SubmitText string       `json:"submit_text,omitempty"`
		PageURL    string       `json:"page_url,omitempty"`
	}

	var (
		results   []formOut
		csrfAll   []form.CSRF
		scanned   int
	)

	collect := func(ex model.Exchange) {
		html := ex.Resp.Text()
		if !strings.Contains(strings.ToLower(html), "<form") {
			return
		}
		scanned++
		forms := form.Extract(html, ex.Req.URL)
		for _, f := range forms {
			isLogin := form.IsLoginForm(f)
			if onlyLogin && !isLogin {
				continue
			}
			u, p, c := form.LoginFields(f)
			results = append(results, formOut{
				Action: f.Action, Method: f.Method, Fields: f.Fields,
				IsLogin: isLogin, LoginUser: u, LoginPass: p, CSRFField: c,
				SubmitText: f.SubmitText, PageURL: f.PageURL,
			})
		}
		csrfAll = append(csrfAll, form.ExtractCSRF(html, forms)...)
	}

	switch {
	case seq > 0:
		if t.Fetch != nil {
			if ex, ok := t.Fetch(seq); ok {
				collect(ex)
			}
		}
	case t.Recent != nil:
		for _, pr := range t.Recent(60) {
			if t.Fetch == nil {
				break
			}
			if ex, ok := t.Fetch(pr.Seq); ok {
				// 只扫 HTML
				ct := strings.ToLower(ex.Resp.Header("content-type"))
				if ct != "" && !strings.Contains(ct, "html") {
					continue
				}
				collect(ex)
			}
			if len(results) >= 8 {
				break
			}
		}
	}

	if len(results) == 0 {
		return Result{
			OK: true, Summary: fmt.Sprintf("扫了 %d 个页面，没有表单（可能是 SPA，表单由前端渲染）", scanned),
			Data: map[string]any{"forms": []formOut{}, "scanned": scanned,
				"hint": "SPA 的表单在 JS 里；用 read_skill spa-recon 看怎么从 bundle 里找接口和字段"},
		}
	}

	loginCount := 0
	for _, r := range results {
		if r.IsLogin {
			loginCount++
		}
	}
	return Result{
		OK: true,
		Summary: fmt.Sprintf("扫了 %d 个页面，发现 %d 个表单（其中 %d 个是登录表单）",
			scanned, len(results), loginCount),
		Data: map[string]any{
			"forms": results, "scanned": scanned, "login_forms": loginCount,
			"csrf": csrfAll,
		},
	}
}
