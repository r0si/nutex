package tool

import (
	"strings"

	"nutex/daemon/internal/model"
)

// suggestTools 根据端点特征推荐该用哪个工具。
//
// 为什么系统来推荐而不是让模型自己判断：
// 模型的选择有随机性 —— 同样的端点，一次跑可能想到 test_timing，
// 另一次就跑去逐个 send_request 手搓（实测两轮差异很大）。
// 把"这类端点该干什么"固化成规则，模型只需要照着做。
//
// 规则刻意保守：宁可少推荐，也不要每个端点都列五个工具 ——
// 那等于没推荐。
func suggestTools(c model.ClusterCard, hasSession bool) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}

	method := strings.ToUpper(c.Method)
	url := strings.ToLower(c.URLTemplate)
	params := make([]string, 0, len(c.Params))
	for _, p := range c.Params {
		params = append(params, strings.ToLower(p))
	}

	// 没有参数：只能看未授权面
	if len(params) == 0 {
		add("scan_unauth")
		if hasSession {
			add("map_access")
		}
		return out
	}

	// 创建类：测幂等
	if strings.Contains(url, "create") || strings.Contains(url, "add") ||
		strings.Contains(url, "submit") || strings.Contains(url, "register") ||
		strings.Contains(url, "signup") || (method == "POST" && hasParamWith(params, "price", "qty", "quantity", "amount")) {
		add("test_logic")
	}

	// 金额/数量参数：测篡改
	if hasParamWith(params, "price", "amount", "total", "fee", "qty", "quantity", "count") {
		add("test_logic")
	}

	// 资源型参数 + 有身份：测越权
	if hasSession && hasResourceParam(params) {
		add("compare_sessions")
		add("enum_idor")
	}

	// URL/回调/取回类参数：测 SSRF / 重定向。
	// path/src/image/file 这几个是「服务端取回」的常见伪装：
	// 图片代理、附件下载、URL 预览都长这样，只列 url/callback 会漏掉。
	if hasParamWith(params, "url", "uri", "link", "callback", "target", "dest", "redirect", "next",
		"path", "src", "source", "image", "img", "file", "feed", "proxy", "fetch", "webhook") {
		add("send_request") // 先用它试带外，再用 check_oob
		add("check_oob")
	}

	// 数字型参数：可能是注入点
	if hasNumericParam(params) {
		add("test_timing")
	}

	// 兜底：什么都没命中，至少给个通用动作
	if len(out) == 0 {
		add("send_request")
	}
	return out
}

func hasParamWith(params []string, wants ...string) bool {
	for _, p := range params {
		for _, w := range wants {
			if strings.Contains(p, w) {
				return true
			}
		}
	}
	return false
}

func hasResourceParam(params []string) bool {
	// 复用 hypothesis 里的资源参数先验（这里只做字符串判断，避免循环依赖）
	for _, p := range params {
		switch p {
		case "id", "uid", "userid", "user_id", "pid", "tid", "fid", "gid", "cid",
			"order_id", "orderid", "invoice", "invoice_id", "doc", "docid", "num", "no":
			return true
		}
	}
	return false
}

func hasNumericParam(params []string) bool {
	for _, p := range params {
		if strings.Contains(p, "id") || strings.Contains(p, "num") ||
			strings.Contains(p, "page") || strings.Contains(p, "offset") ||
			strings.HasPrefix(p, "path:") {
			return true
		}
	}
	return false
}

// SuggestForCard 供测试与界面调用：某端点该用哪些工具。
func SuggestForCard(c model.ClusterCard, hasSession bool) []string {
	return suggestTools(c, hasSession)
}
