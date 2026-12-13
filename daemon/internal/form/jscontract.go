package form

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// 现代前端不会把接口表写成常量，而是散落在调用点上：
//
//	await $fetch("/api/orders/get", { method: "POST", body: { orderId: id, password: pw } })
//	const r = await $fetch("/api/orders/get", { params: { email: email.value } })
//	axios.get(`/api/products/${id}`, { params: { lang } })
//
// 登录表单提取（jslogin.go）只关心 auth 类路径，其余接口的参数名一直靠模型猜 ——
// 实测代价：模型把 `/api/orders/get` 的参数猜成 order_no / orderId / no，
// 而真正的参数是 `email`，白烧两轮上下文。
//
// 这里把「调用点 → (method, url, 参数名)」抽出来，作为已观测端点补进资产图。

// Contract 从 JS 调用点还原出的接口契约。
type Contract struct {
	URL    string   `json:"url"`
	Method string   `json:"method"`
	Params []string `json:"params,omitempty"`
	Kind   string   `json:"kind"` // fetch / axios
}

// 调用点：$fetch / useFetch / useAsyncData / axios.<verb> / fetch
var callRe = regexp.MustCompile("(?i)(?:\\$fetch|useFetch|useAsyncData|axios\\.(?:get|post|put|patch|delete)|fetch)\\s*\\(\\s*[`'\"]([^`'\"]{1,200})[`'\"]")

// 同名对象里的参数键：params:{...} / body:{...} / query:{...} / data:{...}
var payloadRe = regexp.MustCompile(`(?is)\b(params|body|query|data)\s*:\s*\{([^{}]{0,400})\}`)

// 对象键：key: value 与简写 key 都要
var objKeyRe = regexp.MustCompile(`([A-Za-z_$][\w$]{0,40})\s*:`)
var bareIdentRe = regexp.MustCompile(`[A-Za-z_$][\w$]{0,40}`)

var methodInCallRe = regexp.MustCompile(`(?i)method\s*:\s*[` + "`" + `'"](GET|POST|PUT|PATCH|DELETE)[` + "`" + `'"]`)

// axios 的动词写在调用点上
var axiosVerbRe = regexp.MustCompile(`(?i)axios\.(get|post|put|patch|delete)`)

// nextCallIndex 下一次调用的起点（用于把窗口截断）。
func nextCallIndex(win string) int {
	best := -1
	for _, marker := range []string{"$fetch(", "axios.", "fetch(", "useFetch(", "useAsyncData("} {
		if i := strings.Index(win, marker); i > 0 && (best < 0 || i < best) {
			best = i
		}
	}
	return best
}

// firstObjectLiteral 取窗口里第一个平衡的对象字面量内容（不含外层花括号）。
func firstObjectLiteral(win string) string {
	start := strings.Index(win, "{")
	if start < 0 {
		return ""
	}
	depth := 0
	for i := start; i < len(win); i++ {
		switch win[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return win[start+1 : i]
			}
		}
	}
	return ""
}

// 不是业务参数的对象键
var payloadNoise = map[string]bool{
	"method": true, "headers": true, "params": true, "body": true, "query": true,
	"data": true, "responsetype": true, "timeout": true, "signal": true, "mode": true,
	"credentials": true, "cache": true, "redirect": true, "referrer": true,
	"onresponse": true, "onrequest": true, "onresponseerror": true, "onrequesterror": true,
	"watch": true, "immediate": true, "transform": true, "default": true, "key": true,
	"lazy": true, "server": true, "retry": true, "baseurl": true,
}

// ContractsFromJS 从一段 JS 源码里提取接口契约。
//
// 规则刻意保守：只收「字面量路径」的调用点。
// 含 `${...}` 的模板串直接丢弃 —— 猜出来的路径既不能直接请求，也会污染资产图。
func ContractsFromJS(js, baseURL string) []Contract {
	if js == "" {
		return nil
	}
	byKey := map[string]*Contract{}
	for _, loc := range callRe.FindAllStringSubmatchIndex(js, -1) {
		raw := js[loc[2]:loc[3]]
		if raw == "" || strings.Contains(raw, "${") {
			continue
		}
		if !strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
			continue
		}
		abs := raw
		if strings.HasPrefix(raw, "/") {
			abs = resolveJSPath(raw, baseURL)
		}
		u, err := url.Parse(abs)
		if err != nil || u.Host == "" {
			continue
		}

		// 调用点窗口：从参数左括号往后找 method / params / body。
		// 必须在下一次调用前截断，否则相邻两个 $fetch 的参数会串味
		// （实测：/api/orders/get 的契约里混进了 /api/image 的 url 参数）。
		end := loc[1] + 320
		if end > len(js) {
			end = len(js)
		}
		win := js[loc[1]:end]
		if cut := nextCallIndex(win); cut > 0 {
			win = win[:cut]
		}

		method := "GET"
		callText := strings.ToLower(js[loc[0]:loc[1]])
		if m := axiosVerbRe.FindStringSubmatch(callText); len(m) == 2 {
			method = strings.ToUpper(m[1])
		}
		if m := methodInCallRe.FindStringSubmatch(win); len(m) == 2 {
			method = strings.ToUpper(m[1])
		}
		params := map[string]bool{}
		// URL 自带查询串时，键名也是参数
		for k := range u.Query() {
			params[k] = true
		}
		for _, pm := range payloadRe.FindAllStringSubmatch(win, -1) {
			for _, km := range objKeyRe.FindAllStringSubmatch(pm[2], -1) {
				k := km[1]
				if payloadNoise[strings.ToLower(k)] {
					continue
				}
				params[k] = true
			}
			// 简写：{email, password}
			if !strings.Contains(pm[2], ":") {
				for _, id := range bareIdentRe.FindAllString(pm[2], -1) {
					if !payloadNoise[strings.ToLower(id)] {
						params[id] = true
					}
				}
			}
		}
		// axios.post(url, {a, b}) / fetch(url, {a, b}) —— 第二个参数就是 payload，
		// 没有 params/body 包装。取窗口里第一个对象字面量。
		if len(params) == 0 {
			if obj := firstObjectLiteral(win); obj != "" {
				for _, km := range objKeyRe.FindAllStringSubmatch(obj, -1) {
					k := km[1]
					if payloadNoise[strings.ToLower(k)] {
						continue
					}
					params[k] = true
				}
			}
		}

		key := method + " " + stripQuery(u)
		c, ok := byKey[key]
		if !ok {
			c = &Contract{URL: stripQuery(u), Method: method, Kind: "fetch"}
			byKey[key] = c
		}
		for k := range params {
			c.Params = append(c.Params, k)
		}
	}

	out := make([]Contract, 0, len(byKey))
	for _, c := range byKey {
		c.Params = dedupeStrings(c.Params)
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].URL != out[j].URL {
			return out[i].URL < out[j].URL
		}
		return out[i].Method < out[j].Method
	})
	return out
}

func stripQuery(u *url.URL) string {
	if u == nil {
		return ""
	}
	cp := *u
	cp.RawQuery = ""
	cp.Fragment = ""
	return cp.String()
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
