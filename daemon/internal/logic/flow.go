// Package logic 从流量里还原业务流程，并对状态变更请求做不变式检查。
//
// 为什么单独做一层：扫描器打不了逻辑漏洞，因为这类问题的判定不在响应格式里，
// 而在**业务规则**上 —— 同一个订单能不能被支付两次、创建接口是不是真的只建一个。
//
// 本包做两件确定的事：
//  1. 从观测流量里提取"业务流程"（哪个会话、按什么顺序、动了哪些资源）
//  2. 对流程里的状态变更请求做不变式探测（重复提交 / 资源重复创建）
//
// 判定权仍然在验证器手上：这里只产出可证伪的差异，不产出结论。
package logic

import (
	"net/url"
	"regexp"
	"sort"
	"strings"

	"nutex/daemon/internal/model"
)

// 动作词：路径里出现这些说明是业务操作而不是读数据。
var actionWords = []string{
	"create", "add", "new", "submit", "save", "update", "edit", "pay",
	"payment", "confirm", "cancel", "refund", "apply", "publish", "send",
	"upload", "register", "signup", "login", "logout", "delete", "remove",
	"approve", "audit", "transfer", "withdraw", "redeem", "verify",
}

// 资源型参数的先验名（用于把请求串成一条链）。
var resourceParams = map[string]bool{
	"order_id": true, "orderid": true, "order": true, "id": true, "uid": true,
	"user_id": true, "userid": true, "invoice": true, "invoice_id": true,
	"trade_no": true, "transaction_id": true, "payment_id": true, "item_id": true,
}

var idInBody = regexp.MustCompile(`"([a-z_]*(?:id|no))"\s*:\s*"?(\d{2,})"?`)

// Step 流程中的一步。
type Step struct {
	Index    int             `json:"index"`
	Action   string          `json:"action"`
	Method   string          `json:"method"`
	URL      string          `json:"url"`
	Status   int             `json:"status"`
	Session  string          `json:"session,omitempty"`
	Resource string          `json:"resource,omitempty"`
	Ex       model.Exchange  `json:"-"`
}

// Flow 一条业务流程。
type Flow struct {
	Session string `json:"session"`
	Steps   []Step `json:"steps"`
}

// IsAction 是否是"业务动作"请求（会产生状态变更）。
func IsAction(ex model.Exchange) bool {
	m := strings.ToUpper(ex.Req.Method)
	if m == "POST" || m == "PUT" || m == "PATCH" || m == "DELETE" {
		return true
	}
	// GET 也可能带动作（Discuz 的 ?mod=post&action=reply）
	lp := strings.ToLower(ex.Req.URL)
	for _, w := range actionWords {
		if strings.Contains(lp, w) {
			return true
		}
	}
	return false
}

// actionOf 给请求起个短标签（建单、支付…）。
func actionOf(ex model.Exchange) string {
	lp := strings.ToLower(ex.Req.URL)
	for _, w := range actionWords {
		if strings.Contains(lp, w) {
			return w
		}
	}
	return strings.ToLower(ex.Req.Method)
}

// resourceOf 从请求里找关联的资源 ID。
func resourceOf(ex model.Exchange) string {
	if u, err := url.Parse(ex.Req.URL); err == nil {
		for k, vs := range u.Query() {
			if resourceParams[strings.ToLower(k)] && len(vs) > 0 && vs[0] != "" {
				return k + "=" + vs[0]
			}
		}
		// 路径末段的数字
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		for i := len(segs) - 1; i >= 0; i-- {
			if len(segs[i]) >= 2 && isDigits(segs[i]) {
				return "path=" + segs[i]
			}
		}
	}
	if len(ex.Req.Body) > 0 {
		if vals, err := url.ParseQuery(string(ex.Req.Body)); err == nil {
			for k, vs := range vals {
				if resourceParams[strings.ToLower(k)] && len(vs) > 0 && vs[0] != "" {
					return k + "=" + vs[0]
				}
			}
		}
	}
	return ""
}

// Extract 从观测流量里提取业务流程。
//
// 只保留"成功的动作请求"（2xx），按会话分组、按时间排序。
// 失败的动作也保留 —— "跳过前置步骤后它失败了"本身是有效信息。
func Extract(traffic []model.Exchange) []Flow {
	type key struct{ session string }
	buckets := map[key][]model.Exchange{}

	for _, ex := range traffic {
		if ex.Resp.Status == 0 {
			continue
		}
		if !IsAction(ex) {
			continue
		}
		// 静态资源、探测流量不算
		if strings.Contains(ex.Req.HypothesisID, "h_") || ex.Via == "replay" {
			continue
		}
		buckets[key{ex.Req.SessionID}] = append(buckets[key{ex.Req.SessionID}], ex)
	}

	var flows []Flow
	for k, exs := range buckets {
		sort.Slice(exs, func(i, j int) bool { return exs[i].TS.Before(exs[j].TS) })
		f := Flow{Session: k.session}
		for i, ex := range exs {
			f.Steps = append(f.Steps, Step{
				Index: i + 1, Action: actionOf(ex), Method: ex.Req.Method,
				URL: ex.Req.URL, Status: ex.Resp.Status, Session: k.session,
				Resource: resourceOf(ex), Ex: ex,
			})
		}
		flows = append(flows, f)
	}
	// 长度降序 + session 升序：长度相同也要有确定顺序，
	// 否则 map 遍历会让每次跑出来的流程顺序都不一样。
	sort.Slice(flows, func(i, j int) bool {
		if len(flows[i].Steps) != len(flows[j].Steps) {
			return len(flows[i].Steps) > len(flows[j].Steps)
		}
		return flows[i].Session < flows[j].Session
	})
	return flows
}

// Invariant 一条业务不变式。
type Invariant struct {
	Name   string   `json:"name"`
	Desc   string   `json:"desc"`
	Steps  []Step   `json:"steps"`
	// Profile 执行器用的画像 key
	Profile string  `json:"profile"`
}

// Candidates 找出可以做不变式检查的步骤。
//
// 目前只挑"创建型"动作：它们最容易验证 —— 调用两次应该只产生一个资源。
func Candidates(flows []Flow) []Invariant {
	var out []Invariant
	seen := map[string]bool{}
	for _, f := range flows {
		for _, st := range f.Steps {
			if st.Status < 200 || st.Status >= 300 {
				continue
			}
			if !isCreateAction(st.Action) {
				continue
			}
			k := st.Method + " " + stripQuery(st.URL)
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, Invariant{
				Name: "duplicate-create",
				Desc: "创建接口重复调用两次，应该只产生一个资源",
				Steps: []Step{st},
				Profile: "idempotency_v1",
			})
		}
	}
	return out
}

func isCreateAction(a string) bool {
	switch a {
	case "create", "add", "new", "submit", "save", "register", "signup", "apply", "publish":
		return true
	}
	return false
}

// ResourceIDs 从响应体里抠出资源 ID（用于判断"两次调用产生了两个资源"）。
func ResourceIDs(body []byte) map[string]string {
	out := map[string]string{}
	for _, m := range idInBody.FindAllStringSubmatch(string(body), -1) {
		if len(m) == 3 {
			out[strings.ToLower(m[1])] = m[2]
		}
	}
	return out
}

// SameResource 两次响应指向同一个资源吗？
//
// 返回 false 说明"第二次调用产生了新资源" —— 这就是重复创建。
func SameResource(a, b []byte) (bool, string) {
	ia, ib := ResourceIDs(a), ResourceIDs(b)
	if len(ia) == 0 || len(ib) == 0 {
		return true, "" // 没有可比对的 ID，无法判定
	}
	for k, va := range ia {
		if vb, ok := ib[k]; ok && vb != va {
			return false, k + ": " + va + " → " + vb
		}
	}
	return true, ""
}

func stripQuery(raw string) string {
	if i := strings.IndexByte(raw, '?'); i > 0 {
		return raw[:i]
	}
	return raw
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
