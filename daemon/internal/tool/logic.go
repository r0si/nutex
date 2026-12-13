package tool

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"nutex/daemon/internal/logic"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/requester"
)

// ─────────────────────────────────────────── test_logic

// TestLogic 业务逻辑测试：重复提交与参数篡改。
//
// 为什么单独做工具而不是靠 send_request 手搓：
// 这两类判断都需要"配对请求"——原样重放、或只改一个值。
// 让模型自己拼两次请求，它常常忘了对照组，或者第二次改了别的地方。
// 工具把两件套固定下来，模型只负责判断结果。
//
// 两类：
//
//	idempotency  同一请求发两次。创建类接口若产生两个资源 → 不幂等
//	tamper       把金额/数量改成非法值（负数/0）。服务端接受并回显 → 缺校验
type TestLogic struct {
	RQ     *requester.Requester
	Clamps func(url string) (string, bool)
}

func (TestLogic) Spec() Spec {
	return Spec{
		Name: "test_logic",
		Desc: "业务逻辑测试。kind=idempotency 测重复提交是否产生重复资源；kind=tamper 测金额/数量改成非法值是否被接受。",
		Params: map[string]any{
			"type": "object", "required": []string{"url", "kind"},
			"properties": map[string]any{
				"url":    map[string]any{"type": "string", "description": "接口地址"},
				"kind":   map[string]any{"type": "string", "enum": []string{"idempotency", "tamper"}},
				"method": map[string]any{"type": "string", "description": "默认 POST"},
				"body":   map[string]any{"type": "string", "description": "请求体（表单或 JSON）"},
				"ctype":  map[string]any{"type": "string", "description": "Content-Type，默认 form"},
				"param":  map[string]any{"type": "string", "description": "tamper 时要改的参数名"},
				"value":  map[string]any{"type": "string", "description": "tamper 时可指定非法值；不填自动取负"},
				"role":   map[string]any{"type": "string", "description": "用哪个身份请求，默认匿名"},
			},
		},
	}
}

func (t TestLogic) Run(ctx context.Context, args map[string]any) Result {
	if t.RQ == nil {
		return Result{OK: false, Err: "请求器未就绪", Summary: "内部错误"}
	}
	raw := str(args, "url")
	kind := strings.ToLower(str(args, "kind"))
	if raw == "" {
		return Result{OK: false, Err: "缺少 url", Summary: "参数错误"}
	}
	u := raw
	if t.Clamps != nil {
		c, ok := t.Clamps(u)
		if !ok {
			return Result{OK: false, Err: "URL 不在目标范围内", Summary: "拒绝：越界"}
		}
		u = c
	}
	method := strings.ToUpper(str(args, "method"))
	if method == "" {
		method = "POST"
	}
	role := str(args, "role")
	bodyStr := str(args, "body")
	ctype := str(args, "ctype")
	if ctype == "" {
		ctype = "application/x-www-form-urlencoded"
	}

	send := func(body string) (model.Exchange, error) {
		h := map[string]string{"Content-Type": ctype}
		if body == "" {
			h = nil
		}
		return t.RQ.Send(model.Request{
			Method: method, URL: u, Headers: h, Body: []byte(body),
			SessionID: role, HypothesisID: "agent-logic", Risk: model.RiskL2, Via: "agent",
		})
	}

	switch kind {
	case "idempotency":
		return t.idempotency(send, u, method, bodyStr)
	case "tamper":
		return t.tamper(send, u, bodyStr, str(args, "param"), str(args, "value"), ctype)
	default:
		return Result{OK: false, Err: "kind 只能是 idempotency 或 tamper", Summary: "参数错误"}
	}
}

// idempotency 同一请求发两次，比较响应里的资源 ID。
func (t TestLogic) idempotency(send func(string) (model.Exchange, error),
	u, method, body string) Result {

	first, err := send(body)
	if err != nil {
		return Result{OK: false, Err: err.Error(), Summary: "第一次请求失败: " + err.Error()}
	}
	second, err := send(body)
	if err != nil {
		return Result{OK: false, Err: err.Error(), Summary: "第二次请求失败: " + err.Error()}
	}

	same, diff := logic.SameResource(first.Resp.Body, second.Resp.Body)
	s2ok := second.Resp.Status >= 200 && second.Resp.Status < 300

	var hints []string
	suggest := false
	switch {
	case !same && s2ok:
		hints = append(hints,
			"两次调用产生了不同资源（"+diff+"）—— 创建接口不幂等，重复提交会重复建单")
		hints = append(hints, "→ 确认成立后调用 report_finding，vuln_class=logic_flaw")
		suggest = true
	case s2ok && same:
		hints = append(hints, "两次调用指向同一资源 —— 幂等，正常")
	case second.Resp.Status >= 400:
		hints = append(hints,
			fmt.Sprintf("第二次被拒绝（%d）—— 接口有重复提交防护", second.Resp.Status))
	}

	return Result{
		OK: true,
		Summary: fmt.Sprintf("重复提交 %s %s：第一次 %d/%dB，第二次 %d/%dB%s",
			method, u, first.Resp.Status, first.Size(),
			second.Resp.Status, second.Size(),
			func() string {
				if !same && s2ok {
					return "  ← 产生重复资源，建议 report_finding"
				}
				return ""
			}()),
		Data: map[string]any{
			"first":  map[string]any{"status": first.Resp.Status, "bytes": first.Size(), "seq": first.Seq},
			"second": map[string]any{"status": second.Resp.Status, "bytes": second.Size(), "seq": second.Seq},
			"same_resource": same, "resource_diff": diff,
			"first_body":  snippet(first.Resp.Text(), 300),
			"second_body": snippet(second.Resp.Text(), 300),
			"judgement_hint": hints, "suggest_report": suggest,
			"suggest_vuln_class": func() string {
				if suggest {
					return "logic_flaw"
				}
				return ""
			}(),
		},
	}
}

// tamper 把金额/数量改成非法值，看服务端是否接受并回显。
func (t TestLogic) tamper(send func(string) (model.Exchange, error),
	u, body, param, forcedValue, ctype string) Result {

	if param == "" {
		return Result{OK: false, Err: "tamper 需要 param", Summary: "参数错误：请指定要篡改的参数名"}
	}

	// 从 body 或 query 里取原值
	orig := ""
	if strings.Contains(ctype, "json") {
		// JSON body 里简易取字段
		if v := jsonField(body, param); v != "" {
			orig = v
		}
	} else {
		if vals, err := url.ParseQuery(body); err == nil {
			orig = vals.Get(param)
		}
	}
	if orig == "" {
		if pu, err := url.Parse(u); err == nil {
			orig = pu.Query().Get(param)
		}
	}
	if orig == "" {
		return Result{OK: false, Err: "找不到参数 " + param + " 的原值",
			Summary: fmt.Sprintf("参数错误：%s 既不在 body 也不在 query 里", param)}
	}

	kind := "money"
	if strings.Contains(strings.ToLower(param), "qty") ||
		strings.Contains(strings.ToLower(param), "quantity") ||
		strings.Contains(strings.ToLower(param), "count") {
		kind = "count"
	}
	baseVal, badVal, goodVal, ok := logic.TamperValues(orig, kind)
	if !ok {
		return Result{OK: false, Err: "原值不是数字: " + orig, Summary: "参数错误：只能篡改数值参数"}
	}
	if forcedValue != "" {
		badVal = forcedValue
	}

	// 三件套：baseline（原值）→ signal（非法值）→ benign（另一合法值）
	mk := func(v string) string {
		if strings.Contains(ctype, "json") {
			return jsonSet(body, param, v)
		}
		vals, err := url.ParseQuery(body)
		if err != nil {
			vals = url.Values{}
		}
		vals.Set(param, v)
		return vals.Encode()
	}

	base, err := send(mk(baseVal))
	if err != nil {
		return Result{OK: false, Err: err.Error(), Summary: "baseline 请求失败"}
	}
	sig, err := send(mk(badVal))
	if err != nil {
		return Result{OK: false, Err: err.Error(), Summary: "signal 请求失败"}
	}
	ben, err := send(mk(goodVal))
	if err != nil {
		return Result{OK: false, Err: err.Error(), Summary: "benign 请求失败"}
	}

	// 判据：服务端接受非法值，并且响应里体现了它
	accepted := sig.Resp.Status >= 200 && sig.Resp.Status < 300
	echoed := strings.Contains(sig.Resp.Text(), badVal)
	benSane := !strings.Contains(ben.Resp.Text(), badVal)

	suggest := accepted && echoed && benSane

	var hints []string
	switch {
	case suggest:
		hints = append(hints,
			fmt.Sprintf("服务端接受了非法值 %s 并回显到响应里（benign 对照值 %s 未出现）—— 缺少服务端校验",
				badVal, goodVal))
		hints = append(hints, "→ 确认成立后调用 report_finding，vuln_class=logic_flaw")
	case !accepted:
		hints = append(hints,
			fmt.Sprintf("服务端拒绝了非法值（%d）—— 有校验", sig.Resp.Status))
	case accepted && !echoed:
		hints = append(hints, "接受了请求但响应里没体现篡改值 —— 可能被静默纠正，需要换参数再试")
	}

	return Result{
		OK: true,
		Summary: fmt.Sprintf("篡改 %s：原值 %s → %s，状态 %d%s",
			param, baseVal, badVal, sig.Resp.Status,
			func() string {
				if suggest {
					return "  ← 被接受，建议 report_finding"
				}
				return ""
			}()),
		Data: map[string]any{
			"param": param, "original": baseVal, "bad_value": badVal, "benign_value": goodVal,
			"baseline": map[string]any{"status": base.Resp.Status, "bytes": base.Size(), "seq": base.Seq},
			"signal":   map[string]any{"status": sig.Resp.Status, "bytes": sig.Size(), "seq": sig.Seq},
			"benign":   map[string]any{"status": ben.Resp.Status, "bytes": ben.Size(), "seq": ben.Seq},
			"accepted": accepted, "echoed": echoed,
			"signal_body": snippet(sig.Resp.Text(), 300),
			"judgement_hint": hints, "suggest_report": suggest,
			"suggest_vuln_class": func() string {
				if suggest {
					return "logic_flaw"
				}
				return ""
			}(),
		},
	}
}

// jsonField 从 JSON 文本里取一个字段的字符串值（够用即可，不引依赖）。
func jsonField(body, key string) string {
	for _, pat := range []string{
		`"` + key + `":"`, `"` + key + `": "`, `"` + key + `":`,
	} {
		if i := strings.Index(body, pat); i >= 0 {
			rest := body[i+len(pat):]
			rest = strings.TrimLeft(rest, ` "`)
			end := strings.IndexAny(rest, `",}`)
			if end < 0 {
				end = len(rest)
			}
			return strings.TrimSpace(rest[:end])
		}
	}
	return ""
}

// jsonSet 把 JSON 文本里的字段值替换掉。
func jsonSet(body, key, val string) string {
	for _, pat := range []string{
		`"` + key + `":"`, `"` + key + `": "`,
	} {
		if i := strings.Index(body, pat); i >= 0 {
			start := i + len(pat)
			rest := body[start:]
			end := strings.IndexAny(rest, `",}`)
			if end < 0 {
				return body
			}
			return body[:start] + val + rest[end:]
		}
	}
	// 数字型：\"key\":123
	if i := strings.Index(body, `"`+key+`":`); i >= 0 {
		start := i + len(`"`+key+`":`)
		rest := strings.TrimLeft(body[start:], " ")
		pad := len(body[start:]) - len(rest)
		end := strings.IndexAny(rest, `,}`)
		if end < 0 {
			return body
		}
		return body[:start] + strings.Repeat(" ", pad) + val + rest[end:]
	}
	return body
}
