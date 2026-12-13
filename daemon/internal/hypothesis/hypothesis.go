// Package hypothesis 实现假设卡片：Payload 画像库、JSON Schema 硬校验、执行器。
//
// 架构红线 R1 的落地点：**LLM 只填槽位，URL 由这里从资产图拼装。**
// 模型无法指定 host、路径或方法，它只能说：
// "在 cluster c_124 的 id 参数上，用 sqli_boolean_v1 画像试一下"。
package hypothesis

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/logic"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/session"
)

// Profile 一套成组的探测素材。
//
// 三件套缺一不可：baseline（正常值）、signal（攻击值）、
// benign（形状相同的良性诱饵 —— 反证对照的对照组）。
type Profile struct {
	Key       string `json:"key"`
	VulnClass string `json:"vuln_class"`
	Baseline  string `json:"baseline"`
	Signal    string `json:"signal"`
	Benign    string `json:"benign"`
	OOB       bool   `json:"oob"`
	Note      string `json:"note"`
	Risk      model.RiskLevel `json:"risk"`
}

// Profiles 画像库。这是领域知识的沉淀，也是 LLM 能力的边界。
var Profiles = map[string]Profile{
	"sqli_boolean_v1": {
		Key: "sqli_boolean_v1", VulnClass: "sqli",
		Baseline: "{v}", Signal: "{v} AND 1=2", Benign: "{v} ",
		Risk: model.RiskL1,
		Note: "布尔差分配对；benign 用尾随空白排除「任何变化都导致响应变化」的噪声",
	},
	"sqli_error_v1": {
		Key: "sqli_error_v1", VulnClass: "sqli",
		Baseline: "{v}", Signal: "{v}'", Benign: "{v} ",
		Risk: model.RiskL1,
		Note: "单引号触发报错；报错签名由因果模型判定",
	},
	"xss_reflect_v1": {
		Key: "xss_reflect_v1", VulnClass: "xss",
		Baseline: "nutexcanary", Signal: `"><svg onload=alert(1)>`, Benign: `"><svgx onloadx=alert(1)>`,
		Risk: model.RiskL1,
		Note: "benign 形状相同但正则不匹配，用来证明「上下文可执行」而非「字符串出现」",
	},
	"ssti_v1": {
		Key: "ssti_v1", VulnClass: "ssti",
		Baseline: "1", Signal: "{{7*7}}", Benign: "{{7*x7}}",
		Risk: model.RiskL1,
		Note: "求值出 49 才算；纯回显 49 字符串不算",
	},
	"ssrf_v1": {
		Key: "ssrf_v1", VulnClass: "ssrf",
		Baseline: "https://nutex.invalid/", Signal: "{oob}",
		Benign: "https://nutex.invalid/", OOB: true,
		Risk: model.RiskL1,
		Note: "唯一强证据是带外回连；{oob} 由执行器替换成本地回调地址",
	},
	"open_redirect_v1": {
		Key: "open_redirect_v1", VulnClass: "open_redirect",
		Baseline: "/home", Signal: "//nutex-canary.invalid/", Benign: "/home/next",
		Risk: model.RiskL1,
		Note: "benign 必须是同域跳转，才能证明控制的是目标而不是固定跳转",
	},
	// 逻辑漏洞：重复提交同一创建请求。三件套语义和差分探测不同 ——
	// baseline = 第一次调用，signal = 同一个请求再来一次，
	// benign   = 对同一路径发 GET（对照组：读操作重复应该完全一致）。
	"idempotency_v1": {
		Key: "idempotency_v1", VulnClass: "logic_flaw",
		Baseline: "", Signal: "", Benign: "",
		Risk: model.RiskL1,
		Note: "创建接口调两次，看响应里的资源 ID 是否变化；GET 对照排除噪声",
	},
	// 参数篡改：把金额/数量改成非法值，看服务端是否接受。
	// 取值由执行器按原值计算（负数 / 0 / 超大），不用固定模板。
	"tamper_v1": {
		Key: "tamper_v1", VulnClass: "logic_flaw",
		Baseline: "", Signal: "", Benign: "",
		Risk: model.RiskL1,
		Note: "金额/数量改成负数，服务端接受并回显即视为缺少校验",
	},
	"cmd_injection_v1": {
		Key: "cmd_injection_v1", VulnClass: "cmd_injection",
		Baseline: "status", Signal: "status;id", Benign: "status;echo-nutex-benign",
		Risk: model.RiskL1,
		Note: "命令参数注入；只有响应出现 uid/gid/root 等命令输出特征才算确认",
	},
	"path_traversal_v1": {
		Key: "path_traversal_v1", VulnClass: "path_traversal",
		Baseline: "logo.png", Signal: "../../../../etc/passwd", Benign: "....//....//logo.png",
		Risk: model.RiskL1,
		Note: "benign 用过滤绕过形态对照，证明差异来自穿越而非路径不存在",
	},
	// 越权画像：三件套的含义和其他类不同 ——
	//   baseline = 所有者本人看自己的资源（应该 200）
	//   signal   = 另一个身份看同一资源（若 200 且内容一致 → 越权）
	//   benign   = 另一个身份看一个不存在的资源（应该 403/404；若也 200，说明没有权限控制，判噪声）
	// 所以 executor 走 cross_session 分支，不走通用 render。
	"idor_cross_session_v1": {
		Key: "idor_cross_session_v1", VulnClass: "idor",
		Baseline: "{v}", Signal: "{v}", Benign: "{nonexistent}",
		Risk: model.RiskL1,
		Note: "跨身份资源对比；反证用「不存在的资源」证明对方确实受权限约束",
	},
}

// ForVulnClass 返回某漏洞类的全部画像。
func ForVulnClass(vc string) []Profile {
	var out []Profile
	for _, p := range Profiles {
		if p.VulnClass == vc {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// VulnClasses 枚举的漏洞类。
var VulnClasses = map[string]bool{
	"sqli": true, "nosqli": true, "xss": true, "ssti": true, "ssrf": true,
	"xxe": true, "idor": true, "auth_bypass": true, "path_traversal": true,
	"open_redirect": true, "cmd_injection": true, "deserialization": true,
	"file_upload": true, "logic_flaw": true, "info_leak": true, "csrf": true,
	"jwt": true, "cors": true,
}

// Actions 枚举的动作空间。
var Actions = map[model.Action]bool{
	model.ActionDifferential: true, model.ActionCrossSession: true,
	model.ActionFlowInvariant: true, model.ActionHeaderProbe: true,
	model.ActionOOBProbe: true,
}

// SchemaError 校验失败。上层必须丢弃或重试，绝不"宽容解析"。
type SchemaError struct{ Field, Problem string }

func (e *SchemaError) Error() string {
	return "hypothesis schema: " + e.Field + " — " + e.Problem
}

// Validate 硬校验一条来自 LLM 的原始假设。
//
// 四条不可妥协的规则：
//  1. cluster_id 必须存在于候选集（模型不得凭空造簇）
//  2. vuln_class / action / profile 必须是枚举值
//  3. slot 只允许 param/method/value_hint 三个键（防塞 url 打别处）
//  4. 请求数不能超过单假设上限（防 prompt injection 放大）
func Validate(h model.Hypothesis, knownClusters map[string]bool, perHypCap int) error {
	if h.ClusterID == "" {
		return &SchemaError{"cluster_id", "缺失"}
	}
	if !knownClusters[h.ClusterID] {
		return &SchemaError{"cluster_id", h.ClusterID + " 不在候选集内（模型不得凭空造簇）"}
	}
	if !VulnClasses[h.VulnClass] {
		return &SchemaError{"vuln_class", h.VulnClass + " 不在枚举内"}
	}
	if _, ok := h.Slot["param"]; !ok {
		return &SchemaError{"slot.param", "缺失"}
	}
	for k := range h.Slot {
		switch k {
		case "param", "method", "value_hint", "role_a", "role_b":
		default:
			return &SchemaError{"slot", "含非法键 " + k + "（LLM 无权指定目标）"}
		}
	}
	// 跨会话动作必须指定两个身份，否则执行器无法构造对照组
	if h.TestPlan.Action == model.ActionCrossSession {
		if h.Slot["role_a"] == "" || h.Slot["role_b"] == "" {
			return &SchemaError{"slot", "cross_session 动作必须给出 role_a 与 role_b"}
		}
		if h.Slot["role_a"] == h.Slot["role_b"] {
			return &SchemaError{"slot", "role_a 与 role_b 不能相同（否则测的是自己跟自己比）"}
		}
	}
	if !Actions[h.TestPlan.Action] {
		return &SchemaError{"test_plan.action", string(h.TestPlan.Action) + " 不在枚举内"}
	}
	prof, ok := Profiles[h.TestPlan.Profile]
	if !ok {
		return &SchemaError{"test_plan.profile", h.TestPlan.Profile + " 不在画像库内"}
	}
	if prof.VulnClass != h.VulnClass {
		return &SchemaError{"test_plan.profile",
			fmt.Sprintf("画像 %s 属于 %s，与 vuln_class %s 不匹配",
				prof.Key, prof.VulnClass, h.VulnClass)}
	}
	if h.TestPlan.VariantCount < 1 || h.TestPlan.VariantCount > 5 {
		return &SchemaError{"test_plan.variant_count", "必须在 1..5"}
	}
	if h.Confidence < 0 || h.Confidence > 1 {
		return &SchemaError{"confidence", "必须在 0..1"}
	}
	cost := h.CostEstimate["requests"]
	if cost == 0 {
		cost = h.TestPlan.VariantCount * 2
	}
	if cap := perHypCap; cap > 0 && cost > cap {
		return &SchemaError{"cost_estimate",
			fmt.Sprintf("%d 个请求超过单假设上限 %d（防注入放大）", cost, cap)}
	}
	return nil
}

// ─────────────────────────────────────────── 拼装

// OriginalValue 取样本请求里该参数的原始值。
func OriginalValue(ex model.Exchange, param string) string {
	if u, err := url.Parse(ex.Req.URL); err == nil {
		if v := u.Query().Get(param); v != "" {
			return v
		}
		if _, ok := u.Query()[param]; ok {
			return ""
		}
	}
	if len(ex.Req.Body) > 0 {
		if vals, err := url.ParseQuery(string(ex.Req.Body)); err == nil {
			if v, ok := vals[param]; ok && len(v) > 0 {
				return v[0]
			}
		}
	}
	return "1"
}

// HasParam 样本请求是否带该参数。
func HasParam(ex model.Exchange, param string) bool {
	if IsPathParam(param) {
		idx, err := pathSegIndex(param)
		if err != nil {
			return false
		}
		u, verr := url.Parse(ex.Req.URL)
		if verr != nil {
			return false
		}
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		return idx >= 0 && idx < len(segs) && slotDynamic.MatchString(segs[idx])
	}
	if u, err := url.Parse(ex.Req.URL); err == nil {
		if _, ok := u.Query()[param]; ok {
			return true
		}
	}
	if len(ex.Req.Body) > 0 {
		if vals, err := url.ParseQuery(string(ex.Req.Body)); err == nil {
			if _, ok := vals[param]; ok {
				return true
			}
		}
	}
	return false
}

// Fill 在一条真实样本上只替换指定参数的值。不新增路径、不改变 host。
//
// 这是 R1 的技术保证：模型给不出 URL，URL 永远来自已观测流量。
func Fill(ex model.Exchange, param, value string) (model.Request, error) {
	if IsPathParam(param) {
		return fillPathParam(ex, param, value)
	}
	u, err := url.Parse(ex.Req.URL)
	if err != nil {
		return model.Request{}, err
	}
	q := u.Query()
	if _, ok := q[param]; ok {
		q.Set(param, value)
		u.RawQuery = q.Encode()
		req := ex.Req.Clone()
		req.URL = u.String()
		return req, nil
	}
	if len(ex.Req.Body) > 0 {
		if vals, err2 := url.ParseQuery(string(ex.Req.Body)); err2 == nil {
			if _, ok := vals[param]; ok {
				vals.Set(param, value)
				req := ex.Req.Clone()
				req.Body = []byte(vals.Encode())
				return req, nil
			}
		}
	}
	// 路径参数：只允许替换已存在的动态段，不允许拼接新段
	segs := strings.Split(u.Path, "/")
	for i, s := range segs {
		if s != "" && !isAlpha(s) {
			segs[i] = value
			req := ex.Req.Clone()
			u.Path = strings.Join(segs, "/")
			req.URL = u.String()
			return req, nil
		}
	}
	return model.Request{}, errors.New("参数 " + param + " 不在样本请求中，拒绝自行构造 URL")
}

func isAlpha(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return s != ""
}

// Render 渲染三件套。
//
// oobBase 是带外回调的完整地址（例如 http://127.0.0.1:45321/abc123），
// 空串时退化为 canary 文本，只用于不支持带外的画像。
func Render(p Profile, original, canary, oobBase string) (baseline, signal, benign string) {
	target := oobBase
	if target == "" {
		target = canary
	}
	rep := func(s string) string {
		s = strings.ReplaceAll(s, "{oob}", target)
		s = strings.ReplaceAll(s, "{v}", original)
		s = strings.ReplaceAll(s, "{canary}", canary)
		return s
	}
	return rep(p.Baseline), rep(p.Signal), rep(p.Benign)
}

// ─────────────────────────────────────────── 执行器

// Executor 把假设变成请求序列。战术内循环，纯代码、可并发、毫秒级。
type Executor struct {
	RQ      *requester.Requester
	Canary  string
	Repeats int
	// Roles 已发现的认证身份。跨会话（越权）测试必须有至少两个。
	Roles []session.Ident
	// OOBBase 带外回调根地址（如 http://127.0.0.1:45321）。
	// 为空时 SSRF 类假设拿不到强证据，验证器会标 INCONCLUSIVE。
	OOBBase string
	// Canary 本次运行的唯一标记，回调服务器按它关联请求。
	CanaryID string
}

// Run 执行一条假设并收集证据。
func (e *Executor) Run(h model.Hypothesis, c *model.Cluster) (*model.EvidenceBundle, error) {
	switch h.TestPlan.Action {
	case model.ActionCrossSession:
		return e.runCrossSession(h, c)
	case model.ActionFlowInvariant:
		return e.runFlowInvariant(h, c)
	}
	return e.runDifferential(h, c)
}

// runDifferential 单身份差分探测（SQLi / XSS / 重定向 / 穿越）。
// canary 本次运行的回调标记。执行器自己保证非空。
func (e *Executor) canary() string {
	if e.CanaryID != "" {
		return e.CanaryID
	}
	if e.Canary != "" {
		return e.Canary
	}
	return "nutex-canary"
}

func (e *Executor) runDifferential(h model.Hypothesis, c *model.Cluster) (*model.EvidenceBundle, error) {
	prof, ok := Profiles[h.TestPlan.Profile]
	if !ok {
		return nil, fmt.Errorf("未知画像 %s", h.TestPlan.Profile)
	}
	param := h.Slot["param"]
	sample, ok := PickSample(c, param)
	if !ok {
		return nil, fmt.Errorf("cluster %s 中没有参数 %s", c.ID, param)
	}
	baseVal := OriginalValue(sample, param)
	oobBase := ""
	if e.OOBBase != "" {
		oobBase = strings.TrimRight(e.OOBBase, "/") + "/" + e.canary()
	}
	bVal, sVal, nVal := Render(prof, baseVal, e.canary(), oobBase)

	reqB, err := Fill(sample, param, bVal)
	if err != nil {
		return nil, err
	}
	reqS, err := Fill(sample, param, sVal)
	if err != nil {
		return nil, err
	}
	reqN, err := Fill(sample, param, nVal)
	if err != nil {
		return nil, err
	}
	// 血统注入：审计里每条请求都能溯源到产生它的假设
	for _, r := range []*model.Request{&reqB, &reqS, &reqN} {
		r.HypothesisID = h.ID
		r.Risk = prof.Risk
	}
	if h.Slot["method"] != "" {
		for _, r := range []*model.Request{&reqB, &reqS, &reqN} {
			r.Method = h.Slot["method"]
		}
	}

	base, err := e.RQ.Send(reqB)
	if err != nil && !requester.IsPolicyDenied(err) {
		return nil, err
	}
	sig, err := e.RQ.Send(reqS)
	if err != nil && !requester.IsPolicyDenied(err) {
		return nil, err
	}
	ben, err := e.RQ.Send(reqN)
	if err != nil && !requester.IsPolicyDenied(err) {
		return nil, err
	}

	b := &model.EvidenceBundle{Baseline: base, Signal: sig, Benign: &ben}
	n := e.Repeats
	if n <= 0 {
		n = h.TestPlan.VariantCount - 1
	}
	for i := 0; i < n && i < 3; i++ {
		if rep, err := e.RQ.Send(reqS); err == nil {
			b.Repeats = append(b.Repeats, rep)
		}
	}
	return b, nil
}

// runFlowInvariant 业务不变式探测：重复提交同一个创建请求。
//
//	baseline = 第一次调用
//	signal   = 同一个请求原样再来一次
//	benign   = 对同一路径发 GET（读操作天生幂等，用来对照"这个参数真造成了变化"）
func (e *Executor) runFlowInvariant(h model.Hypothesis, c *model.Cluster) (*model.EvidenceBundle, error) {
	// 优先挑 POST/PUT 样本 —— 只有写操作才谈得上"重复提交"
	var sample *model.Exchange
	for i := range c.Members {
		m := strings.ToUpper(c.Members[i].Req.Method)
		if m == "POST" || m == "PUT" || m == "PATCH" {
			sample = &c.Members[i]
			break
		}
	}
	if sample == nil {
		if len(c.Members) == 0 {
			return nil, fmt.Errorf("簇里没有可用样本")
		}
		sample = &c.Members[0]
	}

	mk := func(method string, body []byte) model.Request {
		r := sample.Req.Clone()
		r.Method = method
		if body != nil {
			r.Body = body
		} else if method == "GET" {
			r.Body = nil
		}
		r.HypothesisID = h.ID
		r.Risk = model.RiskL1
		return r
	}

	var req1, req2, req3 model.Request
	if h.TestPlan.Profile == "tamper_v1" {
		// 参数篡改：同一请求，只改一个金额/数量参数的值
		param := h.Slot["param"]
		kind := h.Slot["value_hint"] // money | count
		orig := OriginalValue(*sample, param)
		base, bad, good, ok := logic.TamperValues(orig, kind)
		if !ok {
			return nil, fmt.Errorf("参数 %s 的值 %q 不是数字，跳过篡改", param, orig)
		}
		var err error
		if req1, err = Fill(*sample, param, base); err != nil {
			return nil, err
		}
		if req2, err = Fill(*sample, param, bad); err != nil {
			return nil, err
		}
		if req3, err = Fill(*sample, param, good); err != nil {
			return nil, err
		}
	} else {
		req1 = mk(sample.Req.Method, sample.Req.Body)
		req2 = mk(sample.Req.Method, sample.Req.Body) // 原样重放
		req3 = mk("GET", nil)                          // 对照：读操作
	}
	for _, r := range []*model.Request{&req1, &req2, &req3} {
		r.HypothesisID = h.ID
		r.Risk = model.RiskL1
	}

	base, err := e.RQ.Send(req1)
	if err != nil && !requester.IsPolicyDenied(err) {
		return nil, err
	}
	sig, err := e.RQ.Send(req2)
	if err != nil && !requester.IsPolicyDenied(err) {
		return nil, err
	}
	ben, err := e.RQ.Send(req3)
	if err != nil && !requester.IsPolicyDenied(err) {
		return nil, err
	}
	return &model.EvidenceBundle{Baseline: base, Signal: sig, Benign: &ben}, nil
}

// runCrossSession 越权探测。三件套语义与差分探测完全不同：
//
//	baseline = 资源所有者本人访问（应该 200，拿到真实数据）
//	signal   = 另一个身份访问同一资源（若 200 且内容一致 → 越权）
//	benign   = 另一个身份访问一个不存在的资源（若也 200 → 目标没有权限控制，判噪声）
//
// 方向很关键：资源所有者必须是样本流量的真实持有者，否则测的是反向越权。
func (e *Executor) runCrossSession(h model.Hypothesis, c *model.Cluster) (*model.EvidenceBundle, error) {
	param := h.Slot["param"]
	sample, ok := PickSample(c, param)
	if !ok {
		return nil, fmt.Errorf("cluster %s 中没有参数 %s", c.ID, param)
	}

	// 判断这份资源属于谁
	ownerRole, attackerRole := h.Slot["role_a"], h.Slot["role_b"]
	if id, ok := session.Match(sample.Req.Headers, e.Roles); ok {
		ownerRole = id.Role
		if other, ok2 := session.Other(e.Roles, ownerRole); ok2 {
			attackerRole = other.Role
		}
	}
	if ownerRole == attackerRole {
		return nil, fmt.Errorf("无法确定资源所有者与攻击者身份")
	}

	mk := func(role, value string) (model.Request, error) {
		r := sample.Req.Clone()
		if value != "" {
			var err error
			if r, err = Fill(sample, param, value); err != nil {
				return model.Request{}, err
			}
		}
		r.SessionID = role
		r.HypothesisID = h.ID
		r.Risk = model.RiskL1
		return r, nil
	}

	orig := OriginalValue(sample, param)
	reqBase, err := mk(ownerRole, "")
	if err != nil {
		return nil, err
	}
	reqSig, err := mk(attackerRole, "")
	if err != nil {
		return nil, err
	}
	// 反证：同一个攻击者身份去访问一个不存在的资源
	reqBen, err := mk(attackerRole, nonexistentValue(orig))
	if err != nil {
		return nil, err
	}

	base, err := e.RQ.Send(reqBase)
	if err != nil && !requester.IsPolicyDenied(err) {
		return nil, err
	}
	sig, err := e.RQ.Send(reqSig)
	if err != nil && !requester.IsPolicyDenied(err) {
		return nil, err
	}
	ben, err := e.RQ.Send(reqBen)
	if err != nil && !requester.IsPolicyDenied(err) {
		return nil, err
	}

	b := &model.EvidenceBundle{Baseline: base, Signal: sig, Benign: &ben}
	for i := 0; i < 1; i++ { // 越权结论要求至少复现一次
		if rep, err := e.RQ.Send(reqSig); err == nil {
			b.Repeats = append(b.Repeats, rep)
		}
	}
	return b, nil
}

// nonexistentValue 为一个已知存在的资源 ID 造一个"肯定不存在"的邻居值。
// 只做同类型变形，不改变参数语义（否则测的就不是同一条访问路径了）。
func nonexistentValue(v string) string {
	if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
		return strconv.FormatInt(n+900000000, 10)
	}
	if len(v) >= 16 { // uuid / hash 类
		return strings.Repeat("f", len(v))
	}
	return v + "zz9-not-exist"
}

// PickSample 选一个含该参数的真实样本。
func PickSample(c *model.Cluster, param string) (model.Exchange, bool) {
	for _, ex := range c.Members {
		if HasParam(ex, param) {
			return ex, true
		}
	}
	if len(c.Members) > 0 {
		return c.Members[0], true
	}
	return model.Exchange{}, false
}

// ─────────────────────────────────────────── 规则 Planner（LLM 的替身）

// paramToVulns 参数名 → 候选漏洞类。这是 S0 阶段无 AI 也能出货的原因，
// 也是 LLM 挂了时的降级路径。
var paramToVulns = map[string][]string{
	"id": {"sqli"}, "uid": {"sqli"}, "userid": {"sqli"}, "user_id": {"sqli"},
	"pid": {"sqli"}, "order": {"sqli"}, "orderid": {"sqli"}, "product": {"sqli"},
	"tid": {"sqli"}, "fid": {"sqli"}, "gid": {"sqli"}, "cid": {"sqli"},
	"url": {"ssrf", "open_redirect"}, "next": {"open_redirect"},
	"redirect": {"open_redirect"}, "redirect_uri": {"open_redirect"},
	"callback": {"ssrf"}, "target": {"ssrf"}, "dest": {"open_redirect"},
	"cmd": {"cmd_injection"}, "command": {"cmd_injection"}, "exec": {"cmd_injection"},
	"commandline": {"cmd_injection"}, "shell": {"cmd_injection"}, "host": {"cmd_injection"},
	"file": {"path_traversal"}, "filename": {"path_traversal"},
	"path": {"path_traversal"}, "dir": {"path_traversal"},
	"template": {"ssti"}, "tpl": {"ssti"}, "name": {"xss"},
	"q": {"xss"}, "s": {"xss"}, "search": {"xss"}, "keyword": {"xss"},
	"kw": {"xss"}, "content": {"xss"}, "title": {"xss"},
}

// idorParams 指向"某个具体资源"的参数名。命中这些且存在多身份时才测越权。
var idorParams = map[string]bool{
	"id": true, "uid": true, "userid": true, "user_id": true, "pid": true,
	"tid": true, "fid": true, "gid": true, "cid": true, "did": true,
	"orderid": true, "order_id": true, "invoice": true, "invoiceid": true,
	"doc": true, "docid": true, "file_id": true, "fileid": true,
	"space": true, "spaceid": true, "num": true, "no": true,
}

// VulnsForParam 某参数名可能适用的漏洞类（先验表对外暴露，供自主循环判断"是否测尽"）。
func VulnsForParam(p string) []string {
	if IsPathParam(p) {
		return []string{"sqli"}
	}
	return append([]string(nil), paramToVulns[strings.ToLower(p)]...)
}

// IsResourceParam 该参数是否指向一个具体资源（越权测试的候选）。
func IsResourceParam(p string) bool { return idorParams[strings.ToLower(p)] }

// PlanRuleBased 根据参数名先验产出待校验的假设草案。
// 它不做任何判断 —— 判断权在验证器手上。
//
// roles 是已发现的认证身份；少于 2 个时不生成越权假设（没有对照组，测了也是猜）。
func PlanRuleBased(clusters []*model.Cluster, roles []session.Ident, maxHyps int) []model.Hypothesis {
	var out []model.Hypothesis
	haveTwoRoles := len(roles) >= 2

	for _, c := range clusters {
		for _, p := range c.Params {
			lp := strings.ToLower(p)
			isPath := IsPathParam(p)

			// 越权：只要有两个身份 + 资源型参数（含路径段），就值得试
			if haveTwoRoles && (idorParams[lp] || isPath) {
				a, b, _ := session.Pick(roles)
				prof := Profiles["idor_cross_session_v1"]
				out = append(out, model.Hypothesis{
					ID:        NewID(),
					ClusterID: c.ID,
					VulnClass: "idor",
					Slot: map[string]string{
						"param": p, "method": c.Method,
						"role_a": a.Role, "role_b": b.Role,
					},
					Claim: fmt.Sprintf("%s %s 的 %s 参数可能缺少资源级权限校验（水平越权）",
						c.Method, c.URLTemplate, p),
					Rationale: fmt.Sprintf("参数 %s 指向具体资源；已发现 %d 个身份（%s / %s），"+
						"该簇 %d 条请求、状态码 %v", p, len(roles), a.Role, b.Role,
						c.RequestCount, c.StatusCodes),
					TestPlan: model.TestPlan{
						Action: model.ActionCrossSession, Profile: prof.Key,
						VariantCount: 2, Risk: prof.Risk,
					},
					ExpectedEvidence: "身份 B 以 200 拿到身份 A 的资源且内容一致；" +
						"同时 B 访问不存在的资源被拒绝",
					Confidence:   0.55,
					CostEstimate: map[string]int{"requests": 4},
					Source:       "rule",
				})
				if maxHyps > 0 && len(out) >= maxHyps {
					return out
				}
			}

			cands := paramToVulns[lp]
			if isPath {
				cands = PathParamVulns(false)
			}
			for _, vc := range cands {
				profs := ForVulnClass(vc)
				if len(profs) == 0 {
					continue
				}
				prof := profs[0]
				h := model.Hypothesis{
					ID:        NewID(),
					ClusterID: c.ID,
					VulnClass: vc,
					Slot:      map[string]string{"param": p, "method": c.Method},
					Claim: fmt.Sprintf("%s %s 的 %s 参数疑似存在 %s",
						c.Method, c.URLTemplate, p, vc),
					Rationale: fmt.Sprintf("参数名 %s 命中 %s 先验表；该簇 %d 条请求，状态码 %v，长度方差 %.2f",
						p, vc, c.RequestCount, c.StatusCodes, c.LenVariance),
					TestPlan: model.TestPlan{
						Action: model.ActionDifferential, Profile: prof.Key,
						VariantCount: 3, OOB: prof.OOB, Risk: prof.Risk,
					},
					ExpectedEvidence: vc + " 的因果差分成立且良性对照不触发同等证据",
					Confidence:       0.45,
					CostEstimate:     map[string]int{"requests": 6},
					Source:           "rule",
				}
				out = append(out, h)
				if maxHyps > 0 && len(out) >= maxHyps {
					return out
				}
			}
		}
	}
	return out
}
