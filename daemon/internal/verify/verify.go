// Package verify 实现差异引擎、各漏洞类的因果模型、三重验证器。
//
// 核心论点：**响应"不一样"不等于有洞。**
// 必须 (1) 差异符合该漏洞类的物理模型 (2) 良性对照不产生同等证据
//     (3) 需要带外的必须有回连 (4) 可复现。
package verify

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"nutex/daemon/internal/logic"
	"nutex/daemon/internal/model"
)

// ─────────────────────────────────────────── 差异引擎

// similarity 用 3-gram 集合的 Jaccard 系数近似正文相似度。
// 比编辑距离快一个数量级，对"页面结构是否变了"这个判断足够准。
func similarity(a, b string) float64 {
	const cap = 60000
	if len(a) > cap {
		a = a[:cap]
	}
	if len(b) > cap {
		b = b[:cap]
	}
	if a == b {
		return 1
	}
	sa := shingles(a)
	sb := shingles(b)
	if len(sa) == 0 && len(sb) == 0 {
		return 1
	}
	inter := 0
	for g := range sa {
		if _, ok := sb[g]; ok {
			inter++
		}
	}
	union := len(sa) + len(sb) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

func shingles(s string) map[string]struct{} {
	const n = 3
	out := make(map[string]struct{}, len(s))
	if len(s) < n {
		if s != "" {
			out[s] = struct{}{}
		}
		return out
	}
	for i := 0; i+n <= len(s); i++ {
		out[s[i:i+n]] = struct{}{}
	}
	return out
}

// wire 把头部关键字段拼进比较文本。
// 开放重定向 / Set-Cookie 类的差异**只存在于 header**，不拼进来就会漏判。
func wire(ex model.Exchange) string {
	loc := ex.Resp.Header("location")
	ctype := ex.Resp.Header("content-type")
	return "<loc>" + loc + "</loc><ctype>" + ctype + "</ctype>\n" + ex.Resp.Text()
}

var tokenRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_.:]{7,}`)

// Compare 计算 baseline 与 test 的结构性差异。
func Compare(base, test model.Exchange) model.Diff {
	a, b := wire(base), wire(test)
	la, lb := len(a), len(b)
	if la == 0 {
		la = 1
	}
	delta := float64(lb-la) / float64(la)

	ta := map[string]struct{}{}
	for _, m := range tokenRe.FindAllString(a, -1) {
		ta[m] = struct{}{}
	}
	var fresh []string
	seen := map[string]bool{}
	for _, m := range tokenRe.FindAllString(b, -1) {
		if _, ok := ta[m]; !ok && !seen[m] {
			seen[m] = true
			fresh = append(fresh, m)
		}
	}
	sort.Strings(fresh)
	if len(fresh) > 20 {
		fresh = fresh[:20]
	}
	return model.Diff{
		StatusChanged: base.Resp.Status != test.Resp.Status,
		LenDeltaRatio: delta,
		Similarity:    similarity(a, b),
		NewTokens:     fresh,
	}
}

// ─────────────────────────────────────────── 因果模型

// CausalModel 每个漏洞类一个：给定差异，判断因果是否成立。
type CausalModel interface {
	Name() string
	// Predicts 判断 struct 差异是否符合该漏洞类的物理模型。
	Predicts(d model.Diff, base, sig model.Exchange) (bool, string)
	// ControlSignature 反证对照的"证据签名"。
	//
	// 默认可以用响应形态，但不同漏洞类的证据**不在同一个维度上**：
	// XSS 的证据是"可执行上下文"而非长度；开放重定向的证据是 Location 头。
	// 用错维度会把真洞误杀 —— 这是实测踩出来的坑。
	ControlSignature(d model.Diff, base, test model.Exchange) any
	// NeedsOOB 该类是否需要带外回连作为强证据。
	NeedsOOB() bool
}

// SqliBoolean 布尔盲注。
type SqliBoolean struct{ MinLenDelta float64 }

func (SqliBoolean) Name() string { return "sqli_boolean" }
func (SqliBoolean) NeedsOOB() bool { return false }

func (m SqliBoolean) Predicts(d model.Diff, base, sig model.Exchange) (bool, string) {
	min := m.MinLenDelta
	if min == 0 {
		min = 0.15
	}
	if d.StatusChanged {
		return false, "状态码发生变化，不符合布尔盲注模型"
	}
	abs := d.LenDeltaRatio
	if abs < 0 {
		abs = -abs
	}
	if abs < min {
		return false, fmt.Sprintf("长度变化 %+.1f%% < %.0f%%，差异不显著", d.LenDeltaRatio*100, min*100)
	}
	return true, fmt.Sprintf("长度差异 %+.1f%% 符合布尔差分特征", d.LenDeltaRatio*100)
}

func (SqliBoolean) ControlSignature(d model.Diff, base, test model.Exchange) any {
	abs := d.LenDeltaRatio
	if abs < 0 {
		abs = -abs
	}
	// 量化到 0.1 桶，避免精度噪声被当成"不同"
	return [2]any{d.StatusChanged, float64(int(abs*10+0.5)) / 10}
}

// SqliError 报错注入：必须出现 DBMS 特有报错签名。
type SqliError struct{}

func (SqliError) Name() string    { return "sqli_error" }
func (SqliError) NeedsOOB() bool  { return false }
func (SqliError) Predicts(d model.Diff, base, sig model.Exchange) (bool, string) {
	sigs := []string{"SQL syntax", "SQLState", "MySqlException", "ORA-0", "PostgreSQL",
		"Unclosed quotation mark", "quoted string not properly terminated",
		"Microsoft OLE DB", "ODBC SQL Server Driver", "pg_query", "psycopg2",
		"SQLite/JDBCDriver", "mysql_fetch", "com.mysql.jdbc"}
	text := sig.Resp.Text()
	var hit []string
	for _, s := range sigs {
		if strings.Contains(text, s) {
			hit = append(hit, s)
			if len(hit) >= 3 {
				break
			}
		}
	}
	if len(hit) == 0 {
		return false, "无 DBMS 报错签名"
	}
	return true, "命中 DBMS 报错签名: " + strings.Join(hit, ", ")
}
func (SqliError) ControlSignature(d model.Diff, base, test model.Exchange) any {
	text := test.Resp.Text()
	for _, s := range []string{"SQL syntax", "SQLState", "ORA-0", "PostgreSQL", "Unclosed quotation mark"} {
		if strings.Contains(text, s) {
			return [2]any{"dbms_error", true}
		}
	}
	return [2]any{"dbms_error", false}
}

var xssExecRe = regexp.MustCompile(`(?i)<\s*(svg|img|script|iframe|details|body)[^>]{0,200}?(onload|onerror|onfocus|ontoggle)\s*=`)

// ReflectedXss 反射型 XSS：不仅要求 payload 出现，还要求上下文可执行。
type ReflectedXss struct{}

func (ReflectedXss) Name() string   { return "xss_reflect" }
func (ReflectedXss) NeedsOOB() bool { return false }

func (ReflectedXss) Predicts(d model.Diff, base, sig model.Exchange) (bool, string) {
	ctype := strings.ToLower(sig.Resp.Header("content-type"))
	if !strings.Contains(ctype, "html") && !strings.Contains(ctype, "javascript") {
		return false, "响应 Content-Type=" + ctype + " 非可执行上下文"
	}
	if !xssExecRe.MatchString(sig.Resp.Text()) {
		return false, "payload 未以可执行上下文形态反射（可能被编码或过滤）"
	}
	return true, "payload 以可执行 HTML 上下文反射"
}
func (ReflectedXss) ControlSignature(d model.Diff, base, test model.Exchange) any {
	return [2]any{"xss_exec_ctx", xssExecRe.MatchString(test.Resp.Text())}
}

// OpenRedirect 开放重定向：证据在 Location 头。
type OpenRedirect struct{}

func (OpenRedirect) Name() string   { return "open_redirect" }
func (OpenRedirect) NeedsOOB() bool { return false }

func (OpenRedirect) Predicts(d model.Diff, base, sig model.Exchange) (bool, string) {
	loc := sig.Resp.Header("location")
	if sig.Resp.Status < 300 || sig.Resp.Status >= 400 {
		return false, fmt.Sprintf("状态码 %d 非跳转", sig.Resp.Status)
	}
	if !strings.HasPrefix(loc, "//") && !strings.HasPrefix(strings.ToLower(loc), "http://") &&
		!strings.HasPrefix(strings.ToLower(loc), "https://") {
		return false, "Location 非绝对外链: " + trunc(loc, 80)
	}
	return true, "跳转到外部: " + trunc(loc, 120)
}
func (OpenRedirect) ControlSignature(d model.Diff, base, test model.Exchange) any {
	loc := test.Resp.Header("location")
	external := strings.HasPrefix(loc, "//") || strings.HasPrefix(strings.ToLower(loc), "http")
	return [2]any{"redirect_external", external}
}

// InfoLeak 信息泄漏：新增高价值 token。
type InfoLeak struct{}

func (InfoLeak) Name() string   { return "info_leak" }
func (InfoLeak) NeedsOOB() bool { return false }

var sensitiveTokenRe = regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|private|jdbc:|AKIA[0-9A-Z]{16}|BEGIN RSA)`)

func (InfoLeak) Predicts(d model.Diff, base, sig model.Exchange) (bool, string) {
	var crit []string
	for _, t := range d.NewTokens {
		if sensitiveTokenRe.MatchString(t) {
			crit = append(crit, t)
			if len(crit) >= 3 {
				break
			}
		}
	}
	if len(crit) == 0 {
		return false, "无高价值泄漏 token"
	}
	return true, "新增敏感 token: " + strings.Join(crit, ", ")
}
func (InfoLeak) ControlSignature(d model.Diff, base, test model.Exchange) any {
	n := 0
	for _, t := range d.NewTokens {
		if sensitiveTokenRe.MatchString(t) {
			n++
		}
	}
	return [2]any{"sensitive_token", n > 0}
}

// CmdInjection 命令注入：响应必须出现命令执行特征，不能只看长度变化。
type CmdInjection struct{}

func (CmdInjection) Name() string { return "cmd_injection" }
func (CmdInjection) NeedsOOB() bool { return false }

var commandOutputRe = regexp.MustCompile(`(?im)(uid=\d+|gid=\d+|root:x:|/bin/(sh|bash)|windows\\system32)`)

func (CmdInjection) Predicts(d model.Diff, base, sig model.Exchange) (bool, string) {
	if commandOutputRe.MatchString(sig.Resp.Text()) && !commandOutputRe.MatchString(base.Resp.Text()) {
		return true, "响应出现命令执行输出特征"
	}
	return false, "未出现 uid/gid/root/shell 等命令输出特征"
}
func (CmdInjection) ControlSignature(d model.Diff, base, test model.Exchange) any {
	return [2]any{"command_output", commandOutputRe.MatchString(test.Resp.Text())}
}

// LogicFlaw 业务逻辑缺陷：重复提交产生了第二个资源。
//
// 判据是"两次响应的资源 ID 不同"，而不是"响应不一样" ——
// 后者在带时间戳/随机数的页面里遍地都是。
type LogicFlaw struct{}

func (LogicFlaw) Name() string   { return "logic_flaw" }
func (LogicFlaw) NeedsOOB() bool { return false }

func (LogicFlaw) Predicts(d model.Diff, base, sig model.Exchange) (bool, string) {
	if sig.Resp.Status == 0 {
		return false, "第二次调用没有拿到响应"
	}
	if sig.Resp.Status < 200 || sig.Resp.Status >= 300 {
		return false, fmt.Sprintf("第二次调用被拒（状态码 %d），接口是幂等的", sig.Resp.Status)
	}
	// 证据一：重复调用产生了新资源
	if same, diff := logic.SameResource(base.Resp.Body, sig.Resp.Body); !same {
		return true, "重复调用产生了新资源（" + diff + "）"
	}
	// 证据二：服务端接受了非法金额（负值被回显/持久化）
	if logic.HasNegativeAmount(sig.Resp.Body) && !logic.HasNegativeAmount(base.Resp.Body) {
		return true, "服务端接受了非法金额（响应中出现负值）"
	}
	if same, _ := logic.SameResource(base.Resp.Body, sig.Resp.Body); same {
		return false, "两次调用指向同一资源，且没有非法值被接受"
	}
	return false, "未观察到幂等性缺陷或参数篡改"
}

// ControlSignature 对照组是"对同一路径发 GET"。
// 读操作重复两次应该指向同一资源；如果连 GET 都产出不同 ID，说明差异是噪声。
func (LogicFlaw) ControlSignature(d model.Diff, base, test model.Exchange) any {
	same, _ := logic.SameResource(base.Resp.Body, test.Resp.Body)
	return [4]any{"same_resource", same, "neg_amount", logic.HasNegativeAmount(test.Resp.Body)}
}

// SSRF 盲打型：唯一强证据是带外回连。
type SSRF struct{}

func (SSRF) Name() string   { return "ssrf" }
func (SSRF) NeedsOOB() bool { return true }

func (SSRF) Predicts(d model.Diff, base, sig model.Exchange) (bool, string) {
	return true, "SSRF 判定依赖带外回连，正文差异不构成证据"
}
func (SSRF) ControlSignature(d model.Diff, base, test model.Exchange) any {
	return [2]any{"always", false}
}

// SSRFConfusedDeputy 受限 SSRF（混淆代理）：参数只允许指向白名单主机，
// 但路径不受限 —— 于是「本站的图片代理」变成「后端的通用读通道」。
//
// 为什么单独建模型：带外永远不会有回连（请求打的是自己的域名），
// 而正文差异是实打实的（拿回的是后端页面/接口）。用 NeedsOOB 那套只会判 INCONCLUSIVE。
//
// 判据：
//  1. signal 200，且正文命中后端特征（标题、框架标识、后台入口文案）
//  2. benign 换成非白名单 host 时被拒（400/403）—— 证明是白名单而不是「随便抓」
//  3. 可复现
type SSRFConfusedDeputy struct{}

func (SSRFConfusedDeputy) Name() string   { return "ssrf_confused_deputy" }
func (SSRFConfusedDeputy) NeedsOOB() bool { return false }

// backendMarkers 上游「这明显是后端/后台」的特征。全部小写。
var backendMarkers = []string{
	"strapi", "welcome to your", "strapi admin", "wp-json", "wordpress",
	"x-powered-by: express", "__next_data__", "__nuxt", "swagger", "actuator",
	"grafana", "jenkins", "kibana", "admin panel", "后台管理",
}

func (SSRFConfusedDeputy) Predicts(d model.Diff, base, sig model.Exchange) (bool, string) {
	if sig.Resp.Status != 200 {
		return false, fmt.Sprintf("signal 状态码 %d，不是可读内容", sig.Resp.Status)
	}
	body := strings.ToLower(sig.Resp.Text())
	for _, m := range backendMarkers {
		if strings.Contains(body, m) {
			return true, "白名单主机上的任意路径被服务端取回（命中后端特征：" + m + "）"
		}
	}
	// 没有强特征时退一步：内容与本站基线明显不同，且不是错误页
	if base.Resp.Status == 200 && sig.Resp.Size() > 0 && d.Similarity < 0.5 {
		return true, fmt.Sprintf("白名单主机返回了与基线不同的有效内容（相似度 %.2f，%d 字节）",
			d.Similarity, sig.Size())
	}
	return false, "响应既不含后端特征，也与基线同构"
}

// ControlSignature 用「是否命中后端特征」做反证签名：
// signal 命中 → "backend:xxx"；benign（非白名单 host）被拒 → "status:400/403"。
// 两者不同才说明控制的是「取哪台主机」，而不是「任何 URL 都会被拒」。
func (SSRFConfusedDeputy) ControlSignature(d model.Diff, base, test model.Exchange) any {
	if test.Resp.Status != 200 {
		return fmt.Sprintf("status:%d", test.Resp.Status)
	}
	body := strings.ToLower(test.Resp.Text())
	for _, m := range backendMarkers {
		if strings.Contains(body, m) {
			return "backend:" + m
		}
	}
	return fmt.Sprintf("body:%d", test.Resp.Size())
}

// IDOR 水平越权：另一个身份拿到了所有者的资源，且内容与所有者所见一致。
//
// 判定要点（三条缺一不可）：
//  1. 攻击者与所有者拿到同样的状态码（都 200）
//  2. 正文相似度足够高 —— 否则可能只是公共页面或通用错误页
//  3. 攻击者访问"不存在的资源"必须被挡住（由反证对照承担）
//
// 第 2 条是关键：很多系统对无权访问的资源返回 200 + 一个"无权限"提示页，
// 只看状态码会全部误报。
type IDOR struct {
	MinSimilarity float64
}

func (IDOR) Name() string   { return "idor" }
func (IDOR) NeedsOOB() bool { return false }

func (m IDOR) Predicts(d model.Diff, base, sig model.Exchange) (bool, string) {
	if base.Resp.Status != 200 {
		return false, fmt.Sprintf("所有者自己都拿不到资源（状态码 %d），这条路径不适合测越权", base.Resp.Status)
	}
	if d.StatusChanged {
		return false, fmt.Sprintf("状态码不一致（所有者 %d / 攻击者 %d），不存在越权",
			base.Resp.Status, sig.Resp.Status)
	}
	min := m.MinSimilarity
	if min == 0 {
		min = 0.85
	}
	if d.Similarity < min {
		return false, fmt.Sprintf("响应相似度 %.2f < %.2f，攻击者看到的不是同一份数据",
			d.Similarity, min)
	}
	return true, fmt.Sprintf("另一身份以 %d 拿到同一资源（相似度 %.2f，%d 字节）",
		sig.Resp.Status, d.Similarity, sig.Size())
}

// ControlSignature 用状态码做反证签名：
// 攻击者访问"存在的他人资源"应 200，访问"不存在的资源"应 403/404。
// 两者相同说明目标没有权限控制，越权结论不成立。
func (IDOR) ControlSignature(d model.Diff, base, test model.Exchange) any {
	return [2]any{"status", test.Resp.Status}
}

// Registry 漏洞类 → 因果模型。
var Registry = map[string]CausalModel{
	"sqli_boolean":  SqliBoolean{},
	"sqli_error":    SqliError{},
	"xss":           ReflectedXss{},
	"xss_reflect":   ReflectedXss{},
	"open_redirect": OpenRedirect{},
	"info_leak":     InfoLeak{},
	"ssrf":          SSRF{},
	"ssrf_confused_deputy": SSRFConfusedDeputy{},
	"idor":          IDOR{},
	"logic_flaw":    LogicFlaw{},
	"cmd_injection": CmdInjection{},
}

// ModelFor 按假设选出因果模型。
func ModelFor(h model.Hypothesis) CausalModel {
	switch h.VulnClass {
	case "sqli":
		if strings.HasSuffix(h.TestPlan.Profile, "error") {
			return Registry["sqli_error"]
		}
		return Registry["sqli_boolean"]
	case "xss":
		return Registry["xss_reflect"]
	case "open_redirect":
		return Registry["open_redirect"]
	case "info_leak":
		return Registry["info_leak"]
	case "ssrf":
		// 计划里没有带外回连时，带外模型永远确认不了任何东西，
		// 交给「受限 SSRF」模型判：白名单主机 + 任意路径的读通道同样算漏洞。
		p := strings.ToLower(h.TestPlan.Profile)
		if strings.Contains(p, "allow") || strings.Contains(p, "proxy") ||
			strings.Contains(p, "deputy") || !h.TestPlan.OOB {
			return Registry["ssrf_confused_deputy"]
		}
		return Registry["ssrf"]
	case "idor":
		return Registry["idor"]
	case "logic_flaw":
		return Registry["logic_flaw"]
	case "cmd_injection":
		return Registry["cmd_injection"]
	}
	return Registry[h.VulnClass]
}

// ─────────────────────────────────────────── 三重验证器

// OOBClient 带外回连查询接口。
type OOBClient interface {
	Poll(canary string, timeoutSec int) []model.OOBCallback
}

// TripleValidator 三重验证。零交互模式下它是唯一有权把假设升级为 Finding 的组件。
type TripleValidator struct {
	OOB        OOBClient
	Reproduce  int     // 重复次数，默认 2
	MinRatio   float64 // 长度差异阈值，默认 0.15
}

// Judge 对一条假设的取证结果下判定。
func (v TripleValidator) Judge(h model.Hypothesis, b *model.EvidenceBundle) model.Verdict {
	checks := map[string]bool{}
	m := ModelFor(h)
	if m == nil {
		return model.Verdict{Kind: model.VerdictInconclusive,
			Reason: "无 " + h.VulnClass + " 的因果模型，需人工复核", Checks: checks, Bundle: b}
	}

	// 带外类漏洞的判据只有一条：目标有没有回来敲门。
	// 响应差分对它们没有意义 —— SSRF 的 signal 和 benign 往往都是同一个超时。
	oobOnly := m.NeedsOOB() || h.TestPlan.OOB

	// ① 因果差分
	dSig := Compare(b.Baseline, b.Signal)
	b.DiffSignal = &dSig
	why := ""
	if !oobOnly {
		ok, w := m.Predicts(dSig, b.Baseline, b.Signal)
		why = w
		checks["causal"] = ok
		if !ok {
			return model.Verdict{Kind: model.VerdictFail, Reason: "① 因果差分不成立：" + why,
				Checks: checks, Bundle: b}
		}
	}

	// ② 良性对照（反证）—— 市面上 95% 的工具没做这一步
	if !oobOnly && b.Benign != nil {
		dBen := Compare(b.Baseline, *b.Benign)
		b.DiffBenign = &dBen
		sigS := m.ControlSignature(dSig, b.Baseline, b.Signal)
		sigB := m.ControlSignature(dBen, b.Baseline, *b.Benign)
		checks["control"] = !sameSignature(sigS, sigB)
		if !checks["control"] {
			return model.Verdict{Kind: model.VerdictFail,
				Reason: fmt.Sprintf("② 良性对照产生同等证据（%v），判为噪声/抖动", sigS),
				Checks: checks, Bundle: b}
		}
	} else if !oobOnly {
		checks["control"] = false
	}

	// ③ 带外回连
	if h.TestPlan.OOB {
		if v.OOB != nil {
			b.OOBCallbacks = v.OOB.Poll(canaryOf(h), 10)
		}
		checks["oob"] = len(b.OOBCallbacks) > 0
		if !checks["oob"] {
			return model.Verdict{Kind: model.VerdictInconclusive,
				Reason: "③ 差分成立但无带外回连，需人工确认", Checks: checks, Bundle: b}
		}
	} else {
		checks["oob"] = true
	}

	// ④ 可复现性
	rep := v.Reproduce
	if rep == 0 {
		rep = 2
	}
	stable := true
	for i, r := range b.Repeats {
		if i >= rep {
			break
		}
		if !sameSignature(m.ControlSignature(dSig, b.Baseline, b.Signal),
			m.ControlSignature(Compare(b.Baseline, r), b.Baseline, r)) {
			stable = false
			break
		}
	}
	checks["reproducible"] = stable
	if !stable {
		return model.Verdict{Kind: model.VerdictFail,
			Reason: "④ 重复执行结果不稳定，不可复现（目标响应本身在高频抖动）",
			Checks: checks, Bundle: b}
	}

	reason := h.VulnClass + "：" + why
	if oobOnly && len(b.OOBCallbacks) > 0 {
		cb := b.OOBCallbacks[0]
		reason = fmt.Sprintf("%s：目标主动回连 %s（来自 %s）", h.VulnClass, cb.Path, cb.Remote)
	}
	return model.Verdict{Kind: model.VerdictPass, Reason: reason,
		Checks: checks, Bundle: b}
}

func sameSignature(a, b any) bool { return fmt.Sprint(a) == fmt.Sprint(b) }

// canaryOf 回调标记。必须与 hypothesis.Executor 生成的一致，
// 否则 Poll 永远查不到 —— 回连明明发生了，却被判成"没有回连"。
// 规则：假设 ID 去掉 h_ 前缀。
func canaryOf(h model.Hypothesis) string {
	return strings.TrimPrefix(h.ID, "h_")
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
