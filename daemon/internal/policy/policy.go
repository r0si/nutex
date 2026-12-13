// Package policy 是零交互模式下的"人工审批"替代品。
//
// 关键判断：用户要求"不需要多次交互"，那就不能靠弹窗做护栏。
// 把人的判断**前移成策略文件**，开局写一次，之后全程无人值守：
//
//	L0 只读     → 自动放行
//	L1 主动探测 → 自动放行（限速 + 单簇请求上限）
//	L2 状态变更 → 默认拒绝，只有 policy 显式列白名单才放行
//	L3 高危     → 硬编码永久拒绝，policy 也开不了（RCE/dump/写 shell/横向）
//
// 这样"无人值守"和"不会把客户生产环境搞挂"可以同时成立。
package policy

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"nutex/daemon/internal/model"
)

// Decision 一次动作裁决。
type Decision struct {
	Allow  bool
	Reason string
	Rule   string
}

// Policy 项目级策略。语义上等于一次签好的授权书的可执行版本。
type Policy struct {
	Name            string   `json:"name"`
	MaxRisk         string   `json:"max_risk"`          // L0|L1|L2（L3 永远不在这里）
	AllowStateChange bool    `json:"allow_state_change"` // 显式开启 L2
	L2AllowPaths    []string `json:"l2_allow_paths"`    // L2 只对白名单路径生效
	ForbiddenPaths  []string `json:"forbidden_paths"`   // 敏感路径黑名单（正则）
	ForbiddenHosts  []string `json:"forbidden_hosts"`
	MaxRPS          float64  `json:"max_rps"`
	MaxRequests     int      `json:"max_requests"`
	MaxSeconds      int      `json:"max_seconds"`
	PerHypothesisCap int     `json:"per_hypothesis_cap"`
	AllowedVulnClasses []string `json:"allowed_vuln_classes,omitempty"`
}

// Default 一份保守但可直接跑的默认策略。
func Default() Policy {
	return Policy{
		Name:             "default-conservative",
		MaxRisk:          "L1",
		AllowStateChange: false,
		L2AllowPaths:     nil,
		ForbiddenPaths: []string{
			`(?i)/(logout|signout|delete|remove|destroy|drop|unsubscribe)(/|$|\?)`,
			`(?i)/(pay|payment|checkout|refund|transfer|withdraw)(/|$|\?)`,
			`(?i)/(admin/shutdown|system/reboot|__debug|actuator/shutdown)`,
			`(?i)/(password|passwd|reset-password)(/|$|\?)`,
		},
		MaxRPS:           8,
		MaxRequests:      20000,
		MaxSeconds:       3600,
		PerHypothesisCap: 20,
	}
}

// Engine 策略执行引擎。
type Engine struct {
	p         Policy
	forbidden []*regexp.Regexp
	mu        sync.Mutex
	used      int
	t0        time.Time
	denials   []string
}

// New 编译策略。
func New(p Policy) (*Engine, error) {
	if p.MaxRisk == "" {
		p.MaxRisk = "L1"
	}
	if p.MaxRisk == "L3" {
		return nil, fmt.Errorf("policy: MaxRisk=L3 不允许（高危动作在引擎层永久禁用）")
	}
	if p.MaxRPS <= 0 {
		p.MaxRPS = 8
	}
	if p.MaxRequests <= 0 {
		p.MaxRequests = 20000
	}
	if p.PerHypothesisCap <= 0 {
		p.PerHypothesisCap = 20
	}
	e := &Engine{p: p, t0: time.Now()}
	for _, pat := range p.ForbiddenPaths {
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("policy: 非法正则 %q: %w", pat, err)
		}
		e.forbidden = append(e.forbidden, re)
	}
	return e, nil
}

// Policy 返回生效策略。
func (e *Engine) Policy() Policy { return e.p }

// isReadOnlyMethod 只读方法。
func isReadOnlyMethod(m string) bool {
	switch strings.ToUpper(m) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// stateChangePathRe 用 GET 也会改状态的路径（登出、删除、退订…）。
var stateChangePathRe = regexp.MustCompile(`(?i)/(logout|signout|delete|remove|destroy|drop|unsubscribe|revoke)(/|$)`)

// hasStateChangePath 即使是只读方法，这些路径也要按黑名单处理。
func hasStateChangePath(p string) bool { return stateChangePathRe.MatchString(p) }

// Decide 裁决一次请求是否可以发出。这是数据平面的最后一道闸门。
func (e *Engine) Decide(req model.Request) Decision {
	// ── 硬规则 1：L3 永久禁止，无论策略怎么写
	if req.Risk == model.RiskL3 {
		return e.deny(req, "L3_hard_denied",
			"L3 高危动作（RCE/dump/写 shell/横向）在引擎层永久禁用，不受策略配置影响")
	}

	// ── 硬规则 2：敏感路径黑名单
	//
	// 两个收窄（实测误杀换来的）：
	//  1. 只匹配 path。以前把 Path+"?"+RawQuery 一起匹配，
	//     于是 `/api/image?path=../../etc/passwd`、`?url=.../reset-password`
	//     这类「查询串里带关键字」的只读探测全被拒 —— 这是误杀，不是防护。
	//  2. 只读 GET/HEAD 放行，除非路径本身就是状态变更语义（/logout、/delete…）。
	//     读一次页面不会删数据；把只读探测和写操作混在一张黑名单里，
	//     结果是要么拦不住写、要么连看都看不了。
	u, err := url.Parse(req.URL)
	if err != nil {
		return e.deny(req, "malformed_url", "URL 解析失败")
	}
	if !isReadOnlyMethod(req.Method) || hasStateChangePath(u.Path) {
		for i, re := range e.forbidden {
			if re.MatchString(u.Path) {
				return e.deny(req, "forbidden_path",
					fmt.Sprintf("路径命中敏感黑名单 [%s]", e.p.ForbiddenPaths[i]))
			}
		}
	}

	// ── 硬规则 3：风险等级上限
	switch req.Risk {
	case model.RiskL2:
		if !e.p.AllowStateChange {
			return e.deny(req, "L2_disabled",
				"状态变更动作未在策略中开启（allow_state_change=false）")
		}
		if !pathAllowed(u.Path, e.p.L2AllowPaths) {
			return e.deny(req, "L2_path_not_whitelisted",
				"L2 动作只允许作用于白名单路径: "+strings.Join(e.p.L2AllowPaths, ", "))
		}
		if e.p.MaxRisk != "L2" {
			return e.deny(req, "L2_above_max_risk", "策略 MaxRisk="+e.p.MaxRisk+"，不允许 L2")
		}
	}

	// ── 预算
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.used >= e.p.MaxRequests {
		return Decision{false, fmt.Sprintf("请求预算耗尽 (%d)", e.p.MaxRequests), "budget_requests"}
	}
	if e.p.MaxSeconds > 0 && time.Since(e.t0) > time.Duration(e.p.MaxSeconds)*time.Second {
		return Decision{false, "时间预算耗尽", "budget_time"}
	}
	e.used++
	return Decision{true, "ok", "allow"}
}

// CheckHypothesis 假设级预算校验（防 prompt injection 放大）。
func (e *Engine) CheckHypothesis(h model.Hypothesis) Decision {
	n := h.CostEstimate["requests"]
	if n == 0 {
		n = h.TestPlan.VariantCount * 2
	}
	if n > e.p.PerHypothesisCap {
		return Decision{false,
			fmt.Sprintf("假设申报 %d 个请求 > 单假设上限 %d", n, e.p.PerHypothesisCap),
			"hypothesis_cost_cap"}
	}
	if len(e.p.AllowedVulnClasses) > 0 && !contains(e.p.AllowedVulnClasses, h.VulnClass) {
		return Decision{false, "漏洞类 " + h.VulnClass + " 不在允许清单内", "vuln_class_filter"}
	}
	return Decision{true, "ok", "allow"}
}

// Stats 预算使用情况。
func (e *Engine) Stats() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	return map[string]any{
		"used":      e.used,
		"max":       e.p.MaxRequests,
		"remaining": maxInt(0, e.p.MaxRequests-e.used),
		"denials":   len(e.denials),
		"elapsed_s": int(time.Since(e.t0).Seconds()),
		"policy":    e.p.Name,
	}
}

func (e *Engine) deny(req model.Request, rule, reason string) Decision {
	e.mu.Lock()
	e.denials = append(e.denials, rule+": "+req.URL)
	e.mu.Unlock()
	return Decision{false, reason, rule}
}

func pathAllowed(p string, whitelist []string) bool {
	if len(whitelist) == 0 {
		return false
	}
	for _, w := range whitelist {
		if strings.HasPrefix(p, w) {
			return true
		}
	}
	return false
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
