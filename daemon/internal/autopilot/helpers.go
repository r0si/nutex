package autopilot

import (
	"fmt"
	"strings"

	"nutex/daemon/internal/hypothesis"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/session"
)

// ─────────────────────────────────────────── 执行 / 验证

// runHypothesis 执行一条假设并取证。初始化与 orchestrator 一致：
// 执行器只认画像 + 真实样本，不自己拼 URL。
func runHypothesis(rq *requester.Requester, h model.Hypothesis,
	c *model.Cluster, roles []session.Ident, oobBase string) (*model.EvidenceBundle, error) {
	// canary 用假设 ID 派生：同一个 canary 只对应一条假设，
	// 回调记录不会被别的假设污染。
	exe := &hypothesis.Executor{
		RQ: rq, Canary: "nutex-canary", Roles: roles,
		OOBBase: oobBase, CanaryID: strings.TrimPrefix(h.ID, "h_"),
	}
	return exe.Run(h, c)
}

// validateHypothesis 完整校验。与 orchestrator 用的是同一套规则。
func validateHypothesis(h model.Hypothesis, known map[string]bool, cap int) error {
	return hypothesis.Validate(h, known, cap)
}

// isUnstableFail FAIL 分两类：
//   - 因果不成立 / 良性对照也被触发  → 真没有，可以排除
//   - 不可复现（响应抖动）          → 说不清，只记账不排除
//
// 这个区分很重要：把抖动当成"没有"会漏掉真漏洞，当成"有"会制造误报。
func isUnstableFail(v model.Verdict) bool {
	return strings.Contains(v.Reason, "不可复现")
}

// ─────────────────────────────────────────── 假设生成（规则模式）

// planRuleBased 规则先验 + 记忆过滤。纯确定性，零 token。
func planRuleBased(clusters []*model.Cluster, mem *Memory,
	roles []session.Ident, max int) []model.Hypothesis {
	raw := hypothesis.PlanRuleBased(clusters, roles, max*3)
	out := make([]model.Hypothesis, 0, len(raw))
	for _, h := range raw {
		if mem != nil && mem.Tried(h.ClusterID, h.VulnClass) {
			continue
		}
		out = append(out, h)
		if len(out) >= max {
			break
		}
	}
	return out
}

// ─────────────────────────────────────────── 卡片 / 参数启发

func toCard(c *model.Cluster) model.ClusterCard {
	return model.ClusterCard{
		ClusterID: c.ID, Method: c.Method, URLTemplate: c.URLTemplate,
		Params: c.Params, Requests: c.RequestCount, StatusCodes: c.StatusCodes,
		LenRange: [2]int{c.LenMin, c.LenMax}, LenVariance: c.LenVariance,
		Sources: c.SourceHints, Score: c.Score, Breakdown: c.Breakdown,
	}
}

func vulnHints(param string) []string { return hypothesis.VulnsForParam(param) }

func hasResourceParam(params []string) bool {
	for _, p := range params {
		if hypothesis.IsResourceParam(p) {
			return true
		}
	}
	return false
}

func dedupe(xs []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// ─────────────────────────────────────────── Finding 生成

// toFinding 把一条 PASS 变成可交付的结论。
//
// 与 orchestrator 的版本保持一致：证据三件套 + 存储行号 + 可重放请求序列。
func toFinding(h model.Hypothesis, v model.Verdict, c *model.Cluster) model.Finding {
	sev, cvss := severityOf(h.VulnClass, h.Confidence)
	f := model.Finding{
		ID:           fmt.Sprintf("f_%s", h.ID[2:]),
		HypothesisID: h.ID,
		ClusterID:    h.ClusterID,
		Title:        h.Claim,
		VulnClass:    h.VulnClass,
		Severity:     sev,
		CVSS:         cvss,
		Confidence:   h.Confidence,
		Param:        h.Slot["param"],
		Triage:       "untriaged",
	}
	if v.Bundle != nil {
		f.Evidence = *v.Bundle
		f.URL = v.Bundle.Signal.Req.URL
		f.ReplayRequest = []model.Request{v.Bundle.Baseline.Req, v.Bundle.Signal.Req}
		if v.Bundle.Benign != nil {
			f.ReplayRequest = append(f.ReplayRequest, v.Bundle.Benign.Req)
		}
		f.EvidenceSeq = map[string]int64{}
		if s := v.Bundle.Baseline.Seq; s > 0 {
			f.EvidenceSeq["baseline"] = s
		}
		if s := v.Bundle.Signal.Seq; s > 0 {
			f.EvidenceSeq["signal"] = s
		}
		if v.Bundle.Benign != nil {
			if s := v.Bundle.Benign.Seq; s > 0 {
				f.EvidenceSeq["benign"] = s
			}
		}
	}
	if c != nil && f.URL == "" {
		f.URL = c.URLTemplate
	}
	return f
}

// severityOf 漏洞类 → 严重性。生产实现应走 CVSS v3.1 向量计算。
func severityOf(vc string, conf float64) (string, float64) {
	table := map[string]struct {
		sev  string
		cvss float64
	}{
		"sqli":            {"critical", 9.1},
		"cmd_injection":   {"critical", 9.8},
		"deserialization": {"critical", 9.8},
		"auth_bypass":     {"critical", 9.1},
		"ssrf":            {"high", 8.2},
		"path_traversal":  {"high", 7.5},
		"ssti":            {"high", 8.8},
		"idor":            {"high", 7.1},
		"xss":             {"medium", 6.1},
		"open_redirect":   {"low", 3.1},
		"info_leak":       {"medium", 5.3},
	}
	t, ok := table[vc]
	if !ok {
		return "medium", 5.0
	}
	cv := t.cvss
	if conf < 0.7 {
		cv *= 0.9
	}
	return t.sev, cv
}
