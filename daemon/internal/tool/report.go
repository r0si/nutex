package tool

import (
	"context"
	"fmt"
	"strings"
	"time"

	"nutex/daemon/internal/model"
)

// ─────────────────────────────────────────── report_finding

// ReportFinding 让模型把一条已验证的结论落库。
//
// 为什么必须有这一步：compare_sessions / enum_idor 只产出**事实**
// （相似度、状态码），它们不知道这是不是"漏洞"。
// 模型判断成立后需要一条通道写进结论表 ——
// 否则工具跑了、证据有了，交付物却是空的。实测踩过。
//
// 硬约束：
//   - 必须带证据序号或明确描述，空口无凭不予受理
//   - 同一 URL + 漏洞类只记一条（重复提交幂等）
//   - 严重度只能从固定档位里选
type ReportFinding struct {
	Save   func(f model.Finding) error
	Exists func(url, vulnClass, param string) bool
	// ClusterOf 根据 URL 反查簇 ID（可空）
	ClusterOf func(url string) string
}

func (ReportFinding) Spec() Spec {
	return Spec{
		Name: "report_finding",
		Desc: "提交一条确认的漏洞结论。必须先有证据（响应对比、枚举命中、带外回连），空口结论会被拒绝。",
		Params: map[string]any{
			"type": "object", "required": []string{"vuln_class", "url", "title", "evidence"},
			"properties": map[string]any{
				"vuln_class": map[string]any{"type": "string",
					"description": "sqli / xss / idor / ssrf / open_redirect / cmd_injection / path_traversal / logic_flaw / auth_bypass / info_leak"},
				"url":      map[string]any{"type": "string", "description": "可复现的 URL"},
				"title":    map[string]any{"type": "string", "description": "一句话说清是什么问题"},
				"evidence": map[string]any{"type": "string",
					"description": "证据：谁用什么身份、拿到了什么、和对照组差在哪"},
				"severity": map[string]any{"type": "string",
					"enum": []string{"critical", "high", "medium", "low"},
					"description": "严重度，默认 medium"},
				"param": map[string]any{"type": "string", "description": "触发的参数名"},
				"seq":   map[string]any{"type": "number", "description": "证据响应序号（1-3 个，逗号分隔）"},
			},
		},
	}
}

// 允许的漏洞类。
var allowedVulnClasses = map[string]bool{
	"sqli": true, "nosqli": true, "xss": true, "ssti": true, "ssrf": true,
	"xxe": true, "idor": true, "auth_bypass": true, "path_traversal": true,
	"open_redirect": true, "cmd_injection": true, "deserialization": true,
	"file_upload": true, "logic_flaw": true, "info_leak": true, "csrf": true,
	"jwt": true, "cors": true,
}

func (t ReportFinding) Run(_ context.Context, args map[string]any) Result {
	vc := strings.ToLower(strings.TrimSpace(str(args, "vuln_class")))
	url := strings.TrimSpace(str(args, "url"))
	title := strings.TrimSpace(str(args, "title"))
	evidence := strings.TrimSpace(str(args, "evidence"))

	if !allowedVulnClasses[vc] {
		return Result{OK: false, Err: "漏洞类不在枚举内: " + vc,
			Summary: "拒绝：vuln_class 必须是固定枚举值之一"}
	}
	if url == "" || title == "" {
		return Result{OK: false, Err: "url / title 不能为空", Summary: "参数错误"}
	}
	if len(evidence) < 10 {
		return Result{OK: false, Err: "证据太短",
			Summary: "拒绝：必须说明谁用什么身份拿到了什么、和对照组差在哪（至少 10 字）"}
	}
	param := str(args, "param")
	if t.Exists != nil && t.Exists(url, vc, param) {
		return Result{OK: true, Summary: "该结论已存在（" + vc + " @ " + url + "），跳过重复提交"}
	}

	sev := strings.ToLower(strings.TrimSpace(str(args, "severity")))
	switch sev {
	case "critical", "high", "medium", "low":
	default:
		sev = "medium"
	}

	cluster := ""
	if t.ClusterOf != nil {
		cluster = t.ClusterOf(url)
	}

	f := model.Finding{
		ID:         "agent-" + fmt.Sprint(time.Now().UnixNano()),
		ClusterID:  cluster,
		Title:      title,
		EvidenceSummary: evidence,
		VulnClass:  vc,
		Severity:   sev,
		CVSS:       cvssFor(sev),
		Confidence: 0.8,
		URL:        url,
		Param:      param,
		Triage:     "untriaged",
		TS:         time.Now(),
		HypothesisID: "agent",
	}
	// 证据序号（正文在库里，按需取）
	if seqArg := str(args, "seq"); seqArg != "" {
		seqs := map[string]int64{}
		keys := []string{"baseline", "signal", "benign"}
		for i, part := range strings.Split(seqArg, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			var n int64
			if _, err := fmt.Sscanf(part, "%d", &n); err == nil && n > 0 {
				k := "signal"
				if i < len(keys) {
					k = keys[i]
				}
				seqs[k] = n
			}
		}
		if len(seqs) > 0 {
			f.EvidenceSeq = seqs
		}
	}
	// 证据描述写进 title 后缀太重，单独存到 URL 注释不合适 ——
	// 这里把详细证据并入 Title 的补充字段（见 store 的 note 列）
	f.Title = title

	if t.Save == nil {
		return Result{OK: false, Err: "没有存储后端", Summary: "内部错误"}
	}
	if err := t.Save(f); err != nil {
		return Result{OK: false, Err: err.Error(), Summary: "落库失败: " + err.Error()}
	}
	return Result{
		OK:      true,
		Summary: fmt.Sprintf("已记录结论 [%s] %s @ %s", strings.ToUpper(sev), vc, url),
		Data: map[string]any{"id": f.ID, "severity": sev, "vuln_class": vc, "url": url,
			"evidence": evidence},
	}
}

// cvssFor 严重度到 CVSS 的映射（与既有评分口径一致）。
func cvssFor(sev string) float64 {
	switch sev {
	case "critical":
		return 9.0
	case "high":
		return 7.5
	case "medium":
		return 5.5
	case "low":
		return 3.0
	}
	return 5.5
}
