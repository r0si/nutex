// Package model 定义 NUTEX 引擎的全部核心数据结构。
//
// 设计约束：这里的结构体是**审计与重放的载体**。任何 Finding 都必须能
// 通过 Exchange 序列完整重建，不允许存在只活在内存里的"结论"。
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// RiskLevel 动作风险分级。零交互模式下由 policy 引擎自动裁决，不再弹窗。
type RiskLevel string

const (
	RiskL0 RiskLevel = "L0" // 只读被动探测
	RiskL1 RiskLevel = "L1" // 主动探测（注入 payload，能写日志）
	RiskL2 RiskLevel = "L2" // 状态变更（提交、上传、改数据）
	RiskL3 RiskLevel = "L3" // 高危（RCE 执行、dump、写 shell、横向）
)

// Action 是对外暴露的唯一"动作空间"。LLM 只能在枚举内选择。
type Action string

const (
	ActionDifferential Action = "differential_probe"
	ActionCrossSession Action = "cross_session"
	ActionFlowInvariant Action = "flow_invariant"
	ActionHeaderProbe  Action = "header_probe"
	ActionOOBProbe     Action = "oob_probe"
)

// Request 一次出站请求。URL 只能由执行器从资产图拼装。
type Request struct {
	Method       string            `json:"method"`
	URL          string            `json:"url"`
	Headers      map[string]string `json:"headers,omitempty"`
	Body         []byte            `json:"body,omitempty"`
	SessionID    string            `json:"session_id,omitempty"`
	HypothesisID string            `json:"hypothesis_id,omitempty"`
	Risk         RiskLevel         `json:"risk"`
	// Via 标记流量来源（proxy|playwright|tool:nuclei|requester）。
	// 折叠层用它给簇打分 —— JS 提取的隐藏接口和手工抓包的先验概率完全不同。
	Via string `json:"via,omitempty"`
}

// Clone 返回带独立 Headers map 的副本。
func (r Request) Clone() Request {
	h := make(map[string]string, len(r.Headers))
	for k, v := range r.Headers {
		h[k] = v
	}
	return Request{r.Method, r.URL, h, r.Body, r.SessionID, r.HypothesisID, r.Risk, r.Via}
}

// Response 服务器响应。
type Response struct {
	Status    int               `json:"status"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      []byte            `json:"-"`
	LatencyMs int64             `json:"latency_ms"`
	URL       string            `json:"url"`
	// Bytes 正文字节数。正文本身不序列化（动辄几 MB，前端也不需要），
	// 但大小必须留着 —— 证据链里"响应从 7713B 变成 42B"是最直观的证明，
	// 报告和界面都靠它。
	Bytes int `json:"bytes"`
}

// Header 大小写无关地取头字段。
func (r Response) Header(key string) string {
	if v, ok := r.Headers[strings.ToLower(key)]; ok {
		return v
	}
	return r.Headers[key]
}

// Text 返回正文的字符串形式（用于特征匹配）。
func (r Response) Text() string { return string(r.Body) }

// Size 正文字节数（无正文时退化为记录的大小）。
func (r Response) Size() int {
	if len(r.Body) > 0 {
		return len(r.Body)
	}
	return r.Bytes
}

// Exchange 请求-响应配对，系统的最小事实单元。
type Exchange struct {
	ID   string    `json:"id"`
	// Seq 是它在 Workspace 里的存储行号（从 1 递增）。
	// 报文查看器靠它定位单条流量 —— 正文可能几 MB，列表接口不能带。
	Seq  int64     `json:"seq,omitempty"`
	Req  Request   `json:"request"`
	Resp Response  `json:"response"`
	Via  string    `json:"via"` // crawl|js|brute|flow|proxy|requester
	TS   time.Time `json:"ts"`
}

// Digest 返回响应体指纹，用于幂等与差分。
func (e Exchange) Digest() string {
	sum := sha256.Sum256(e.Resp.Body)
	return hex.EncodeToString(sum[:8])
}

// Size 响应体大小。
func (e Exchange) Size() int { return e.Resp.Size() }

// Cluster 攻击面簇：同一 URL 模板 + 同一参数签名的一类请求。
type Cluster struct {
	ID             string         `json:"id"`
	Method         string         `json:"method"`
	URLTemplate    string         `json:"url_template"`
	Params         []string       `json:"params"`
	Members        []Exchange     `json:"-"`
	Score          float64        `json:"score"`
	Breakdown      map[string]float64 `json:"score_breakdown,omitempty"`
	Status         string         `json:"status"` // new|testing|done|excluded
	SourceHints    []string       `json:"sources,omitempty"`
	StatusCodes    []int          `json:"status_codes,omitempty"`
	LenMin         int            `json:"len_min"`
	LenMax         int            `json:"len_max"`
	LenVariance    float64        `json:"len_variance"`
	RequestCount   int            `json:"requests"`
}

// Card 是喂给 LLM 的最小信息卡 —— 不含任何原始报文。
type ClusterCard struct {
	ClusterID   string   `json:"cluster_id"`
	Method      string   `json:"method"`
	URLTemplate string   `json:"url_template"`
	Params      []string `json:"params"`
	Requests    int      `json:"requests"`
	StatusCodes []int    `json:"status_codes"`
	LenRange    [2]int   `json:"len_range"`
	LenVariance float64  `json:"len_variance"`
	Sources     []string `json:"sources"`
	Score       float64  `json:"score"`
	Breakdown   map[string]float64 `json:"score_breakdown,omitempty"`
}

// TestPlan 执行器认识的动作 + 画像 key。任何自由文本都不在这里。
type TestPlan struct {
	Action       Action    `json:"action"`
	Profile      string    `json:"profile"`
	VariantCount int       `json:"variant_count"`
	OOB          bool      `json:"oob"`
	Risk         RiskLevel `json:"risk"`
}

// Hypothesis LLM 的唯一合法输出。注意：没有 URL / Method 字段。
type Hypothesis struct {
	ID               string         `json:"hypothesis_id"`
	ClusterID        string         `json:"cluster_id"`
	VulnClass        string         `json:"vuln_class"`
	Slot             map[string]string `json:"slot"`
	Claim            string         `json:"claim"`
	Rationale        string         `json:"rationale"`
	TestPlan         TestPlan       `json:"test_plan"`
	ExpectedEvidence string         `json:"expected_evidence"`
	Confidence       float64        `json:"confidence"`
	CostEstimate     map[string]int `json:"cost_estimate,omitempty"`
	Source           string         `json:"source,omitempty"` // rule|llm:model|operator
}

// Diff 两个响应的结构性差异。
type Diff struct {
	StatusChanged bool     `json:"status_changed"`
	LenDeltaRatio float64  `json:"len_delta_ratio"`
	Similarity    float64  `json:"similarity"`
	NewTokens     []string `json:"new_tokens,omitempty"`
}

// Significant 是否构成值得追查的差异。
func (d Diff) Significant(minRatio float64) bool {
	abs := d.LenDeltaRatio
	if abs < 0 {
		abs = -abs
	}
	return abs >= minRatio || (1-d.Similarity) >= 0.05
}

// EvidenceBundle 支撑一条结论的全套证据。
type EvidenceBundle struct {
	Baseline      Exchange   `json:"baseline"`
	Signal        Exchange   `json:"signal"`
	Benign        *Exchange  `json:"benign,omitempty"`
	Repeats       []Exchange `json:"-"`
	OOBCallbacks  []OOBCallback `json:"oob_callbacks,omitempty"`
	DiffSignal    *Diff      `json:"diff_signal,omitempty"`
	DiffBenign    *Diff      `json:"diff_benign,omitempty"`
}

// OOBCallback 带外回连记录。
type OOBCallback struct {
	Protocol string    `json:"protocol"`
	Remote   string    `json:"remote"`
	Path     string    `json:"path"`
	TS       time.Time `json:"ts"`
}

// VerdictKind 判定结果。
type VerdictKind string

const (
	VerdictPass         VerdictKind = "PASS"
	VerdictFail         VerdictKind = "FAIL"
	VerdictInconclusive VerdictKind = "INCONCLUSIVE"
)

// Verdict 三重验证器的输出。
type Verdict struct {
	Kind    VerdictKind     `json:"kind"`
	Reason  string          `json:"reason"`
	Checks  map[string]bool `json:"checks,omitempty"`
	Bundle  *EvidenceBundle `json:"-"`
}

// OK 是否确认。
func (v Verdict) OK() bool { return v.Kind == VerdictPass }

// Finding 确认的漏洞。必须携带可重放证据。
type Finding struct {
	ID            string    `json:"id"`
	HypothesisID  string    `json:"hypothesis_id"`
	ClusterID     string    `json:"cluster_id"`
	Title         string    `json:"title"`
	EvidenceSummary string `json:"evidence_summary,omitempty"`
	VulnClass     string    `json:"vuln_class"`
	Severity      string    `json:"severity"`
	CVSS          float64   `json:"cvss"`
	Confidence    float64   `json:"confidence"`
	URL           string    `json:"url"`
	// Param 触发漏洞的参数名。合并去重靠它 —— 同一接口上的
	// "重复创建"和"price 篡改"是两条独立结论，URL 相同但参数不同。
	Param         string   `json:"param,omitempty"`
	Evidence      EvidenceBundle `json:"evidence"`
	ReplayRequest []Request `json:"replay_request"`
	// EvidenceSeq 三份证据在 Workspace 里的行号（baseline/signal/benign）。
	// 界面靠它实现"点证据 → 直接看报文"，不用再去搜 URL。
	EvidenceSeq map[string]int64 `json:"evidence_seq,omitempty"`
	Triage      string           `json:"triage"` // untriaged|confirmed|false_positive
	TS          time.Time        `json:"ts"`
}

// AuditRecord append-only 审计记录。引擎只能追加，不能修改。
type AuditRecord struct {
	TS         time.Time         `json:"ts"`
	Actor      string            `json:"actor"`
	Action     string            `json:"action"`
	URL        string            `json:"url,omitempty"`
	Method     string            `json:"method,omitempty"`
	Hypothesis string            `json:"hypothesis,omitempty"`
	Risk       RiskLevel         `json:"risk,omitempty"`
	Verdict    string            `json:"verdict,omitempty"`
	Rule       string            `json:"rule,omitempty"`
	Detail     map[string]string `json:"detail,omitempty"`
}
