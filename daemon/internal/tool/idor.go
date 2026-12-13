package tool

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/requester"
)

// ─────────────────────────────────────────── list_sessions

// ListSessions 让模型知道当前手里有哪些身份。
//
// 越权测试的前提是"至少两个不同权限的身份"，模型必须先看清楚有谁、
// 才有资格决定拿谁和谁比。
type ListSessions struct {
	Known func() []SessionInfo
}

// SessionInfo 一个已知身份的公开信息（不含凭据原文）。
type SessionInfo struct {
	Role    string   `json:"role"`
	Headers []string `json:"headers"`
	Source  string   `json:"source,omitempty"` // operator / login
}

func (ListSessions) Spec() Spec {
	return Spec{
		Name: "list_sessions",
		Desc: "列出当前已注册的登录身份。要做越权对比，至少需要两个身份。",
		Params: map[string]any{"type": "object", "properties": map[string]any{}},
	}
}

func (t ListSessions) Run(_ context.Context, _ map[string]any) Result {
	var all []SessionInfo
	if t.Known != nil {
		all = t.Known()
	}
	if len(all) == 0 {
		return Result{
			OK: true, Summary: "当前没有已注册身份（所有请求都是未登录态）",
			Data: map[string]any{"sessions": []SessionInfo{}, "count": 0,
				"hint": "用 login 登录，或请操作员在对话里粘贴 cookie/token 注入"},
		}
	}
	roles := make([]string, 0, len(all))
	for _, s := range all {
		roles = append(roles, s.Role)
	}
	return Result{
		OK:      true,
		Summary: fmt.Sprintf("已注册 %d 个身份：%s", len(all), strings.Join(roles, ", ")),
		Data:    map[string]any{"sessions": all, "count": len(all)},
	}
}

// ─────────────────────────────────────────── compare_sessions

// CompareSessions 用两个身份请求同一个 URL，把差异摆出来。
//
// 这是水平越权（IDOR）的核心判据：
//   - 用 A（资源所有者）请求 → 期望 200 + 真实数据
//   - 用 B（另一个用户）请求同一 URL → 若也 200 且内容一致，说明没有归属校验
//
// 工具只给事实（状态码、长度、相似度），"是不是越权"由模型判断、
// 由验证器复核。不要在这里下结论。
type CompareSessions struct {
	RQ     *requester.Requester
	Clamps func(url string) (string, bool)
}

func (CompareSessions) Spec() Spec {
	return Spec{
		Name: "compare_sessions",
		Desc: "用两个身份请求同一个 URL 并对比响应。用于判断水平越权：B 能拿到 A 的资源即为越权。",
		Params: map[string]any{
			"type": "object", "required": []string{"url", "role_a", "role_b"},
			"properties": map[string]any{
				"url":    map[string]any{"type": "string", "description": "要对比的 URL（相对或绝对）"},
				"role_a": map[string]any{"type": "string", "description": "资源所有者身份名"},
				"role_b": map[string]any{"type": "string", "description": "另一个身份名"},
			},
		},
	}
}

func (t CompareSessions) Run(_ context.Context, args map[string]any) Result {
	raw := str(args, "url")
	roleA, roleB := str(args, "role_a"), str(args, "role_b")
	if raw == "" || roleA == "" || roleB == "" {
		return Result{OK: false, Err: "url / role_a / role_b 都必填", Summary: "参数错误"}
	}
	if roleA == roleB {
		return Result{OK: false, Err: "两个身份不能相同", Summary: "参数错误：自己跟自己比没有意义"}
	}
	// 角色名不同不代表人不同：Discuz 的同一个号在不同会话里只差一个 sid。
	// 同一份凭证做对照只会得到相似度 1.00 的假越权，这里直接拒绝。
	if t.RQ != nil {
		if _, ok := t.RQ.Session(roleA); !ok {
			return Result{OK: false, Err: "身份未注册: " + roleA, Summary: "参数错误：先用 list_sessions 看有哪些身份"}
		}
		if _, ok := t.RQ.Session(roleB); !ok {
			return Result{OK: false, Err: "身份未注册: " + roleB, Summary: "参数错误：先用 list_sessions 看有哪些身份"}
		}
		idA, idB := t.RQ.SessionIdentity(roleA), t.RQ.SessionIdentity(roleB)
		if idA != "" && idA == idB {
			return Result{OK: false, Err: "两个角色是同一份凭证（同一个用户）",
				Summary: "拒绝：" + roleA + " 与 " + roleB + " 的认证 Cookie 相同，不能做越权对照"}
		}
	}
	url := raw
	if t.Clamps != nil {
		u, ok := t.Clamps(url)
		if !ok {
			return Result{OK: false, Err: "URL 不在当前目标范围内", Summary: "拒绝：越界"}
		}
		url = u
	}
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return Result{OK: false, Err: "URL 不是绝对地址: " + url, Summary: "参数错误：需要完整 URL"}
	}

	send := func(role string) (model.Exchange, error) {
		return t.RQ.Send(model.Request{
			Method: "GET", URL: url, SessionID: role,
			HypothesisID: "agent-idor", Risk: model.RiskL1, Via: "agent",
		})
	}

	exA, errA := send(roleA)
	if errA != nil {
		return Result{OK: false, Err: errA.Error(), Summary: "身份 A 请求失败: " + errA.Error()}
	}
	exB, errB := send(roleB)
	if errB != nil {
		return Result{OK: false, Err: errB.Error(), Summary: "身份 B 请求失败: " + errB.Error()}
	}

	bodyA, bodyB := exA.Resp.Text(), exB.Resp.Text()
	sim := similarity(bodyA, bodyB)

	// 判据提示：只描述事实，不下结论
	var hints []string
	suggest := false
	sameStatus := exA.Resp.Status == exB.Resp.Status
	switch {
	case exA.Resp.Status == 200 && exB.Resp.Status == 200 && sim >= 0.85:
		hints = append(hints, "两者同状态码且正文高度相似 —— 疑似缺少资源归属校验（水平越权）")
		hints = append(hints, "→ 确认成立后调用 report_finding 提交，vuln_class=idor")
		suggest = true
	case exA.Resp.Status == 200 && exB.Resp.Status < 300 && sim >= 0.5:
		hints = append(hints, "B 也拿到了内容，但相似度中等 —— 可能是通用页面或部分数据，需要换一个更具体的资源 ID 再比")
	case exB.Resp.Status == 401 || exB.Resp.Status == 403:
		hints = append(hints, "B 被拒绝 —— 该端点有权限控制")
	case !sameStatus:
		hints = append(hints, fmt.Sprintf("状态码不同（%d vs %d）—— 权限控制在状态码层面生效",
			exA.Resp.Status, exB.Resp.Status))
	}

	return Result{
		OK: true,
		Summary: fmt.Sprintf("%s | A(%s)=%d/%dB  B(%s)=%d/%dB  相似度=%.2f%s",
			url, roleA, exA.Resp.Status, exA.Size(), roleB, exB.Resp.Status, exB.Size(), sim,
			func() string { if suggest { return "  ← 疑似越权，建议 report_finding" }; return "" }()),
		Data: map[string]any{
			"url": url,
			"a":   map[string]any{"role": roleA, "status": exA.Resp.Status, "bytes": exA.Size()},
			"b":   map[string]any{"role": roleB, "status": exB.Resp.Status, "bytes": exB.Size()},
			"similarity":    sim,
			"same_status":   sameStatus,
			"a_snippet":     snippet(bodyA, 400),
			"b_snippet":     snippet(bodyB, 400),
			"judgement_hint": hints,
			"suggest_report": suggest,
			"suggest_vuln_class": func() string { if suggest { return "idor" }; return "" }(),
		},
	}
}

// similarity 粗略相似度：长度接近程度 × 前缀重合度。
//
// 不做编辑距离 —— 响应可能几十 KB，逐字符比对太慢，
// 而且越权判定关心的是"是不是同一份数据"，长度 + 前缀足够区分。
func similarity(a, b string) float64 {
	if a == b {
		return 1
	}
	if a == "" || b == "" {
		return 0
	}
	la, lb := len(a), len(b)
	lenRatio := float64(minInt(la, lb)) / float64(maxInt(la, lb))

	// 取前 600 字节比对相同位置字符的比例
	n := minInt(minInt(la, lb), 600)
	same := 0
	for i := 0; i < n; i++ {
		if a[i] == b[i] {
			same++
		}
	}
	prefix := float64(same) / float64(n)

	return lenRatio*0.5 + prefix*0.5
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// SortedRoles 给界面用：把身份名排序，保证显示顺序稳定。
func SortedRoles(roles []string) []string {
	out := append([]string(nil), roles...)
	sort.Strings(out)
	return out
}
