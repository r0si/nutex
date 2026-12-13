package tool

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"nutex/daemon/internal/exttool"
)

// ExternalTools 列出本机可用的外部工具。
//
// 为什么要这个工具：引擎内置的能力是"差分验证"，不是"全量指纹库"。
// whatweb 有几千条指纹、sqlmap 有成熟的注入探测，重复实现它们没有意义；
// 把它们接进来，让模型决定"什么时候该叫外援"，比在引擎里堆规则更划算。
type ExternalTools struct{}

func (ExternalTools) Spec() Spec {
	return Spec{
		Name: "external_tools",
		Desc: "列出本机可调用的外部工具（whatweb/whatwaf/nmap/sqlmap/nuclei）及是否已安装。",
		Params: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
	}
}

func (ExternalTools) Run(_ context.Context, _ map[string]any) Result {
	list := exttool.Discover()
	rows := make([]map[string]any, 0, len(list))
	avail := 0
	for _, t := range list {
		rows = append(rows, map[string]any{
			"name": t.Def.Name, "kind": t.Def.Kind, "available": t.Available,
			"desc": t.Def.Desc, "missing_hint": t.Missing,
		})
		if t.Available {
			avail++
		}
	}
	msg := fmt.Sprintf("%d 个外部工具，%d 个可用", len(list), avail)
	if avail == 0 {
		msg += "（都没装 —— 用 external_run 前先按 missing_hint 安装）"
	}
	return Result{OK: true, Summary: msg, Data: map[string]any{"tools": rows, "available": avail}}
}

// ExternalRun 调一个外部工具。参数只有 url / param，命令由模板生成。
type ExternalRun struct {
	Base  string
	Clamp func(url string) (string, bool)
	Ports []string
}

func (ExternalRun) Spec() Spec {
	return Spec{
		Name: "external_run",
		Desc: "调用外部工具。可用 tool=whatweb/whatwaf/nmap/sqlmap/nuclei；" +
			"url 默认当前目标；sqlmap 必须给 param（URL 查询串里真实存在的参数名）。" +
			"目标必须在授权范围内，命令参数由固定模板生成，不能自定义。",
		Params: map[string]any{
			"type":     "object",
			"required": []string{"tool"},
			"properties": map[string]any{
				"tool":  map[string]any{"type": "string", "enum": []string{"whatweb", "whatwaf", "nmap", "sqlmap", "nuclei"}},
				"url":   map[string]any{"type": "string", "description": "目标 URL，默认用当前目标根"},
				"param": map[string]any{"type": "string", "description": "仅 sqlmap：要检测的参数名（必须出现在 URL 查询串里）"},
			},
		},
	}
}

func (t ExternalRun) Run(ctx context.Context, args map[string]any) Result {
	name := strings.ToLower(strings.TrimSpace(str(args, "tool")))
	if name == "" {
		return Result{OK: false, Err: "缺少 tool", Summary: "参数错误"}
	}
	target := strings.TrimSpace(str(args, "url"))
	if target == "" {
		target = t.Base
	}
	if t.Clamp != nil {
		u, ok := t.Clamp(target)
		if !ok {
			return Result{OK: false, Err: "URL 不在当前目标范围内", Summary: "拒绝：越界"}
		}
		target = u
	}

	tool, ok := exttool.Find(name)
	if !ok {
		return Result{OK: false, Err: "未知工具 " + name, Summary: "参数错误"}
	}
	if !tool.Available {
		return Result{OK: false, Err: "工具未安装", Summary: name + " 未安装：" + tool.Def.Hint,
			Data: map[string]any{"install": tool.Def.Hint}}
	}

	baseHost := ""
	if u, err := url.Parse(t.Base); err == nil {
		baseHost = u.Hostname()
	}
	scope := exttool.Scope{Host: baseHost, Ports: t.Ports}
	if scope.Host == "" {
		if u, err := url.Parse(target); err == nil {
			scope.Host = u.Hostname()
		}
	}
	if len(scope.Ports) == 0 {
		scope.Ports = defaultPorts(t.Base, target)
	}

	res, err := tool.Run(ctx, exttool.Params{URL: target, Param: strings.TrimSpace(str(args, "param"))}, scope)
	if err != nil && res.Output == "" {
		return Result{OK: false, Err: err.Error(), Summary: name + " 执行失败：" + err.Error()}
	}
	summary := fmt.Sprintf("%s 完成（exit=%d，%dms）", name, res.ExitCode, res.DurationMs)
	if res.Summary != nil {
		if v, ok := res.Summary["vulnerable"]; ok {
			summary += fmt.Sprintf("，vulnerable=%v", v)
		}
	}
	if res.Truncated {
		summary += "，输出已截断"
	}
	out := res.Output
	if len(out) > 6000 {
		out = out[:6000] + "…"
	}
	data := map[string]any{
		"tool": res.Tool, "command": res.Command, "exit_code": res.ExitCode,
		"summary": res.Summary, "output": out, "truncated": res.Truncated,
		"ms": res.DurationMs,
	}
	// 记一份给资产页（AI 跑过的工具结果，页面只展示、不触发）
	if err == nil {
		record := map[string]any{
			"tool": res.Tool, "command": res.Command, "ms": res.DurationMs,
			"summary": res.Summary, "plugins": res.Summary["plugins"],
			"cms": res.Summary["cms"], "components": res.Summary["components"],
			"output": out,
		}
		exttool.RecordLast(target, name, record)
	}
	return Result{
		OK:      err == nil,
		Summary: summary,
		Err:     errString(err),
		Data:    data,
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func defaultPorts(base, target string) []string {
	seen := map[string]bool{}
	for _, raw := range []string{base, target} {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		p := u.Port()
		if p == "" {
			switch u.Scheme {
			case "https":
				p = "443"
			case "http":
				p = "80"
			}
		}
		if p != "" {
			seen[p] = true
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	return out
}
