package tests

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/tool"
)

// captureFindings 记录被保存的结论。
type captureFindings struct {
	saved  []model.Finding
	exists map[string]bool
}

func (c *captureFindings) save(f model.Finding) error {
	if c.exists == nil {
		c.exists = map[string]bool{}
	}
	k := f.URL + "|" + f.VulnClass + "|" + f.Param
	if c.exists[k] {
		return errors.New("duplicate")
	}
	c.exists[k] = true
	c.saved = append(c.saved, f)
	return nil
}

func (c *captureFindings) has(url, vc, param string) bool {
	return c.exists[url+"|"+vc+"|"+param]
}

func newReportReg(c *captureFindings) *tool.Registry {
	reg := tool.NewRegistry()
	reg.Add(tool.ReportFinding{
		Save:      c.save,
		Exists:    c.has,
		ClusterOf: func(url string) string { return "c_x" },
	})
	return reg
}

// TestReportFindingSaves 有证据的结论要能落库。
func TestReportFindingSaves(t *testing.T) {
	c := &captureFindings{}
	reg := newReportReg(c)

	out := reg.Call(context.Background(), "report_finding", map[string]any{
		"vuln_class": "idor",
		"url":        "http://t/api/invoice?id=1",
		"title":      "role2 能读到 role1 的发票",
		"evidence":   "role1 与 role2 请求同一 URL 均返回 200，正文相似度 1.00，2780 字节",
		"severity":   "high",
		"param":      "id",
		"seq":        "12,13,14",
	})
	if !out.OK {
		t.Fatalf("提交失败: %s / %s", out.Summary, out.Err)
	}
	t.Logf("%s", out.Summary)
	if len(c.saved) != 1 {
		t.Fatalf("应有 1 条，实际 %d", len(c.saved))
	}
	f := c.saved[0]
	if f.VulnClass != "idor" || f.Severity != "high" {
		t.Errorf("字段不对: %+v", f)
	}
	if f.CVSS != 7.5 {
		t.Errorf("CVSS 应按严重度映射为 7.5，实际 %.1f", f.CVSS)
	}
	if len(f.EvidenceSeq) != 3 || f.EvidenceSeq["baseline"] != 12 || f.EvidenceSeq["benign"] != 14 {
		t.Errorf("证据序号没记对: %v", f.EvidenceSeq)
	}
	if f.ClusterID != "c_x" {
		t.Errorf("没反查簇 ID: %s", f.ClusterID)
	}
	if !strings.Contains(f.EvidenceSummary, "相似度 1.00") {
		t.Errorf("证据摘要未保留: %q", f.EvidenceSummary)
	}
}

// TestReportFindingRejectsEmptyEvidence 空口结论必须拒绝。
func TestReportFindingRejectsEmptyEvidence(t *testing.T) {
	c := &captureFindings{}
	reg := newReportReg(c)
	cases := []map[string]any{
		{"vuln_class": "idor", "url": "http://t/x", "title": "有洞", "evidence": ""},
		{"vuln_class": "idor", "url": "http://t/x", "title": "有洞", "evidence": "有洞"},
	}
	for _, args := range cases {
		out := reg.Call(context.Background(), "report_finding", args)
		if out.OK {
			t.Errorf("证据不足却通过了: %v", args)
		}
		t.Logf("拒绝: %s", out.Summary)
	}
	if len(c.saved) != 0 {
		t.Errorf("不该落库，实际 %d 条", len(c.saved))
	}
}

// TestReportFindingRejectsBadClass 枚举外的漏洞类要拒绝。
func TestReportFindingRejectsBadClass(t *testing.T) {
	c := &captureFindings{}
	reg := newReportReg(c)
	out := reg.Call(context.Background(), "report_finding", map[string]any{
		"vuln_class": "aliens", "url": "http://t/x", "title": "外星漏洞",
		"evidence": "这是足够长的证据描述内容",
	})
	if out.OK {
		t.Error("枚举外漏洞类不该通过")
	}
	if !strings.Contains(out.Err, "枚举") {
		t.Errorf("错误信息不对: %s", out.Err)
	}
}

// TestReportFindingIdempotent 同一 URL + 漏洞类重复提交要幂等。
func TestReportFindingIdempotent(t *testing.T) {
	c := &captureFindings{}
	reg := newReportReg(c)
	args := map[string]any{
		"vuln_class": "sqli", "url": "http://t/p?id=1", "title": "布尔盲注",
		"evidence": "id=1 返回 7712B，id=1 AND 1=2 返回 3410B，benign 与 baseline 一致",
	}
	first := reg.Call(context.Background(), "report_finding", args)
	second := reg.Call(context.Background(), "report_finding", args)

	if !first.OK || !second.OK {
		t.Fatalf("两次都应返回 ok（第二次是幂等跳过）: %s / %s", first.Summary, second.Summary)
	}
	if len(c.saved) != 1 {
		t.Errorf("应只落 1 条，实际 %d", len(c.saved))
	}
	if !strings.Contains(second.Summary, "已存在") {
		t.Errorf("第二次应提示已存在: %s", second.Summary)
	}
	t.Logf("第一次: %s", first.Summary)
	t.Logf("第二次: %s", second.Summary)
}

// TestReportFindingDifferentParams 不同参数的同类问题不能互相吞掉。
func TestReportFindingDifferentParams(t *testing.T) {
	c := &captureFindings{}
	reg := newReportReg(c)
	base := map[string]any{"vuln_class": "logic_flaw", "url": "http://t/order", "title": "业务逻辑问题", "evidence": "参数被接受并产生异常结果"}
	for _, param := range []string{"price", "qty"} {
		args := map[string]any{}
		for k, v := range base { args[k] = v }
		args["param"] = param
		out := reg.Call(context.Background(), "report_finding", args)
		if !out.OK { t.Fatalf("参数 %s 提交失败: %s", param, out.Err) }
	}
	if len(c.saved) != 2 { t.Fatalf("不同参数应保留 2 条，实际 %d", len(c.saved)) }
}

// TestReportFindingDefaultSeverity 不传严重度时默认 medium。
func TestReportFindingDefaultSeverity(t *testing.T) {
	c := &captureFindings{}
	reg := newReportReg(c)
	out := reg.Call(context.Background(), "report_finding", map[string]any{
		"vuln_class": "xss", "url": "http://t/s?q=1", "title": "反射型 XSS",
		"evidence": "payload 以可执行上下文出现在响应 HTML 中，benign 未出现",
	})
	if !out.OK {
		t.Fatalf("失败: %s", out.Summary)
	}
	if c.saved[0].Severity != "medium" {
		t.Errorf("默认严重度应为 medium，实际 %s", c.saved[0].Severity)
	}
	t.Logf("%s", out.Summary)
}

// TestReportFindingNoStore 没配存储时要明确报错。
func TestReportFindingNoStore(t *testing.T) {
	reg := tool.NewRegistry()
	reg.Add(tool.ReportFinding{})
	out := reg.Call(context.Background(), "report_finding", map[string]any{
		"vuln_class": "idor", "url": "http://t/x", "title": "洞",
		"evidence": "这是足够长的证据描述内容",
	})
	if out.OK {
		t.Error("没有存储后端不该成功")
	}
	t.Logf("%s", out.Summary)
}

var _ = fmt.Sprint
