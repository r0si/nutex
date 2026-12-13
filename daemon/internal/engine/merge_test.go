package engine

import (
	"testing"

	"nutex/daemon/internal/model"
)

func TestMergeFindingsKeepsDistinctStaticURLs(t *testing.T) {
	// 静态敏感面：没有簇，URL 就是实体。6 个模板各是一条结论，不能被压成 1 条。
	fs := []model.Finding{
		{URL: "https://x/template/a.htm", VulnClass: "info_leak", CVSS: 5.3},
		{URL: "https://x/template/b.htm", VulnClass: "info_leak", CVSS: 5.3},
		{URL: "https://x/data/install.lock", VulnClass: "info_leak", CVSS: 3.1},
	}
	got := mergeFindings(fs, nil)
	if len(got) != 3 {
		t.Fatalf("不同 URL 的静态结论应各保留一条，实际 %d", len(got))
	}
	if got[0].CVSS < got[1].CVSS || got[1].CVSS < got[2].CVSS {
		t.Fatalf("应按 CVSS 降序: %v", []float64{got[0].CVSS, got[1].CVSS, got[2].CVSS})
	}
}

func TestMergeFindingsClusterStillCollapses(t *testing.T) {
	// 有簇的结论保持原语义：同一 cluster|vuln 下带 param 的版本优先，只留一条。
	fs := []model.Finding{
		{ClusterID: "c1", VulnClass: "xss", URL: "https://x/a?id=1", Param: "", CVSS: 5.5},
		{ClusterID: "c1", VulnClass: "xss", URL: "https://x/a?id=2", Param: "id", CVSS: 5.5},
	}
	got := mergeFindings(fs, nil)
	if len(got) != 1 {
		t.Fatalf("同簇同漏洞类应归并成 1 条，实际 %d", len(got))
	}
	if got[0].Param != "id" {
		t.Fatalf("应保留带 param 的版本，实际 param=%q", got[0].Param)
	}
}

func TestMergeFindingsCurrentOverridesHistorical(t *testing.T) {
	hist := []model.Finding{{URL: "https://x/t", VulnClass: "info_leak", CVSS: 3.0, Title: "old"}}
	cur := []model.Finding{{URL: "https://x/t", VulnClass: "info_leak", CVSS: 5.0, Title: "new"}}
	got := mergeFindings(hist, cur)
	if len(got) != 1 {
		t.Fatalf("同 URL 同漏洞类应只留一条，实际 %d", len(got))
	}
	if got[0].CVSS != 5.0 {
		t.Fatalf("本轮结论应覆盖历史: %+v", got[0])
	}
}
