package tests

import (
	"testing"
	"time"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/store"
)

// TestFindingEvidenceSummaryPersists 验证证据摘要跨重启仍可读。
func TestFindingEvidenceSummaryPersists(t *testing.T) {
	dir := t.TempDir()
	meta := store.Meta{Name: "test", Target: "http://fixture", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	db, err := store.Open(dir, meta)
	if err != nil {
		t.Fatal(err)
	}
	f := model.Finding{
		ID: "finding-evidence-1", HypothesisID: "agent", ClusterID: "c1",
		Title: "测试结论", EvidenceSummary: "匿名请求返回用户邮箱，登录态对照返回相同数据",
		VulnClass: "info_leak", Severity: "medium", CVSS: 5.5, Confidence: 0.8,
		URL: "http://fixture/api/users", Triage: "untriaged", TS: time.Now(),
	}
	if err := db.SaveFinding(f); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	db2, err := store.Open(dir, meta)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	got, err := db2.Findings()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("应读回 1 条，实际 %d", len(got))
	}
	if got[0].EvidenceSummary != f.EvidenceSummary {
		t.Fatalf("证据摘要未跨重启保留: %q", got[0].EvidenceSummary)
	}
}
