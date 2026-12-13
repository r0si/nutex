package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"nutex/daemon/internal/engine"
)

func newTestHandler(t *testing.T) (http.Handler, *engine.Engine) {
	t.Helper()
	eng, err := engine.New(engine.Options{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	return Handler(eng), eng
}

func TestHealthAndSecurityHeaders(t *testing.T) {	h, _ := newTestHandler(t)
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", rec.Code)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("want nosniff, got %q", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("want DENY, got %q", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("want no-referrer, got %q", got)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("json: %v", err)
	}
	if ok, _ := body["ok"].(bool); !ok {
		t.Fatalf("expected ok=true, got %v", body)
	}
}

func TestCrossOriginWriteBlocked(t *testing.T) {
	h, _ := newTestHandler(t)

	// 1) GET /api/stop 应被拒绝（仅允许 POST）
	reqGet := httptest.NewRequest(http.MethodGet, "/api/stop", nil)
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/stop want 405, got %d", recGet.Code)
	}

	// 2) 外域 Origin 的 POST 请求应被 CSRF 防护拦截
	reqEvil := httptest.NewRequest(http.MethodPost, "/api/stop", nil)
	reqEvil.Header.Set("Origin", "https://evil.example.com")
	recEvil := httptest.NewRecorder()
	h.ServeHTTP(recEvil, reqEvil)
	if recEvil.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST want 403, got %d", recEvil.Code)
	}

	// 3) 本机回环 Origin 应放行
	reqLocal := httptest.NewRequest(http.MethodPost, "/api/stop", nil)
	reqLocal.Header.Set("Origin", "http://127.0.0.1:8898")
	recLocal := httptest.NewRecorder()
	h.ServeHTTP(recLocal, reqLocal)
	if recLocal.Code != http.StatusOK {
		t.Fatalf("local POST want 200, got %d", recLocal.Code)
	}
}

// 在线报告：没有活动目标时也要返回合法结构，而不是 500/null。
func TestReportShapeWithoutTarget(t *testing.T) {
	h, _ := newTestHandler(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/report", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", rec.Code)
	}
	var body struct {
		ToolVersion string         `json:"tool_version"`
		Phase       string         `json:"phase"`
		Severity    map[string]int `json:"severity"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("json: %v", err)
	}
	if body.ToolVersion == "" {
		t.Error("tool_version 不能为空：报告要能复现是哪版跑出来的")
	}
	if body.Severity == nil {
		t.Error("severity 必须是对象，前端靠它渲染计数块")
	}
}

func TestNormalizeSeverity(t *testing.T) {
	cases := map[string]string{
		"CRITICAL": "critical", "High": "high", " medium ": "medium",
		"LOW": "low", "info": "info", "unknown": "info", "": "info",
	}
	for in, want := range cases {
		if got := normalizeSeverity(in); got != want {
			t.Errorf("normalizeSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}
