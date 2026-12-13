// Package oob 是本地带外回调服务器（interactsh 的极简版）。
//
// 为什么需要它：SSRF、盲注、无回显命令注入这类漏洞**在响应里看不到任何证据**。
// 唯一的强证明是"目标主动来敲我的门"。没有这一层，验证器只能标 INCONCLUSIVE，
// 全靠人去看 —— 那就谈不上自主。
//
// 设计取舍：
//   - 只做 HTTP 回调，不做 DNS。DNS 需要公网权威域，本地靶场和内网评估用不上；
//     HTTP 回调对 SSRF（服务端请求外部 URL）已经足够。
//   - canary 走路径第一段，一个 canary 对应一条假设。目标把 URL 原样请求过来就命中。
//   - 回调记录只留最近 500 条，桌面场景不需要持久化。
package oob

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"nutex/daemon/internal/model"
)

// maxRecords 每个 canary 最多留多少条（防被刷爆）。
const maxRecords = 500

// Server 回调服务器。
type Server struct {
	mu        sync.Mutex
	records   map[string][]model.OOBCallback
	addr      string
	srv       *http.Server
	ln        net.Listener
	hitTotal  int
}

// New 构造。
func New() *Server {
	return &Server{records: map[string][]model.OOBCallback{}}
}

// Start 监听。addr 传 "127.0.0.1:0" 让内核分配端口。
func (s *Server) Start(addr string) (string, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", fmt.Errorf("oob: 监听失败: %w", err)
	}
	s.ln = ln
	s.addr = ln.Addr().String()

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handle)
	s.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = s.srv.Serve(ln) }()
	return s.addr, nil
}

// Addr 实际监听地址。
func (s *Server) Addr() string { return s.addr }

// BaseURL 回调根地址，例如 http://127.0.0.1:45321。
func (s *Server) BaseURL() string {
	if s.addr == "" {
		return ""
	}
	return "http://" + s.addr
}

// URLFor 给某个 canary 生成回调地址。
func (s *Server) URLFor(canary string) string {
	if s.addr == "" {
		return ""
	}
	return "http://" + s.addr + "/" + canary
}

// Stop 关闭。
func (s *Server) Stop() error {
	if s.srv != nil {
		return s.srv.Close()
	}
	return nil
}

// HitCount 收到的回调总数（统计用）。
func (s *Server) HitCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hitTotal
}

// handle 记录一切进来的请求。
func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	canary := strings.TrimPrefix(r.URL.Path, "/")
	if i := strings.IndexByte(canary, '/'); i > 0 {
		canary = canary[:i]
	}
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	// 回一个无害的 200，避免目标因为异常而中止后续逻辑
	defer func() { _, _ = io.Copy(io.Discard, r.Body); _ = r.Body.Close() }()

	if canary == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	rec := model.OOBCallback{
		Protocol: "http", Remote: remote, Path: r.URL.Path,
		TS: time.Now(),
	}
	s.mu.Lock()
	s.records[canary] = append(s.records[canary], rec)
	if len(s.records[canary]) > maxRecords {
		s.records[canary] = s.records[canary][len(s.records[canary])-maxRecords:]
	}
	s.hitTotal++
	s.mu.Unlock()

	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

// Poll 等某个 canary 的回调。最多等 timeoutSec 秒，期间有就立刻返回。
func (s *Server) Poll(canary string, timeoutSec int) []model.OOBCallback {
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	deadline := time.Now().Add(time.Duration(timeoutSec) * time.Second)
	for {
		s.mu.Lock()
		recs := append([]model.OOBCallback(nil), s.records[canary]...)
		s.mu.Unlock()
		if len(recs) > 0 {
			return recs
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// Snapshot 全部回调（界面展示用）。
func (s *Server) Snapshot() map[string][]model.OOBCallback {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string][]model.OOBCallback, len(s.records))
	for k, v := range s.records {
		out[k] = append([]model.OOBCallback(nil), v...)
	}
	return out
}

// Clear 清空某条 canary 的记录（重试前调用，避免旧命中污染新证据）。
func (s *Server) Clear(canary string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, canary)
}
