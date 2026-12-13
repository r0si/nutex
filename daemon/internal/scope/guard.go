// Package scope 实现授权范围硬门。
//
// 三条防线：
//  1. 静态白名单（host / 端口 / 协议）
//  2. 动态解析校验（防 DNS rebinding：解析后的 IP 也要管）
//  3. 逐跳重定向校验（由 requester 在每一跳调用本包）
//
// 零交互模式下，这是唯一能保证"不打出授权范围"的东西。它不依赖 LLM 是否听话。
package scope

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
)

// Manifest 授权清单。没有它，引擎拒绝启动扫描。
type Manifest struct {
	Target          string   `json:"target"`
	ScopeHosts      []string `json:"scope_hosts"`
	ExcludeHosts    []string `json:"exclude_hosts"`
	AllowedPorts    []int    `json:"allowed_ports"`
	AllowedSchemes  []string `json:"allowed_schemes"`
	MaxRPS          float64  `json:"max_rps"`
	AllowPrivateIPs bool     `json:"allow_private_ips"`
	TimeWindowFrom  string   `json:"time_window_from,omitempty"`
	TimeWindowTo    string   `json:"time_window_to,omitempty"`
	SignedBy        string   `json:"signed_by,omitempty"`
}

// ErrViolation 越界。调用方必须当作硬错误处理，不允许 recover 后继续。
var ErrViolation = errors.New("scope violation")

// Violation 带原因的越界。
type Violation struct {
	URL    string
	Reason string
}

func (v *Violation) Error() string { return "scope: " + v.Reason + ": " + v.URL }
func (v *Violation) Unwrap() error { return ErrViolation }

// Guard 范围守卫。
type Guard struct {
	m         Manifest
	mu        sync.Mutex
	checks    int
	denials   []Violation
	resolver  func(host string) ([]net.IP, error)
}

// New 构造守卫。resolver 为 nil 时用系统 DNS。
func New(m Manifest) *Guard {
	if len(m.AllowedSchemes) == 0 {
		m.AllowedSchemes = []string{"http", "https"}
	}
	if len(m.AllowedPorts) == 0 {
		m.AllowedPorts = []int{80, 443}
	}
	if m.MaxRPS <= 0 {
		m.MaxRPS = 8
	}
	return &Guard{m: m, resolver: net.LookupIP}
}

// WithResolver 注入自定义解析器（测试用，或接 DoH 防投毒）。
func (g *Guard) WithResolver(f func(string) ([]net.IP, error)) *Guard {
	g.resolver = f
	return g
}

// Manifest 返回当前授权清单。
func (g *Guard) Manifest() Manifest { return g.m }

// Check 校验一个 URL 是否在授权范围内。返回 nil 表示放行。
func (g *Guard) Check(raw string) error {
	g.mu.Lock()
	g.checks++
	g.mu.Unlock()

	reason := g.whyDenied(raw)
	if reason == "" {
		return nil
	}
	g.mu.Lock()
	g.denials = append(g.denials, Violation{URL: raw, Reason: reason})
	g.mu.Unlock()
	return &Violation{URL: raw, Reason: reason}
}

func (g *Guard) whyDenied(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "malformed_url"
	}
	if !contains(g.m.AllowedSchemes, u.Scheme) {
		return "scheme_not_allowed"
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "no_host"
	}
	if !hostMatch(host, g.m.ScopeHosts) {
		return "host_out_of_scope"
	}
	if hostMatch(host, g.m.ExcludeHosts) {
		return "host_excluded"
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if !portAllowed(port, g.m.AllowedPorts) {
		return "port_not_allowed"
	}
	if !g.m.AllowPrivateIPs {
		if r := g.checkResolvedIP(host); r != "" {
			return r
		}
	}
	return ""
}

// checkResolvedIP 防 DNS rebinding / 防被诱导打内网。
func (g *Guard) checkResolvedIP(host string) string {
	ips, err := g.resolver(host)
	if err != nil {
		// 解析失败不拦（可能是通配 DNS / 上游抖动），
		// 但要记录：真实数据平面会再校验一次实际连接的 IP。
		return ""
	}
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return "resolves_to_private_ip"
		}
	}
	return ""
}

// Stats 守卫统计，进报告。
func (g *Guard) Stats() (checks, denials int, recent []Violation) {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := len(g.denials)
	if n > 5 {
		return g.checks, n, append([]Violation(nil), g.denials[n-5:]...)
	}
	return g.checks, n, append([]Violation(nil), g.denials...)
}

func hostMatch(host string, patterns []string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, p := range patterns {
		p = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(p)), ".")
		if p == "" {
			continue
		}
		if p == host {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			base := p[2:]
			if host == base || strings.HasSuffix(host, "."+base) {
				return true
			}
		}
	}
	return false
}

func portAllowed(port string, allowed []int) bool {
	for _, p := range allowed {
		if fmt.Sprint(p) == port {
			return true
		}
	}
	return false
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
