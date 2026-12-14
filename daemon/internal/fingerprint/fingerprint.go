// Package fingerprint 从已采集的流量里还原目标资产画像。
//
// 定位：报告页讲「找到了什么」，这里讲「打的是什么」——
// IP、边缘（CDN/WAF）、CMS 与版本、运行时、前端组件、TLS、安全头、Cookie 属性、robots。
//
// 三条约束：
//  1. 只用已观测到的证据（响应头 / Cookie 名 / 已知路径 / HTML 特征），不做主动探测；
//  2. 每条结论都带 Evidence，说明是从哪个字节推出来的 —— 和结论页一样，不猜；
//  3. 拿不到版本就写「未暴露」，不写「未知漏洞版本」这种吓人的话。
package fingerprint

import (
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/textx"
)

// Product 一个识别出来的产品（CMS / 框架 / 组件）。
type Product struct {
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// TLSInfo TLS 与证书摘要。
type TLSInfo struct {
	Version   string `json:"version,omitempty"`
	Cipher    string `json:"cipher,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	Subject   string `json:"subject,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
	DaysLeft  int    `json:"days_left,omitempty"`
	SelfSigned bool  `json:"self_signed,omitempty"`
}

// Cookie 一条 Set-Cookie 的关键属性。
type Cookie struct {
	Name     string `json:"name"`
	Secure   bool   `json:"secure"`
	HttpOnly bool   `json:"http_only"`
	SameSite string `json:"same_site,omitempty"`
	Expires  string `json:"expires,omitempty"`
}

// Robots robots.txt 的可见性信息。
type Robots struct {
	Present     bool     `json:"present"`
	Disallows   []string `json:"disallows,omitempty"`
	Sitemaps    []string `json:"sitemaps,omitempty"`
	StatusCode  int      `json:"status_code,omitempty"`
}

// Asset 一次识别结果。
type Asset struct {
	Target  string `json:"target"`
	Scheme  string `json:"scheme"`
	Host    string `json:"host"`
	Port    string `json:"port"`
	IPs     []string `json:"ips,omitempty"`
	CNAMEs  []string `json:"cnames,omitempty"`
	Title   string `json:"title,omitempty"`
	Status  int    `json:"status,omitempty"`

	Server    string     `json:"server,omitempty"`
	PoweredBy string     `json:"powered_by,omitempty"`
	CDN       []string   `json:"cdn,omitempty"`
	WAF       []string   `json:"waf,omitempty"`
	CMS       *Product   `json:"cms,omitempty"`
	Runtime   []string   `json:"runtime,omitempty"`
	Components []Product `json:"components,omitempty"`
	TLS       *TLSInfo   `json:"tls,omitempty"`

	SecurityHeaders map[string]string `json:"security_headers,omitempty"`
	Cookies         []Cookie          `json:"cookies,omitempty"`
	Robots          *Robots           `json:"robots,omitempty"`

	// Observed 说明这次画像基于多少证据，避免"看起来全知"。
	Observed struct {
		Exchanges int `json:"exchanges"`
		HTMLPages int `json:"html_pages"`
		Paths     int `json:"unique_paths"`
	} `json:"observed"`

	// External 外部工具（whatweb 等）的结果，仅 deep 模式填充。
	External map[string]any `json:"external,omitempty"`
}

var (
	titleRe     = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	generatorRe = regexp.MustCompile(`(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)
	versionIn   = regexp.MustCompile(`(?i)\b(?:x|v|version[:\s]*)?([0-9]{1,3}(?:\.[0-9]{1,3}){1,3})\b`)
	jqueryRe    = regexp.MustCompile(`(?i)jquery[.-]?(?:v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\.min)?\.js`)
	bootstrapRe = regexp.MustCompile(`(?i)bootstrap[.-]?(?:v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\.min)?\.(?:css|js)`)
	vueRe       = regexp.MustCompile(`(?i)(?:vue(?:\.runtime)?(?:\.global)?[.-]?)([0-9]+\.[0-9]+\.[0-9]+)`)
	phpRe       = regexp.MustCompile(`(?i)php/([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	serverVerRe = regexp.MustCompile(`(?i)^(nginx|apache|iis|tengine|openresty|caddy|lighttpd)(?:/([0-9][0-9.]*))?`)
)

// Analyze 把一批已观测流量变成资产画像。target 是根 URL（用于 host/port）。
func Analyze(target string, exchanges []model.Exchange) Asset {
	a := Asset{Target: target}
	if u, err := url.Parse(target); err == nil {
		a.Scheme, a.Host, a.Port = u.Scheme, u.Hostname(), u.Port()
	}
	if a.Port == "" {
		if a.Scheme == "http" {
			a.Port = "80"
		} else {
			a.Port = "443"
		}
	}

	base := pickBase(exchanges)
	paths := map[string]bool{}
	for _, ex := range exchanges {
		if u, err := url.Parse(ex.Req.URL); err == nil {
			paths[u.Path] = true
		}
	}
	a.Observed.Exchanges = len(exchanges)
	a.Observed.Paths = len(paths)

	headers := map[string]string{}
	body := ""
	if base != nil {
		a.Status = base.Resp.Status
		for k, v := range base.Resp.Headers {
			headers[strings.ToLower(k)] = v
		}
		// 正文按声明的字符集还原：国内站大量用 GBK 输出，
		// 当 UTF-8 直接读会把 <title> 变成乱码（实测某 Discuz 站点的标题就是这样丢的），
		// 而标题是"200 是否回落首页"这类判据的关键依据。
		body = textx.ToUTF8(base.Resp.Body, headers["content-type"])
		if ct := strings.ToLower(headers["content-type"]); strings.Contains(ct, "html") || strings.Contains(strings.ToLower(body[:minInt(len(body), 512)]), "<html") {
			a.Observed.HTMLPages++
		}
	}
	for _, ex := range exchanges {
		if strings.Contains(strings.ToLower(ex.Resp.Header("content-type")), "html") {
			a.Observed.HTMLPages++
		}
	}

	a.Server = headers["server"]
	a.PoweredBy = headers["x-powered-by"]
	a.Title = cleanTitle(body)
	a.CDN, a.WAF = detectEdge(headers, body)
	a.CMS = detectCMS(headers, body, paths)
	a.Runtime = detectRuntime(headers, a.CMS)
	a.Components = detectComponents(body, paths)
	a.SecurityHeaders = securityHeaders(headers)
	a.Cookies = collectCookies(exchanges, headers["set-cookie"])
	a.Robots = robotsFrom(exchanges)
	return a
}

// collectCookies 把全站见过的 Set-Cookie 汇总去重。
// 只看首页会漏：Discuz 的 auth/saltkey 往往在登录页或 member.php 才下发。
func collectCookies(exchanges []model.Exchange, extra string) []Cookie {
	seen := map[string]Cookie{}
	add := func(raw string) {
		for _, c := range parseCookies(raw) {
			if c.Name == "" {
				continue
			}
			if old, ok := seen[c.Name]; ok {
				// 同名取"属性更全"的那条（Secure/HttpOnly 出现即真）
				old.Secure = old.Secure || c.Secure
				old.HttpOnly = old.HttpOnly || c.HttpOnly
				if old.SameSite == "" {
					old.SameSite = c.SameSite
				}
				seen[c.Name] = old
				continue
			}
			seen[c.Name] = c
		}
	}
	add(extra)
	for _, ex := range exchanges {
		add(ex.Resp.Header("set-cookie"))
	}
	out := make([]Cookie, 0, len(seen))
	for _, c := range seen {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// EnrichNetwork 补 DNS / TLS。只对目标 host 生效，调用方负责 scope 校验。
func (a *Asset) EnrichNetwork(timeout time.Duration) {
	if a.Host == "" {
		return
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	if ips, err := net.LookupIP(a.Host); err == nil {
		for _, ip := range ips {
			a.IPs = append(a.IPs, ip.String())
		}
		sort.Strings(a.IPs)
	}
	if cname, err := net.LookupCNAME(a.Host); err == nil {
		cname = strings.TrimSuffix(cname, ".")
		if cname != "" && !strings.EqualFold(cname, a.Host) {
			a.CNAMEs = []string{cname}
		}
	}
	if a.Scheme == "https" {
		if info := probeTLS(a.Host, a.Port, timeout); info != nil {
			a.TLS = info
		}
	}
}

// ─────────────────────────────────────────── 各维度

func pickBase(exchanges []model.Exchange) *model.Exchange {
	// 优先根路径的 HTML 200，其次任意 HTML 200
	var fallback *model.Exchange
	for i := range exchanges {
		ex := &exchanges[i]
		u, err := url.Parse(ex.Req.URL)
		if err != nil {
			continue
		}
		ct := strings.ToLower(ex.Resp.Header("content-type"))
		isHTML := strings.Contains(ct, "html") || strings.Contains(strings.ToLower(ex.Resp.Text()[:minInt(len(ex.Resp.Body), 256)]), "<html")
		if !isHTML {
			continue
		}
		if u.Path == "/" || u.Path == "" {
			return ex
		}
		if fallback == nil && ex.Resp.Status == 200 {
			fallback = ex
		}
	}
	return fallback
}

func cleanTitle(body string) string {
	if m := titleRe.FindStringSubmatch(body); len(m) == 2 {
		return strings.Join(strings.Fields(m[1]), " ")
	}
	return ""
}

func detectEdge(h map[string]string, body string) (cdn, waf []string) {
	add := func(list *[]string, v string) {
		for _, x := range *list {
			if x == v {
				return
			}
		}
		*list = append(*list, v)
	}
	if h["cf-ray"] != "" || strings.Contains(strings.ToLower(h["server"]), "cloudflare") {
		add(&cdn, "Cloudflare")
		if strings.Contains(strings.ToLower(body), "attention required") || strings.Contains(strings.ToLower(body), "just a moment") {
			add(&waf, "Cloudflare Challenge")
		}
	}
	if h["x-akamai-transformed"] != "" || strings.Contains(strings.ToLower(h["server"]), "akamai") {
		add(&cdn, "Akamai")
	}
	if strings.Contains(strings.ToLower(h["server"]), "tengine") {
		add(&cdn, "阿里云 Tengine")
	}
	if h["x-cache"] != "" && strings.Contains(strings.ToLower(h["x-cache"]), "hit") {
		add(&cdn, "CDN（X-Cache 命中）")
	}
	if h["x-sucuri-id"] != "" {
		add(&cdn, "Sucuri")
		add(&waf, "Sucuri CloudProxy")
	}
	if h["x-powered-by"] != "" && strings.Contains(strings.ToLower(h["x-powered-by"]), "express") {
		// 不是边缘，留空：运行时在 detectRuntime 里处理
	}
	return cdn, waf
}

func detectCMS(h map[string]string, body string, paths map[string]bool) *Product {
	lower := strings.ToLower(body)
	gen := ""
	if m := generatorRe.FindStringSubmatch(body); len(m) == 2 {
		gen = strings.TrimSpace(m[1])
	}

	switch {
	case hasAny(lower, "discuz") || anyPath(paths, "/forum.php", "/home.php") || hasCookie(h, "discuz_"):
		p := &Product{Name: "Discuz!"}
		if v := firstVersion(gen, body, "discuz"); v != "" {
			p.Version = v
		}
		p.Evidence = evidenceOf(gen, h, paths, "discuz_")
		return p
	case hasAny(lower, "wp-content", "wp-json") || anyPath(paths, "/wp-login.php", "/wp-json/") || hasCookie(h, "wordpress_"):
		p := &Product{Name: "WordPress"}
		if v := firstVersion(gen, body, "wordpress"); v != "" {
			p.Version = v
		}
		p.Evidence = "wp-content / wp-json 特征"
		return p
	case hasAny(lower, "drupal") || anyPath(paths, "/core/misc/drupal.js"):
		return &Product{Name: "Drupal", Evidence: "Drupal 资源路径"}
	case hasAny(lower, "joomla") || anyPath(paths, "/media/system/js/"):
		return &Product{Name: "Joomla", Evidence: "Joomla 资源路径"}
	case hasAny(lower, "phpbb"):
		return &Product{Name: "phpBB", Evidence: "phpBB 特征串"}
	case hasAny(lower, "xiuno") || anyPath(paths, "/xiunophp/"):
		return &Product{Name: "Xiuno BBS", Evidence: "xiunophp 特征"}
	case strings.Contains(lower, "__next_data__") || anyPath(paths, "/_next/"):
		return &Product{Name: "Next.js", Evidence: "__NEXT_DATA__ / /_next/"}
	case strings.Contains(lower, "__nuxt__") || anyPath(paths, "/_nuxt/"):
		return &Product{Name: "Nuxt", Evidence: "__NUXT__ / /_nuxt/"}
	}
	return nil
}

func detectRuntime(h map[string]string, cms *Product) []string {
	var out []string
	pb := strings.ToLower(h["x-powered-by"])
	switch {
	case strings.Contains(pb, "php"):
		v := ""
		if m := phpRe.FindStringSubmatch(h["x-powered-by"]); len(m) == 2 {
			v = m[1]
		}
		out = append(out, strings.TrimSpace("PHP "+v))
	case strings.Contains(pb, "asp.net"):
		out = append(out, "ASP.NET")
	case strings.Contains(pb, "express"):
		v := strings.TrimSpace(strings.ReplaceAll(h["x-powered-by"], "Express", ""))
		out = append(out, strings.TrimSpace("Node.js/Express "+v))
	}
	if h["x-aspnet-version"] != "" {
		out = append(out, "ASP.NET "+h["x-aspnet-version"])
	}
	if cms != nil && strings.HasPrefix(cms.Name, "Discuz") && len(out) == 0 {
		out = append(out, "PHP（Discuz 默认运行时，版本未暴露）")
	}
	return out
}

func detectComponents(body string, paths map[string]bool) []Product {
	var out []Product
	add := func(p Product) {
		if p.Name == "" {
			return
		}
		for _, x := range out {
			if x.Name == p.Name {
				return
			}
		}
		out = append(out, p)
	}
	if m := jqueryRe.FindStringSubmatch(body); len(m) == 2 {
		add(Product{Name: "jQuery", Version: m[1], Evidence: "script 文件名"})
	}
	if m := bootstrapRe.FindStringSubmatch(body); len(m) == 2 {
		add(Product{Name: "Bootstrap", Version: m[1], Evidence: "静态资源文件名"})
	}
	if m := vueRe.FindStringSubmatch(body); len(m) == 2 {
		add(Product{Name: "Vue", Version: m[1], Evidence: "bundle 文件名"})
	}
	if strings.Contains(strings.ToLower(body), "recaptcha") {
		add(Product{Name: "reCAPTCHA", Evidence: "页面引用"})
	}
	return out
}

func securityHeaders(h map[string]string) map[string]string {
	check := []string{
		"strict-transport-security", "content-security-policy", "x-frame-options",
		"x-content-type-options", "referrer-policy", "permissions-policy",
	}
	out := map[string]string{}
	for _, k := range check {
		if v := h[k]; v != "" {
			out[k] = v
		} else {
			out[k] = "缺失"
		}
	}
	return out
}

func parseCookies(raw string) []Cookie {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []Cookie
	for _, seg := range strings.Split(raw, "\n") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		parts := strings.Split(seg, ";")
		kv := strings.SplitN(parts[0], "=", 2)
		if len(kv) != 2 {
			continue
		}
		c := Cookie{Name: strings.TrimSpace(kv[0])}
		for _, attr := range parts[1:] {
			a := strings.TrimSpace(attr)
			switch {
			case strings.EqualFold(a, "secure"):
				c.Secure = true
			case strings.EqualFold(a, "httponly"):
				c.HttpOnly = true
			case strings.HasPrefix(strings.ToLower(a), "samesite="):
				c.SameSite = strings.TrimSpace(a[len("samesite="):])
			case strings.HasPrefix(strings.ToLower(a), "expires="):
				c.Expires = strings.TrimSpace(a[len("expires="):])
			}
		}
		out = append(out, c)
	}
	return out
}

func robotsFrom(exchanges []model.Exchange) *Robots {
	for _, ex := range exchanges {
		u, err := url.Parse(ex.Req.URL)
		if err != nil || !strings.EqualFold(u.Path, "/robots.txt") {
			continue
		}
		r := &Robots{StatusCode: ex.Resp.Status}
		if ex.Resp.Status == 200 {
			r.Present = true
			for _, line := range strings.Split(ex.Resp.Text(), "\n") {
				line = strings.TrimSpace(line)
				switch {
				case strings.HasPrefix(strings.ToLower(line), "disallow:"):
					v := strings.TrimSpace(line[len("disallow:"):])
					if v != "" {
						r.Disallows = append(r.Disallows, v)
					}
				case strings.HasPrefix(strings.ToLower(line), "sitemap:"):
					r.Sitemaps = append(r.Sitemaps, strings.TrimSpace(line[len("sitemap:"):]))
				}
			}
		}
		return r
	}
	return nil
}

// ─────────────────────────────────────────── 小工具

func hasAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func anyPath(paths map[string]bool, want ...string) bool {
	for _, w := range want {
		if paths[w] {
			return true
		}
	}
	return false
}

func hasCookie(h map[string]string, prefix string) bool {
	raw := strings.ToLower(h["set-cookie"])
	return strings.Contains(raw, strings.ToLower(prefix))
}

func firstVersion(gen, body, keyword string) string {
	if gen != "" {
		if m := versionIn.FindStringSubmatch(gen); len(m) == 2 && strings.Contains(strings.ToLower(gen), keyword) {
			return m[1]
		}
	}
	idx := strings.Index(strings.ToLower(body), keyword)
	if idx < 0 {
		return ""
	}
	window := body[idx:]
	if len(window) > 120 {
		window = window[:120]
	}
	if m := versionIn.FindStringSubmatch(window); len(m) == 2 {
		return m[1]
	}
	return ""
}

func evidenceOf(gen string, h map[string]string, paths map[string]bool, cookiePrefix string) string {
	var parts []string
	if gen != "" {
		parts = append(parts, "meta generator="+gen)
	}
	if hasCookie(h, cookiePrefix) {
		parts = append(parts, "Cookie 前缀 "+cookiePrefix)
	}
	var hit []string
	for p := range paths {
		if p == "/forum.php" || p == "/home.php" || p == "/member.php" || p == "/search.php" {
			hit = append(hit, p)
		}
	}
	sort.Strings(hit)
	if len(hit) > 0 {
		parts = append(parts, "已见路径 "+strings.Join(hit, " "))
	}
	return strings.Join(parts, "；")
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Describe 一句话摘要，给控制台顶栏用。
func (a Asset) Describe() string {
	var parts []string
	if a.CMS != nil {
		s := a.CMS.Name
		if a.CMS.Version != "" {
			s += " " + a.CMS.Version
		}
		parts = append(parts, s)
	}
	if len(a.CDN) > 0 {
		parts = append(parts, strings.Join(a.CDN, "/"))
	}
	if a.Server != "" {
		parts = append(parts, a.Server)
	}
	if len(a.IPs) > 0 {
		parts = append(parts, a.IPs[0])
	}
	return strings.Join(parts, " · ")
}
