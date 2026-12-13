// Package recon 是最小起步爬虫：给折叠层喂第一批真实流量。
//
// 定位很克制 —— 不做 JS 渲染、不做动态路由发现，只做三件事：
//  1. BFS 抓同域链接，深度和页数都有硬上限
//  2. 从 HTML 的 href/src/action 和 JS 字面量里抠 URL
//  3. 所有请求经 Requester（Scope / Policy / 限速 / 审计照样生效）
//
// 真实项目里流量主要来自代理抓包（操作员自己点），爬虫用于：
// 目标没有交互式登录、或者想补齐未点击到的页面。
//
// 还有一条容易被忽略的职责：**如实报告采集质量**。
// 目标被 WAF 挡住时（返回精简页、或直接 tarpit 到超时），
// 爬虫必须停下来说"我只拿到 N 条，因为对方在拦我"，
// 而不是磨完所有页数然后交一份空报告 —— 后者比不做更糟。
package recon

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/requester"
)

var (
	// href / src / action
	linkRe = regexp.MustCompile(`(?i)(?:href|src|action)\s*=\s*["']([^"'#\s]{2,300})["']`)
	// JS 字符串里的接口路径（/api/v1/x?y=1 形式）
	// 反引号也要认：现代 SPA 的接口表几乎全是模板字面量，
	// 例如 /api/agents/${e}/timeline —— 只匹配单双引号会一个都拿不到。
	jsPathRe = regexp.MustCompile("[\"'`](/[A-Za-z0-9_\\-/\\.{}:]{2,140}(?:\\?[^\"'<>\\s`]{0,200})?)[\"'`]")
	// 模板占位 ${...} —— 提取时替换成固定段，交给折叠层当动态参数处理
	tmplSlotRe = regexp.MustCompile(`\$\{[^}]{1,80}\}`)
	// <script src="..."> —— SPA 的接口全藏在 bundle 里，HTML 里一个链接都没有
	scriptSrcRe = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+\.js[^"']*)["']`)
	// ESM 动态/静态 import 的相对 chunk：from"./api-x.js" / import("./x.js")
	// 现代 SPA 会把接口层单独拆一个 chunk，只抓入口 bundle 会漏掉。
	chunkRe = regexp.MustCompile(`(?:from|import)\s*\(?\s*["'](\.\.?/[^"']+\.js)["']`)
)

// Options 爬取约束。默认值保守。
type Options struct {
	MaxPages int  // 最多抓多少页
	MaxDepth int  // 最大深度
	SameHost bool // 只抓同 host
	// OnProgress 抓取进度回调。爬 100+ 页要一分多钟，
	// 这期间界面如果没有任何事件，操作员会以为卡死了。
	OnProgress func(done, total int, lastURL string)
	// ConsecFailLimit 连续失败多少次就停。
	// WAF tarpit 的典型表现就是"前几个成功，之后全部超时"，
	// 这时候继续磨下去只是浪费时间。
	ConsecFailLimit int
}

// Default 默认配置：120 页、深度 3、同域、连续 3 次失败即停。
func Default() Options {
	return Options{MaxPages: 120, MaxDepth: 3, SameHost: true, ConsecFailLimit: 3}
}

// Stats 采集质量。这份数据要进报告 —— 让操作员知道结论建立在多少真实流量上。
type Stats struct {
	Requested    int    `json:"requested"`
	OK           int    `json:"ok"`
	Failed       int    `json:"failed"`
	Denied       int    `json:"denied"` // 403/429/503 等明确拒绝
	ConsecFails  int    `json:"consecutive_failures"`
	StopReason   string `json:"stop_reason"`
	SuspectedWAF bool   `json:"suspected_waf"`
	Note         string `json:"note,omitempty"`
}

// Blocked 是否判定目标在拦截。
func (s Stats) Blocked() bool { return s.SuspectedWAF }

// Summary 一行摘要。
func (s Stats) Summary() string {
	if s.Requested == 0 {
		return "未发起请求"
	}
	extra := ""
	if s.SuspectedWAF {
		extra = "，疑似 WAF 拦截"
	}
	return fmt.Sprintf("请求 %d / 成功 %d / 失败 %d / 被拒 %d（%s%s）",
		s.Requested, s.OK, s.Failed, s.Denied, s.StopReason, extra)
}

// Crawl 从种子 URL 广度优先抓取，返回 Exchange 与采集质量统计。
//
// 已经是 hard limit 驱动的：MaxPages 到了立刻停，连续失败也会立刻停，
// 不会因为站点有无限分页、或者对方在 tarpit 而失控。
func Crawl(rq *requester.Requester, seeds []string, opt Options) ([]model.Exchange, Stats) {
	if opt.MaxPages <= 0 {
		opt.MaxPages = 120
	}
	if opt.MaxDepth <= 0 {
		opt.MaxDepth = 3
	}
	if opt.ConsecFailLimit <= 0 {
		opt.ConsecFailLimit = 3
	}

	type node struct {
		url   string
		depth int
	}
	seen := map[string]bool{}
	var queue []node
	for _, s := range seeds {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		queue = append(queue, node{s, 0})
	}

	var out []model.Exchange
	var st Stats
	jsScanned := false
	rootHost := ""
	if len(seeds) > 0 {
		if u, err := url.Parse(seeds[0]); err == nil {
			rootHost = u.Host
		}
	}

	for len(queue) > 0 && len(out) < opt.MaxPages {
		n := queue[0]
		queue = queue[1:]

		st.Requested++
		if opt.OnProgress != nil && st.Requested%10 == 0 {
			opt.OnProgress(st.Requested, opt.MaxPages, n.url)
		}
		ex, err := rq.Send(model.Request{
			Method: "GET", URL: n.url, HypothesisID: "harvest",
			Risk: model.RiskL0, Via: "crawl",
		})
		if err != nil || ex.Resp.Status == 0 {
			st.Failed++
			st.ConsecFails++
			if st.ConsecFails >= opt.ConsecFailLimit {
				st.StopReason = fmt.Sprintf("连续 %d 次请求失败，疑似目标拦截或不可达",
					st.ConsecFails)
				st.SuspectedWAF = true
				return out, st
			}
			continue
		}
		// 明确的拒绝：403/429/503 是 WAF 的招牌，继续抓只是给对方送特征
		if ex.Resp.Status == 403 || ex.Resp.Status == 429 || ex.Resp.Status == 503 {
			st.Denied++
			st.Failed++
			st.ConsecFails++
			st.SuspectedWAF = true
			if st.ConsecFails >= opt.ConsecFailLimit {
				st.StopReason = fmt.Sprintf("连续 %d 次被拒绝（%d），目标 WAF 已拦截本客户端",
					st.ConsecFails, ex.Resp.Status)
				return out, st
			}
			continue
		}
		st.ConsecFails = 0
		st.OK++
		ex.Via = "crawl"
		out = append(out, ex)

		// WAF 常见手法：回 200 但正文被大幅精简（去掉了真实内容）。
		// 首页正常应该有几十 KB，只剩几 KB 基本可以判定被降级。
		if ex.Size() > 0 && ex.Size() < 1500 && st.Requested <= 3 {
			st.SuspectedWAF = true
		}

		if n.depth >= opt.MaxDepth {
			continue
		}
		ct := strings.ToLower(ex.Resp.Header("content-type"))
		// SPA 支持：首页 HTML 常常一个链接都没有，接口全在 JS chunk 里。
		// 做 BFS 跟随 import，把接口 chunk 也抓下来（不入流量表，只做线索）。
		if !jsScanned && strings.Contains(ct, "html") {
			jsScanned = true
			level := scriptSrcs(ex.Resp.Text(), n.url)
			visited := map[string]bool{}
			for depth := 0; depth < 3 && len(level) > 0; depth++ {
				var next []string
				for _, src := range level {
					if visited[src] || len(visited) >= 24 {
						continue
					}
					visited[src] = true
					jex, jerr := rq.Send(model.Request{
						Method: "GET", URL: src, HypothesisID: "harvest",
						Risk: model.RiskL0, Via: "crawl",
					})
					st.Requested++
					if jerr != nil || jex.Resp.Status == 0 || jex.Resp.Status >= 400 {
						continue
					}
					st.OK++
					body := jex.Resp.Text()
					for _, link := range jsPaths(body, src) {
						if seen[link] || len(seen) > opt.MaxPages*8 {
							continue
						}
						seen[link] = true
						queue = append(queue, node{link, n.depth + 1})
					}
					next = append(next, jsChunks(body, src)...)
				}
				level = next
			}
			if len(visited) > 0 {
				st.Note = fmt.Sprintf("跟随 %d 个 JS chunk 提取入口", len(visited))
			}
		}

		// WAF 常见手法：回 200 但正文被大幅精简（去掉了真实内容）。
		// 首页正常应该有几十 KB，只剩几 KB 基本可以判定被降级。
		if ex.Size() > 0 && ex.Size() < 1500 && st.Requested <= 3 {
			st.SuspectedWAF = true
		}

		if n.depth >= opt.MaxDepth {
			continue
		}
		// SPA 支持：首页 HTML 常常一个链接都没有，接口全在 JS chunk 里。
		// 做 BFS 跟随 import，把接口 chunk 也抓下来（不入流量表，只做线索）。
		if !jsScanned && strings.Contains(ct, "html") {
			jsScanned = true
			level := scriptSrcs(ex.Resp.Text(), n.url)
			visited := map[string]bool{}
			for depth := 0; depth < 3 && len(level) > 0; depth++ {
				var next []string
				for _, src := range level {
					if visited[src] || len(visited) >= 24 {
						continue
					}
					visited[src] = true
					jex, jerr := rq.Send(model.Request{
						Method: "GET", URL: src, HypothesisID: "harvest",
						Risk: model.RiskL0, Via: "crawl",
					})
					st.Requested++
					if jerr != nil || jex.Resp.Status == 0 || jex.Resp.Status >= 400 {
						continue
					}
					st.OK++
					body := jex.Resp.Text()
					for _, link := range jsPaths(body, src) {
						if seen[link] || len(seen) > opt.MaxPages*8 {
							continue
						}
						seen[link] = true
						queue = append(queue, node{link, n.depth + 1})
					}
					next = append(next, jsChunks(body, src)...)
				}
				level = next
			}
			if len(visited) > 0 {
				st.Note = fmt.Sprintf("跟随 %d 个 JS chunk 提取入口", len(visited))
			}
		}

		if ct != "" && !strings.Contains(ct, "html") && !strings.Contains(ct, "javascript") {
			continue
		}
		for _, link := range extractLinks(ex.Resp.Text(), n.url) {
			if seen[link] {
				continue
			}
			u, err := url.Parse(link)
			if err != nil || u.Host == "" {
				continue
			}
			if opt.SameHost && u.Host != rootHost {
				continue
			}
			if isStaticAsset(u.Path) {
				continue // 静态资源不进爬取队列（折叠层也不看）
			}
			seen[link] = true
			queue = append(queue, node{link, n.depth + 1})
			if len(seen) > opt.MaxPages*8 { // 队列也设上限，防站点无限分页
				break
			}
		}
	}
	if st.StopReason == "" {
		switch {
		case len(out) >= opt.MaxPages:
			st.StopReason = fmt.Sprintf("已达页数上限 %d", opt.MaxPages)
		default:
			st.StopReason = "队列耗尽"
		}
	}
	return out, st
}

// extractLinks 从 HTML/JS 里抠出绝对 URL，去重后按字典序返回（保证可复现）。
func extractLinks(body, base string) []string {
	b, err := url.Parse(base)
	if err != nil {
		return nil
	}
	set := map[string]bool{}
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "javascript:") ||
			strings.HasPrefix(raw, "mailto:") || strings.HasPrefix(raw, "data:") {
			return
		}
		ref, err := url.Parse(raw)
		if err != nil {
			return
		}
		abs := b.ResolveReference(ref)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			return
		}
		abs.Fragment = ""
		set[abs.String()] = true
	}
	for _, m := range linkRe.FindAllStringSubmatch(body, -1) {
		add(m[1])
	}
	for _, m := range jsPathRe.FindAllStringSubmatch(body, -1) {
		add(m[1])
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// scriptSrcs 从 HTML 里取出所有 <script src> 的绝对地址。
func scriptSrcs(body, base string) []string {
	b, err := url.Parse(base)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range scriptSrcRe.FindAllStringSubmatch(body, -1) {
		ref, err := url.Parse(strings.TrimSpace(m[1]))
		if err != nil {
			continue
		}
		abs := b.ResolveReference(ref)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			continue
		}
		if seen[abs.String()] {
			continue
		}
		seen[abs.String()] = true
		out = append(out, abs.String())
	}
	return out
}

// jsChunks 从一个 JS chunk 里取出它 import 的其它 chunk 的绝对地址。
func jsChunks(body, base string) []string {
	b, err := url.Parse(base)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range chunkRe.FindAllStringSubmatch(body, -1) {
		ref, err := url.Parse(m[1])
		if err != nil {
			continue
		}
		abs := b.ResolveReference(ref)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			continue
		}
		s := abs.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// jsPaths 从 JS bundle 里提取疑似接口路径，转成绝对地址。
//
// 只保留"看起来是接口"的：长度 >= 3、不是纯静态资源、不是 sourcemap。
func jsPaths(body, base string) []string {
	b, err := url.Parse(base)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range jsPathRe.FindAllStringSubmatch(body, -1) {
		p := strings.TrimSpace(m[1])
		// ${e} / ${t} 之类先归一成一个具体段，否则 URL 里残留 ${} 没法发请求
		p = tmplSlotRe.ReplaceAllString(p, "1")
		if len(p) < 3 || strings.HasSuffix(p, ".map") || strings.Contains(p, "${") {
			continue
		}
		ref, err := url.Parse(p)
		if err != nil {
			continue
		}
		abs := b.ResolveReference(ref)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			continue
		}
		if isStaticAsset(abs.Path) {
			continue
		}
		s := abs.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

var staticExts = []string{
	".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
	".woff2", ".ttf", ".map", ".webp", ".mp4", ".pdf", ".zip", ".rar",
}

func isStaticAsset(p string) bool {
	lp := strings.ToLower(p)
	for _, e := range staticExts {
		if strings.HasSuffix(lp, e) {
			return true
		}
	}
	return false
}
