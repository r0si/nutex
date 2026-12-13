package surface

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// RuntimeConfig 从前端内联运行配置里还原出来的后端地址。
//
// 为什么需要它：单页应用的接口常常不在自己的域名上。
// Nuxt/Next 会把后端地址写进首页 HTML 的 `window.__NUXT__.config`、
// `__NEXT_DATA__` 或 `runtimeConfig` 里，然后由浏览器直接跨域调用。
// 爬虫只看链接是看不到这些域名的 —— 但它们是攻击面的一部分：
// 一旦本站存在「服务端抓取」类参数（图片代理、URL 预览、webhook 测试），
// 这些 host 就是最有价值的白名单候选。
//
// 本包只做「提取 + 过滤」，不发任何请求。
type RuntimeConfig struct {
	// BackendHosts 与目标同注册域的后端主机（去端口、去重、已排序）。
	BackendHosts []string `json:"backend_hosts,omitempty"`
	// APIBase 显式声明的前缀地址，例如 https://str.example.com/api。
	APIBase string `json:"api_base,omitempty"`
	// AdminPath 配置里声明的后台路径，例如 /admin。
	AdminPath string `json:"admin_path,omitempty"`
	// Source 命中来源：nuxt / next / inline / none。
	Source string `json:"source,omitempty"`
}

// Empty 是否没提到任何线索。
func (c RuntimeConfig) Empty() bool {
	return len(c.BackendHosts) == 0 && c.APIBase == "" && c.AdminPath == ""
}

var (
	// 内联配置的标记。命中任意一个才去解析那段 script。
	configMarkers = []string{
		"__NUXT__", "__NEXT_DATA__", "__INITIAL_STATE__", "__ENV__",
		"runtimeConfig", "apiBase", "api_base", "API_BASE", "VITE_",
	}
	scriptRe = regexp.MustCompile(`(?is)<script[^>]*>(.*?)</script>`)
	absURLRe = regexp.MustCompile(`https?://[A-Za-z0-9](?:[A-Za-z0-9._-]{0,80})(?::[0-9]{1,5})?`)
	// "apiBase": "https://x/api" / apiBase:'/api' 两种写法都收
	baseKeyRe = regexp.MustCompile(`(?i)["']?(?:api_?base|api_?url|base_?url|API_BASE|API_URL|endpoint)["']?\s*:\s*["']([^"']{3,200})["']`)
	adminKeyRe = regexp.MustCompile(`(?i)["']?admin["']?\s*:\s*["'](/[A-Za-z0-9_\-./]{0,40})["']`)
	// 噪声域名：统计、客服、CDN，不可能是业务后端
	noiseHosts = []string{
		"baidu.com", "google-analytics.com", "googletagmanager.com", "tawk.to",
		"cloudflare.com", "gstatic.com", "googleapis.com", "doubleclick.net",
		"sentry.io", "segment.com", "hotjar.com", "clarity.ms", "hm.baidu.com",
	}
)

// ExtractRuntimeConfig 从一段 HTML 里提取后端地址。
//
// base 用于判断「同注册域」和补全相对路径；为 nil 时只收绝对地址。
func ExtractRuntimeConfig(html string, base *url.URL) RuntimeConfig {
	out := RuntimeConfig{Source: "none"}
	if html == "" {
		return out
	}

	blobs, source := configBlobs(html)
	if len(blobs) == 0 {
		return out
	}
	out.Source = source

	// 相对 apiBase（如 "/api"）要拼回目标主机的根
	absOf := func(v string) string {
		if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
			return v
		}
		if base != nil && strings.HasPrefix(v, "/") {
			return base.Scheme + "://" + base.Host + v
		}
		return ""
	}

	hosts := map[string]bool{}
	addHost := func(raw string) {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return
		}
		host := strings.ToLower(u.Hostname())
		if base != nil && strings.EqualFold(host, base.Hostname()) {
			return
		}
		if isNoiseHost(host) {
			return
		}
		// 只收同注册域：跨域的第三方地址对白名单没有意义，
		// 反而会把模型引到别人的资产上。
		if base != nil && !sameRegistrableDomain(host, base.Hostname()) {
			return
		}
		hosts[host] = true
	}

	for _, blob := range blobs {
		for _, m := range baseKeyRe.FindAllStringSubmatch(blob, -1) {
			if v := absOf(strings.TrimSpace(m[1])); v != "" {
				if out.APIBase == "" {
					out.APIBase = v
				}
				addHost(v)
			}
		}
		for _, m := range absURLRe.FindAllString(blob, -1) {
			addHost(m)
		}
		if out.AdminPath == "" {
			if m := adminKeyRe.FindStringSubmatch(blob); len(m) == 2 {
				out.AdminPath = m[1]
			}
		}
	}

	for h := range hosts {
		out.BackendHosts = append(out.BackendHosts, h)
	}
	sort.Strings(out.BackendHosts)
	return out
}

// Merge 合并两次提取结果（首页 + JS chunk 都可能带配置）。
func (c RuntimeConfig) Merge(o RuntimeConfig) RuntimeConfig {
	seen := map[string]bool{}
	var hosts []string
	for _, h := range append(append([]string{}, c.BackendHosts...), o.BackendHosts...) {
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	out := c
	if len(hosts) > 0 {
		out.BackendHosts = hosts
	}
	if out.APIBase == "" {
		out.APIBase = o.APIBase
	}
	if out.AdminPath == "" {
		out.AdminPath = o.AdminPath
	}
	if out.Source == "none" {
		out.Source = o.Source
	}
	return out
}

// configBlobs 挑出可能含配置的 script 内容。命中多个标记时以 Nuxt/Next 优先。
func configBlobs(html string) ([]string, string) {
	var blobs []string
	source := "inline"
	rank := 0
	for _, m := range scriptRe.FindAllStringSubmatch(html, -1) {
		full, body := m[0], m[1]
		hit := false
		for _, marker := range configMarkers {
			if strings.Contains(body, marker) || strings.Contains(full, marker) {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		blobs = append(blobs, body)
		// 标记可能出现在标签属性里（<script id="__NEXT_DATA__">），
		// 所以整段 full 也要参与判断，只看 body 会把 Next 判成 inline。
		switch {
		case strings.Contains(full, "__NUXT__") && rank < 2:
			source, rank = "nuxt", 2
		case strings.Contains(full, "__NEXT_DATA__") && rank < 2:
			source, rank = "next", 2
		case rank < 1:
			source, rank = "inline", 1
		}
	}
	return blobs, source
}

func isNoiseHost(host string) bool {
	for _, n := range noiseHosts {
		if host == n || strings.HasSuffix(host, "."+n) {
			return true
		}
	}
	return false
}

// sameRegistrableDomain 用「最后两级标签」做粗粒度判断（够用且不引公共后缀库）。
// 目标本身是二级域（example.com）时，只接受完全相同的域；
// 三级及以下（store.example.com）时，接受 example.com 的任意子域。
func sameRegistrableDomain(a, b string) bool {
	ra, rb := registrable(a), registrable(b)
	if ra == "" || rb == "" {
		return false
	}
	return ra == rb
}

func registrable(host string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSuffix(host, ".")), ".")
	if len(parts) < 2 {
		return host
	}
	return strings.Join(parts[len(parts)-2:], ".")
}
