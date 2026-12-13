// Package surface 实现攻击面折叠：归一化 → 聚类 → 打分 → 精选。
//
// 这是整个系统的第一等公民。20 万条流量进来的目标很常见，模型上下文装不下；
// 折叠层必须在不丢可利用信号的前提下把它压到 200 张卡片。
// 纯确定性代码，零 token，可单测。
package surface

import (
	"crypto/sha1"
	"fmt"
	"encoding/hex"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"nutex/daemon/internal/model"
)

var (
	uuidRe  = regexp.MustCompile(`^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$`)
	hexRe   = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	jwtRe   = regexp.MustCompile(`^eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+$`)
	emailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[a-zA-Z]{2,}$`)
	b64Re   = regexp.MustCompile(`^[A-Za-z0-9+/]{20,}={0,2}$`)
	floatRe = regexp.MustCompile(`^-?\d+\.\d+$`)
	dateRe  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}`)
	verRe   = regexp.MustCompile(`^v\d+$`)
	digitRe = regexp.MustCompile(`\d`)
	alphaRe = regexp.MustCompile(`[A-Za-z]`)
	// 带扩展名的路径段（forum-2-1.html / thread-12345-1-1.html / index.php）
	extSegRe = regexp.MustCompile(`^([A-Za-z0-9_\-]+)\.(html?|php3?|aspx?|jsp|do|action|shtml|json|xml)$`)
	digitRun = regexp.MustCompile(`\d+`)
	// 非 ASCII 字符（中文用户名、日文 slug 等）→ 一律视为动态值
	nonASCII = regexp.MustCompile(`[^\x00-\x7F]+`)
)

var staticExt = map[string]bool{
	".js": true, ".css": true, ".png": true, ".jpg": true, ".jpeg": true,
	".gif": true, ".svg": true, ".ico": true, ".woff": true, ".woff2": true,
	".ttf": true, ".map": true, ".webp": true, ".avif": true, ".mp4": true, ".pdf": true,
}

// ClassifyValue 给一个路径段/查询值归类，决定它是否应被折叠成占位符。
func ClassifyValue(v string) string {
	switch {
	case v == "":
		return "empty"
	case uuidRe.MatchString(v):
		return "uuid"
	case jwtRe.MatchString(v):
		return "jwt"
	case emailRe.MatchString(v):
		return "email"
	case isAllDigits(v):
		// 必须放在 hex 之前：19 位 UnixNano 也全是 hex 字符，会被误判
		return "num"
	case hexRe.MatchString(v):
		return "hex"
	case floatRe.MatchString(v):
		return "float"
	case dateRe.MatchString(v):
		return "date"
	case len(v) <= 32 && digitRe.MatchString(v) && alphaRe.MatchString(v):
		return "id" // 1000a / ord_88f2 / inv2024x
	case strings.ContainsAny(v, `/\`):
		return "path"
	case strings.HasPrefix(v, "http://"), strings.HasPrefix(v, "https://"), strings.HasPrefix(v, "//"):
		return "url"
	case b64Re.MatchString(v):
		return "b64"
	case strings.Contains(v, " "):
		return "text"
	}
	return "str"
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

var foldableTypes = map[string]bool{
	"num": true, "uuid": true, "hex": true, "jwt": true,
	"email": true, "b64": true, "float": true, "id": true,
}

// NormalizePath 把路径里的动态段折叠成 {type}。
func NormalizePath(p string) string {
	var out []string
	for _, seg := range strings.Split(p, "/") {
		if seg == "" {
			continue
		}
		if verRe.MatchString(seg) { // /api/v1/ 保留
			out = append(out, seg)
			continue
		}
		// 带扩展名的段：forum-2-1.html → forum-{n}-{n}.html
		// space-username-小毒物.html → space-username-{v}.html
		// 整段折叠成 {id} 会把 12 个不同板块页压成一个不可读的通配模板，
		// 丢掉"这是论坛版块页"的语义，也没法看出它有几个动态位。
		if m := extSegRe.FindStringSubmatch(seg); m != nil {
			name := digitRun.ReplaceAllString(m[1], "{n}")
			name = nonASCII.ReplaceAllString(name, "{v}")
			out = append(out, name+"."+m[2])
			continue
		}
		t := ClassifyValue(seg)
		if foldableTypes[t] || len(seg) > 32 {
			out = append(out, "{"+t+"}")
		} else {
			out = append(out, seg)
		}
	}
	return "/" + strings.Join(out, "/")
}

// NormalizeURL 返回模板 URL 与参数名列表。
//
// 参数名里会混入 path:N —— 路径动态段也是可注入点，
// 只是它不在 query 里，容易被"只看 ?a=b"的工具漏掉。
// Discuz 的 thread-12345-1-1.html、WordPress 的 /?p= 之外全是这类。
func NormalizeURL(raw string) (template string, params []string) {
	u, err := url.Parse(raw)
	if err != nil {
		return raw, nil
	}
	tmplPath := NormalizePath(u.Path)
	params = append(params, pathParams(tmplPath)...)

	q := u.Query()
	if len(q) == 0 {
		return u.Scheme + "://" + u.Host + tmplPath, params
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		params = append(params, k)
		_ = k
		t := ClassifyValue(q.Get(k))
		parts = append(parts, k+"={"+t+"}")
	}
	return u.Scheme + "://" + u.Host + tmplPath + "?" + strings.Join(parts, "&"), params
}

// pathParams 找出模板路径里含动态占位符的段，登记成 path:N。
//
// N 是段在路径中的位置（从 0 开始），执行器据此定位要替换的那一段。
func pathParams(tmplPath string) []string {
	segs := strings.Split(strings.Trim(tmplPath, "/"), "/")
	var out []string
	for i, s := range segs {
		if s == "" || !strings.Contains(s, "{") {
			continue
		}
		out = append(out, fmt.Sprintf("path:%d", i))
	}
	return out
}

// IsStatic 判断是否静态资源（折叠阶段直接丢弃）。
func IsStatic(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	lp := strings.ToLower(u.Path)
	for ext := range staticExt {
		if strings.HasSuffix(lp, ext) {
			return true
		}
	}
	return false
}

// sensitiveParamHints 参数名的先验权重。这张表是领域知识的沉淀，值钱在这里。
var sensitiveParamHints = map[string]float64{
	"id": 3, "uid": 3, "userid": 3, "user_id": 3, "pid": 2, "order": 2, "orderid": 3,
	"url": 4, "uri": 4, "next": 3, "redirect": 4, "redirect_uri": 4, "return": 2,
	"callback": 4, "cb": 2, "target": 3, "dest": 3, "desturl": 4, "continue": 2,
	"file": 4, "filename": 4, "path": 4, "dir": 3, "folder": 3, "template": 3, "tpl": 3,
	"cmd": 5, "exec": 5, "command": 5, "shell": 5, "ping": 4, "host": 3, "ip": 3,
	"q": 2, "s": 2, "query": 2, "search": 2, "keyword": 2, "kw": 2,
	"amount": 3, "price": 3, "money": 3, "total": 2, "qty": 2, "quantity": 2,
	"role": 4, "roleid": 4, "perm": 4, "admin": 3, "is_admin": 4, "level": 2,
	"token": 2, "key": 2, "apikey": 3, "api_key": 3, "secret": 3, "debug": 3,
	"lang": 2, "locale": 1, "page": 1, "size": 1, "type": 1, "action": 3, "method": 3,
	"name": 1, "email": 2, "phone": 2, "passwd": 3, "password": 3, "pwd": 3,
	"xml": 3, "json": 2, "data": 2, "payload": 3, "input": 2, "view": 2, "p": 1,
}

// errorSignatures 目标"已经在漏了"的直接信号。命中即大幅加权。
var errorSignatures = []string{
	"SQL syntax", "SQLState", "mysql_fetch", "MySqlException", "ORA-0", "PostgreSQL",
	"SQLite/JDBCDriver", "Unclosed quotation mark", "quoted string not properly terminated",
	"java.lang.NullPointerException", "at java.", "at org.springframework",
	"System.NullReferenceException", "Traceback (most recent call last)",
	"Django Version", "ThinkPHP", "Laravel", "Whoops", "Symfony\\Component",
	"Warning: include(", "Notice: Undefined", "Fatal error:", "stack trace:",
	"Microsoft OLE DB Provider", "ODBC SQL Server Driver",
	"org.apache.", "com.mysql.jdbc", "pg_query", "psycopg2",
}

var interestingStatus = map[int]bool{200: true, 201: true, 400: true, 401: true,
	403: true, 405: true, 500: true, 501: true}

var sourceWeight = map[string]float64{
	"js": 3.0, "oob": 2.0, "flow": 2.5, "brute": 2.0, "proxy": 1.0, "crawl": 0.5,
}

// Score 计算簇的攻击面得分。八个维度，每个都可解释、可调权。
func Score(c *model.Cluster) (float64, map[string]float64) {
	b := map[string]float64{}

	// w1 有参数才有机可乘
	if len(c.Params) > 0 {
		n := len(c.Params)
		if n > 4 {
			n = 4
		}
		b["params"] = float64(n) * 1.5
	}

	// w2 敏感参数名（领域先验）
	var sens float64
	for _, p := range c.Params {
		sens += sensitiveParamHints[strings.ToLower(p)]
	}
	if sens > 10 {
		sens = 10
	}
	b["sensitive_param"] = sens

	// w3 状态码多样性（403/500 说明有权限边界或崩溃点）
	codes := c.StatusCodes
	var div float64
	seen := map[int]bool{}
	for _, s := range codes {
		if interestingStatus[s] && !seen[s] {
			seen[s] = true
			div += 1.2
		}
	}
	if seen[403] || seen[401] {
		div += 1.5
	}
	if div > 6 {
		div = 6
	}
	b["status_diversity"] = div

	// w4 响应体含框架/DB 报错特征
	var hits int
	for i, ex := range c.Members {
		if i >= 8 {
			break
		}
		text := ex.Resp.Text()
		if len(text) > 20000 {
			text = text[:20000]
		}
		for _, sig := range errorSignatures {
			if strings.Contains(text, sig) {
				hits++
			}
		}
	}
	if hits > 6 {
		hits = 6
	}
	b["error_leak"] = float64(hits) * 2.0

	// w5 响应长度方差大 → 参数真的改变行为
	v := c.LenVariance * 10
	if v > 5 {
		v = 5
	}
	b["behavioral"] = v

	// w6 来源加权（JS 静态提取的隐藏接口先验概率最高）
	var src float64
	for _, s := range c.SourceHints {
		if w := sourceWeight[s]; w > src {
			src = w
		}
	}
	if c.RequestCount <= 1 {
		src -= 0.5
	}
	b["source"] = src

	// w7 全 404 → 地板
	all404 := len(codes) > 0
	for _, s := range codes {
		if s != 404 && s != 410 {
			all404 = false
		}
	}
	if all404 {
		b["dead"] = -6
	}

	// w8 静态资源 → 地板
	for _, ex := range c.Members {
		if IsStatic(ex.Req.URL) {
			b["static"] = -4
			break
		}
	}

	var total float64
	for _, v := range b {
		total += v
	}
	if total < 0 {
		total = 0
	}
	return total, b
}

// clusterID 稳定的簇标识（同一模板 + 同一参数签名 → 同一 ID）。
func clusterID(method, template string, params []string) string {
	p := append([]string(nil), params...)
	sort.Strings(p)
	sum := sha1.Sum([]byte(method + "|" + template + "|" + strings.Join(p, ",")))
	return "c_" + hex.EncodeToString(sum[:])[:8]
}

// FoldStats 折叠过程的量化指标，要进报告。
type FoldStats struct {
	RawExchanges int     `json:"raw_exchanges"`
	RawUniqueURL int     `json:"raw_unique_urls"`
	Templates    int     `json:"templates"`
	Clusters     int     `json:"clusters"`
	Selected     int     `json:"selected"`
	Compression  float64 `json:"compression"`
	DurationMs   int64   `json:"duration_ms"`
}

// FoldResult 折叠输出。
type FoldResult struct {
	Clusters []*model.Cluster
	Stats    FoldStats
}

// Cluster 执行聚类（不做截断）。
func Cluster(exchanges []model.Exchange, dropStatic bool) []*model.Cluster {
	idx := map[string]*model.Cluster{}
	for _, ex := range exchanges {
		if dropStatic && IsStatic(ex.Req.URL) {
			continue
		}
		tmpl, params := NormalizeURL(ex.Req.URL)
		method := strings.ToUpper(ex.Req.Method)
		id := clusterID(method, tmpl, params)
		c, ok := idx[id]
		if !ok {
			c = &model.Cluster{ID: id, Method: method, URLTemplate: tmpl,
				Params: params, Status: "new"}
			idx[id] = c
		}
		c.Members = append(c.Members, ex)
		c.RequestCount = len(c.Members)
		c.SourceHints = appendUnique(c.SourceHints, ex.Via)
	}
	out := make([]*model.Cluster, 0, len(idx))
	for _, c := range idx {
		c.StatusCodes = collectCodes(c.Members)
		c.LenMin, c.LenMax = lenRange(c.Members)
		c.LenVariance = varianceRatio(c.LenMin, c.LenMax)
		c.Score, c.Breakdown = Score(c)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Fold 完整折叠流程：聚类 + 排序 + 按预算截断。
func Fold(exchanges []model.Exchange, topK int, minScore float64) FoldResult {
	all := Cluster(exchanges, true)
	sel := make([]*model.Cluster, 0, topK)
	for _, c := range all {
		if c.Score >= minScore {
			sel = append(sel, c)
			if len(sel) >= topK {
				break
			}
		}
	}
	tmpls := map[string]bool{}
	for _, c := range all {
		tmpls[c.URLTemplate] = true
	}
	uniq := map[string]bool{}
	for _, e := range exchanges {
		uniq[e.Req.URL] = true
	}
	comp := 0.0
	if len(sel) > 0 {
		comp = float64(len(exchanges)) / float64(len(sel))
	}
	return FoldResult{
		Clusters: sel,
		Stats: FoldStats{
			RawExchanges: len(exchanges),
			RawUniqueURL: len(uniq),
			Templates:    len(tmpls),
			Clusters:     len(all),
			Selected:     len(sel),
			Compression:  comp,
		},
	}
}

// Cards 把簇转成喂给 LLM 的卡片。
func Cards(cs []*model.Cluster) []model.ClusterCard {
	out := make([]model.ClusterCard, 0, len(cs))
	for _, c := range cs {
		out = append(out, model.ClusterCard{
			ClusterID: c.ID, Method: c.Method, URLTemplate: c.URLTemplate,
			Params: c.Params, Requests: c.RequestCount, StatusCodes: c.StatusCodes,
			LenRange: [2]int{c.LenMin, c.LenMax}, LenVariance: round(c.LenVariance, 3),
			Sources: c.SourceHints, Score: round(c.Score, 2),
			Breakdown: roundMap(c.Breakdown, 2),
		})
	}
	return out
}

func collectCodes(members []model.Exchange) []int {
	set := map[int]bool{}
	var out []int
	for _, m := range members {
		if !set[m.Resp.Status] {
			set[m.Resp.Status] = true
			out = append(out, m.Resp.Status)
		}
	}
	sort.Ints(out)
	return out
}

func lenRange(members []model.Exchange) (int, int) {
	if len(members) == 0 {
		return 0, 0
	}
	lo, hi := members[0].Size(), members[0].Size()
	for _, m := range members {
		if s := m.Size(); s < lo {
			lo = s
		} else if s > hi {
			hi = s
		}
	}
	return lo, hi
}

func varianceRatio(lo, hi int) float64 {
	if hi == 0 {
		return 0
	}
	return float64(hi-lo) / float64(hi)
}

func appendUnique(xs []string, v string) []string {
	for _, x := range xs {
		if x == v {
			return xs
		}
	}
	return append(xs, v)
}

func round(f float64, n int) float64 {
	s := strconv.FormatFloat(f, 'f', n, 64)
	v, _ := strconv.ParseFloat(s, 64)
	return v
}

func roundMap(m map[string]float64, n int) map[string]float64 {
	out := make(map[string]float64, len(m))
	for k, v := range m {
		out[k] = round(v, n)
	}
	return out
}
