// Package requester 是**唯一**合法的出站通道（架构红线 R2）。
//
// 任何插件、工具 adapter、浏览器驱动都必须经过它。它负责：
//
//	ScopeGuard → Policy → RateLimiter → CircuitBreaker → Audit → 逐跳重定向校验
//
// 这条链路存在的意义：加了新工具不会多一个绕过校验的口子；
// 审计能回答"这 8 万条请求里哪一条越界了"；折叠层能拿到完整流量而不是工具自己的日志。
package requester

import (
	"bytes"
	"sort"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/scope"
)

// DefaultUA 默认 UA。真实项目按目标指纹轮换。
const DefaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

const browserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9," +
	"image/avif,image/webp,image/apng,*/*;q=0.8"

// browserHeaders 一套最小但完整的浏览器特征头。
//
// 这不是"绕过防护"，是让 HTTP 客户端表现得像正常浏览器 ——
// 少了 Sec-Fetch-* / sec-ch-ua，Cloudflare 这类前置会把请求判成脚本，
// 返回精简页面或直接 tarpit 到超时。实测：补全之后同一目标从
// "1 条成功 / 3 条超时"变成 "4/4 成功，且拿到完整 33–66KB 页面"。
func browserHeaders() map[string]string {
	return map[string]string{
		"User-Agent":                DefaultUA,
		"Accept":                    browserAccept,
		"Accept-Language":           "zh-CN,zh;q=0.9,en;q=0.8",
		"Accept-Encoding":           "identity", // 不让 Transport 自动加 gzip 并解压
		"sec-ch-ua":                 `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`,
		"sec-ch-ua-mobile":          "?0",
		"sec-ch-ua-platform":        `"Windows"`,
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "none",
		"Sec-Fetch-User":            "?1",
		"Upgrade-Insecure-Requests": "1",
	}
}

// Session 认证态。越权测试的前提是有多个身份。
type Session struct {
	Role    string            `json:"role"`
	Headers map[string]string `json:"headers"`
}

// AuditSink 审计落盘接口。生产环境由 daemon 持有只追加句柄。
type AuditSink interface {
	Write(model.AuditRecord)
}

// MemAudit 内存审计（测试/演示用，也是默认落点）。
type MemAudit struct {
	mu      sync.Mutex
	Records []model.AuditRecord
}

func (m *MemAudit) Write(r model.AuditRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Records = append(m.Records, r)
}

func (m *MemAudit) Snapshot() []model.AuditRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]model.AuditRecord, len(m.Records))
	copy(out, m.Records)
	return out
}

// rateLimiter 按 host 的令牌桶（标准库实现，避免外部依赖）。
type rateLimiter struct {
	mu     sync.Mutex
	rps    float64
	tokens map[string]float64
	last   map[string]time.Time
}

func newRateLimiter(rps float64) *rateLimiter {
	if rps <= 0 {
		rps = 8
	}
	return &rateLimiter{rps: rps, tokens: map[string]float64{}, last: map[string]time.Time{}}
}

func (r *rateLimiter) acquire(host string) {
	for {
		r.mu.Lock()
		now := time.Now()
		last, ok := r.last[host]
		if !ok {
			last = now
		}
		tok := r.tokens[host] + now.Sub(last).Seconds()*r.rps
		burst := r.rps
		if burst < 1 {
			burst = 1
		}
		if tok > burst {
			tok = burst
		}
		r.last[host] = now
		if tok >= 1 {
			r.tokens[host] = tok - 1
			r.mu.Unlock()
			return
		}
		r.tokens[host] = tok
		wait := time.Duration((1 - tok) / r.rps * float64(time.Second))
		r.mu.Unlock()
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		time.Sleep(wait)
	}
}

func (r *rateLimiter) throttle(f float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rps *= f
	if r.rps < 0.5 {
		r.rps = 0.5
	}
}

// Breaker 熔断器：目标被打挂时立刻停手。渗透测试最怕这个。
type Breaker struct {
	mu         sync.Mutex
	window     int
	maxErrRate float64
	maxConsec  int
	results    []bool
	consec     int
	Tripped    bool
	Reason     string
}

func NewBreaker(window int) *Breaker {
	if window <= 0 {
		window = 100
	}
	return &Breaker{window: window, maxErrRate: 0.2, maxConsec: 10}
}

// Reset 清空窗口与跳闸状态。
//
// 采集阶段和探测阶段的"失败"含义不同：爬虫遇到死链、旧链接、被 302 到
// 登录页的资源都是常态，不该让它们影响后续探测的熔断判断。
func (b *Breaker) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.results = nil
	b.consec = 0
	b.Tripped = false
	b.Reason = ""
}

func (b *Breaker) Guard() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.Tripped {
		return fmt.Errorf("circuit open: %s", b.Reason)
	}
	return nil
}

func (b *Breaker) Record(ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.results = append(b.results, ok)
	if len(b.results) > b.window {
		b.results = b.results[1:]
	}
	if ok {
		b.consec = 0
	} else {
		b.consec++
	}
	if b.consec >= b.maxConsec {
		b.Tripped = true
		b.Reason = fmt.Sprintf("%d consecutive errors", b.consec)
	}
	var errs int
	for _, r := range b.results {
		if !r {
			errs++
		}
	}
	// 样本太少时错误率没有统计意义：14 个请求里失败 4 个就是 28%，
	// 但这些失败往往集中在少数 404/旧链接上，据此熔断会误杀整轮扫描。
	// 实测：Discuz 站点爬取阶段就被这么停过一次。
	const minSamples = 20
	if len(b.results) >= minSamples && float64(errs)/float64(len(b.results)) > b.maxErrRate {
		b.Tripped = true
		b.Reason = fmt.Sprintf("error ratio > %.0f%%", b.maxErrRate*100)
	}
}

func (b *Breaker) Stats() map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	var errs int
	for _, r := range b.results {
		if !r {
			errs++
		}
	}
	ratio := 0.0
	if len(b.results) > 0 {
		ratio = float64(errs) / float64(len(b.results))
	}
	return map[string]any{"samples": len(b.results), "error_ratio": ratio,
		"tripped": b.Tripped, "reason": b.Reason}
}

// Requester 单一出口。
type Requester struct {
	Scope     *scope.Guard
	Policy    *policy.Engine
	Audit     AuditSink
	Breaker   *Breaker
	Rate      *rateLimiter
	Client    *http.Client
	Sessions  map[string]Session
	// Default 默认身份。注入登录态之后，没有显式指定 SessionID 的请求
	// 自动带上它 —— 否则"注入 Cookie"只对越权执行器生效，爬虫和 agent
	// 的请求仍然是匿名的（实测：注入后 replay spacecp 拿到的还是游客页）。
	// 显式 SessionID="none" 可以强制匿名，用于对照"未登录能看到什么"。
	Default   string
	MaxHops   int
	// Timeout 单次请求超时。WAF 常见的 tarpit 会让请求挂到超时，
	// 所以这个值直接决定"被挡时磨多久"，不宜过长。
	Timeout time.Duration
	// OnExchange 每落一条流量回调一次（落盘 / 推前端 / 喂折叠层）。
	// 返回值是存储行号，回填到内存副本上 —— 界面靠它从结论跳到报文。
	// 在锁外调用，回调里可以安全地做 IO。
	OnExchange func(model.Exchange) int64
	mu        sync.Mutex
	exchanges []model.Exchange
}

// New 组装数据平面。
func New(g *scope.Guard, p *policy.Engine, audit AuditSink) *Requester {
	if audit == nil {
		audit = &MemAudit{}
	}
	rps := g.Manifest().MaxRPS
	if p != nil && p.Policy().MaxRPS > 0 && p.Policy().MaxRPS < rps {
		rps = p.Policy().MaxRPS
	}
	return &Requester{
		Scope:    g,
		Policy:   p,
		Audit:    audit,
		Breaker:  NewBreaker(100),
		Rate:     newRateLimiter(rps),
		Sessions: map[string]Session{},
		MaxHops:  5,
		Timeout:  10 * time.Second,
		Client: &http.Client{
			Timeout: 10 * time.Second,
			// 不自动跟随重定向：每一跳都必须自己校验（防 302 跳出授权范围）
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				MaxIdleConns:        64,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     30 * time.Second,
				// 出站代理：很多目标只对特定出口放行（Cloudflare 地域、机房 IP 段）。
				// 读 HTTPS_PROXY / HTTP_PROXY / ALL_PROXY，NO_PROXY 里的地址照旧直连，
				// 所以本地靶场（127.0.0.1）不会被绕进代理。
				Proxy: http.ProxyFromEnvironment,
				// 关掉自动压缩：我们自己声明 identity，避免 Transport 偷偷加 gzip
				// 让请求特征和浏览器不一致。
				DisableCompression: true,
				// 强制 HTTP/1.1：很多 WAF 对 HTTP/2 + Go 默认 TLS 指纹的 bot 评分更高，
				// 会返回精简页或直接 tarpit。降级到 1.1 能显著改善采集质量。
				ForceAttemptHTTP2: false,
				TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // 测试自签证书
			},
		},
	}
}

// AddSession 注册认证态。
func (r *Requester) AddSession(s Session) { r.Sessions[s.Role] = s }

// SetDefaultRole 设置默认身份（空串表示回到匿名）。
func (r *Requester) SetDefaultRole(role string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Default = role
}

// DefaultRole 当前默认身份。
func (r *Requester) DefaultRole() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.Default
}

// SessionHeaders 返回某个身份携带的头（副本，供去重比较）。
func (r *Requester) SessionHeaders(role string) map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.Sessions[role]
	if !ok {
		return nil
	}
	out := make(map[string]string, len(s.Headers))
	for k, v := range s.Headers {
		out[k] = v
	}
	return out
}

// SessionIdentity 身份指纹：同一个用户换个角色名也还是同一个人。
func (r *Requester) SessionIdentity(role string) string {
	return IdentityKey(r.SessionHeaders(role))
}

// Session 取某个已注册身份。
func (r *Requester) Session(role string) (Session, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.Sessions[role]
	return s, ok
}

// volatileCookies 与「是谁」无关的 Cookie。
//
// Discuz 实测：同一个号的两个会话，只差 discuz_2132_sid（以及 lastvisit 之类的活动记录），
// auth 完全一样。把它们算成两个身份，越权对照就会得出「自己和自己相似度 1.00」的假洞。
var volatileCookies = map[string]bool{
	"sid": true,
	"lastvisit": true, "lastact": true, "lastcheckfeed": true, "lip": true,
	"st_t": true, "st_p": true, "viewid": true, "visitedfid": true, "nofavfid": true,
	"seccode": true, "ulastactivity": true, "forum_lastvisit": true,
	"home_diymode": true, "sendmail": true, "checkpm": true, "noticetitle": true,
	"lastactivity": true, "lastposition": true,
}

// IdentityKey 从认证头里算出「这是谁」。
//
// 规则：
//  1. 有 Authorization 就用它；
//  2. 否则看 Cookie：先剔掉易变项（sid / lastvisit / lip …）；
//  3. 剩下里如果有 auth/token/jwt 类，就只用它们 —— 这类才是身份凭证；
//  4. 都没有就退回剩下的全部 Cookie。
//
// 返回空字符串表示「没有身份信息」，调用方不应把它当成一个身份。
func IdentityKey(headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	if auth := headerCI(headers, "Authorization"); auth != "" {
		return "authorization:" + strings.TrimSpace(auth)
	}
	raw := headerCI(headers, "Cookie")
	if raw == "" {
		return ""
	}
	type kv struct{ k, v string }
	var auths []kv
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		i := strings.Index(part, "=")
		if i <= 0 {
			continue
		}
		k, v := strings.TrimSpace(part[:i]), strings.TrimSpace(part[i+1:])
		lk := strings.ToLower(k)
		if isVolatileCookie(lk) {
			continue
		}
		if strings.Contains(lk, "auth") || strings.Contains(lk, "token") || strings.Contains(lk, "sess") ||
			strings.Contains(lk, "jwt") || strings.Contains(lk, "session") {
			auths = append(auths, kv{k, v})
		}
	}
	// 只有 auth/token/jwt/session 类 Cookie 才算身份；
	// theme / lang / _ga 这类偏好项不是"谁"，不能拿来当身份比对。
	use := auths
	if len(use) == 0 {
		return ""
	}
	sort.Slice(use, func(i, j int) bool { return use[i].k < use[j].k })
	var b strings.Builder
	for _, x := range use {
		b.WriteString(x.k)
		b.WriteString("=")
		b.WriteString(x.v)
		b.WriteString(";")
	}
	return b.String()
}

// isVolatileCookie 这个 Cookie 名是否与"是谁"无关（会话 id、活动时间、上次访问…）。
func isVolatileCookie(name string) bool {
	lk := strings.ToLower(strings.TrimSpace(name))
	return volatileCookies[lk] || strings.HasPrefix(lk, "ck_timeout") ||
		strings.HasSuffix(lk, "_sid") || strings.HasSuffix(lk, "_lastvisit")
}

// MinimizeCookie 删掉易变 Cookie，只留身份凭证和它的配套项。
//
// 为什么要这一步：操作员从浏览器复制 Cookie 时，往往把 sid / lastvisit / lip
// 一起带进来。这些值一旦和服务端当前状态不一致（换 IP、放久了、开了新标签页），
// Discuz 会判成"新会话" —— 实测完整 Cookie 集里 spacecp 变成提示页，
// 只留 auth + saltkey 反而能正常登录。
//
// 注意不能"只留 auth 类"：Discuz 的 saltkey 不属于 auth/token，但少了它同样登不上。
// 所以规则是"删易变项"，不是"删非认证项"。
func MinimizeCookie(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parts := strings.Split(raw, ";")
	kept := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		i := strings.Index(part, "=")
		if i <= 0 {
			continue
		}
		if isVolatileCookie(part[:i]) {
			continue
		}
		kept = append(kept, part)
	}
	if len(kept) == 0 {
		// 全是易变项时不要返回空 —— 宁可原样带去，也别把会话弄丢
		return raw
	}
	return strings.Join(kept, "; ")
}

func headerCI(h map[string]string, key string) string {
	if v, ok := h[key]; ok {
		return v
	}
	for k, v := range h {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

// SessionRoles 返回已注册的身份名（排序，保证显示稳定）。
func (r *Requester) SessionRoles() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.Sessions))
	for k := range r.Sessions {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// SessionHeaderNames 某个身份带了哪些头（不含值）。
func (r *Requester) SessionHeaderNames(role string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.Sessions[role]
	if !ok {
		return nil
	}
	out := make([]string, 0, len(s.Headers))
	for k := range s.Headers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RequestCount 已发出的请求总数（含重定向的每一跳）。
func (r *Requester) RequestCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.exchanges)
}

// Exchanges 返回本次运行捕获的全部流量。
func (r *Requester) Exchanges() []model.Exchange {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]model.Exchange, len(r.exchanges))
	copy(out, r.exchanges)
	return out
}

// Send 发出一跳或多跳请求，返回最终 Exchange。
func (r *Requester) Send(req model.Request) (model.Exchange, error) {
	cur := req
	for hop := 0; ; hop++ {
		ex, err := r.sendOnce(cur)
		if err != nil {
			return ex, err
		}
		if ex.Resp.Status < 300 || ex.Resp.Status >= 400 {
			return ex, nil
		}
		loc := ex.Resp.Header("location")
		if loc == "" {
			return ex, nil
		}
		if hop >= r.MaxHops {
			r.audit(model.AuditRecord{Actor: "requester", Action: "redirect_limit",
				URL: cur.URL, Verdict: "stop"})
			return ex, nil
		}
		next, err := resolveRef(cur.URL, loc)
		if err != nil {
			return ex, nil
		}
		if err := r.Scope.Check(next); err != nil {
			r.audit(model.AuditRecord{Actor: "requester", Action: "redirect_blocked",
				URL: cur.URL, Verdict: "deny", Rule: err.Error(),
				Detail: map[string]string{"next": next}})
			return ex, nil // 停在上一跳，绝不跟出去
		}
		r.audit(model.AuditRecord{Actor: "requester", Action: "redirect_follow",
			URL: cur.URL, Verdict: "allow", Detail: map[string]string{"next": next}})
		n := cur.Clone()
		n.URL = next
		if ex.Resp.Status == 301 || ex.Resp.Status == 302 || ex.Resp.Status == 303 {
			n.Method = http.MethodGet
			n.Body = nil
		}
		cur = n
	}
}

// SendOnce 只发一跳，不跟随重定向。
// 代理层必须用这个：浏览器自己会跟 302，代理跟了就是重复请求 + 污染流量。
func (r *Requester) SendOnce(req model.Request) (model.Exchange, error) {
	return r.sendOnce(req)
}

func (r *Requester) sendOnce(req model.Request) (model.Exchange, error) {
	// ① Scope —— 硬门
	if err := r.Scope.Check(req.URL); err != nil {
		r.audit(model.AuditRecord{Actor: "requester", Action: "http_send", Method: req.Method,
			URL: req.URL, Hypothesis: req.HypothesisID, Risk: req.Risk,
			Verdict: "deny", Rule: err.Error()})
		return model.Exchange{}, err
	}
	// ② Policy —— 动作裁决
	if r.Policy != nil {
		if d := r.Policy.Decide(req); !d.Allow {
			r.audit(model.AuditRecord{Actor: "requester", Action: "http_send", Method: req.Method,
				URL: req.URL, Hypothesis: req.HypothesisID, Risk: req.Risk,
				Verdict: "deny", Rule: d.Rule,
				Detail: map[string]string{"reason": d.Reason}})
			return model.Exchange{}, &policyDenied{d.Reason}
		}
	}
	// ③ 会话注入
	//
	// 优先级：请求显式指定的 SessionID > 默认身份 > 匿名。
	// SessionID="none" 是"强制匿名"的哨兵值 —— 测"未登录能不能看"时用得上。
	role := req.SessionID
	if role == "" {
		role = r.Default
	}
	if role == "none" || role == "-" {
		role = ""
	}
	if s, ok := r.Sessions[role]; ok && role != "" {
		if req.Headers == nil {
			req.Headers = map[string]string{}
		}
		for k, v := range s.Headers {
			if _, exists := req.Headers[k]; !exists {
				req.Headers[k] = v
			}
		}
	}
	// ④ 限速
	host := hostOf(req.URL)
	r.Rate.acquire(host)
	// ⑤ 熔断
	if err := r.Breaker.Guard(); err != nil {
		return model.Exchange{}, err
	}
	// ⑥ 审计（发之前写，崩溃也有记录）
	r.audit(model.AuditRecord{Actor: "requester", Action: "http_send", Method: req.Method,
		URL: req.URL, Hypothesis: req.HypothesisID, Risk: req.Risk, Verdict: "allow"})

	// ⑦ 真正发出
	httpReq, err := http.NewRequest(req.Method, req.URL, bytes.NewReader(req.Body))
	if err != nil {
		return model.Exchange{}, err
	}
	for k, v := range browserHeaders() {
		httpReq.Header.Set(k, v)
	}
	// 同源 Referer：直接访问 vs 站内跳转，在 WAF 眼里是两种行为
	if _, ok := req.Headers["Referer"]; !ok {
		if u, err := url.Parse(req.URL); err == nil {
			httpReq.Header.Set("Referer", u.Scheme+"://"+u.Host+"/")
			if u.Path == "/" || u.Path == "" {
				httpReq.Header.Del("Referer")
			}
		}
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}
	if req.Body != nil {
		if httpReq.Header.Get("Content-Type") == "" {
			httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		httpReq.Header.Set("Accept", "*/*")
	}

	t0 := time.Now()
	resp, err := r.Client.Do(httpReq)
	lat := time.Since(t0).Milliseconds()
	if err != nil {
		r.Breaker.Record(false)
		ex := model.Exchange{Req: req, Resp: model.Response{Status: 0, LatencyMs: lat, URL: req.URL,
			Body: []byte(err.Error()), Bytes: len(err.Error())}, Via: "requester", TS: time.Now()}
		return r.appendExchange(ex), nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	headers := map[string]string{}
	for k, v := range resp.Header {
		if len(v) > 0 {
			headers[strings.ToLower(k)] = v[0]
		}
	}
	// 健康判据是"有没有收到 HTTP 响应"，不是状态码高低。
	// 5xx 说明服务还在正常应答（只是这个请求失败了），把它算成"目标不健康"
	// 会让熔断器在正常的错误页面前误跳 —— 实测中 SSRF 靶点的 502 就把整个扫描停了。
	r.Breaker.Record(true)
	via := req.Via
	if via == "" {
		via = "requester"
	}
	ex := model.Exchange{
		Req:  req,
		Resp: model.Response{Status: resp.StatusCode, Headers: headers, Body: body,
			Bytes: len(body), LatencyMs: lat, URL: req.URL},
		Via: via,
		TS:  time.Now(),
	}
	return r.appendExchange(ex), nil
}

// appendExchange 记录一条流量并回填存储行号。
//
// 返回回填后的副本 —— 调用方（执行器）拿到的 Exchange 必须带 Seq，
// 否则 orchestrator 生成的 Finding 里 evidence_seq 全是空，
// 界面就跳不到报文。这个坑踩过一次。
func (r *Requester) appendExchange(ex model.Exchange) model.Exchange {
	r.mu.Lock()
	r.exchanges = append(r.exchanges, ex)
	idx := len(r.exchanges) - 1
	r.mu.Unlock()

	if r.OnExchange != nil {
		if seq := r.OnExchange(ex); seq > 0 {
			ex.Seq = seq
			r.mu.Lock()
			if idx < len(r.exchanges) {
				r.exchanges[idx].Seq = seq
			}
			r.mu.Unlock()
		}
	}
	return ex
}

func (r *Requester) audit(rec model.AuditRecord) {
	if rec.TS.IsZero() {
		rec.TS = time.Now()
	}
	if r.Audit != nil {
		r.Audit.Write(rec)
	}
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Host
}

func resolveRef(base, ref string) (string, error) {
	b, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	ru, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	return b.ResolveReference(ru).String(), nil
}

// policyDenied 策略拒绝错误。
type policyDenied struct{ reason string }

func (p *policyDenied) Error() string { return "policy denied: " + p.reason }

// IsPolicyDenied 判断错误是否为策略拒绝。
func IsPolicyDenied(err error) bool {
	_, ok := err.(*policyDenied)
	return ok
}
