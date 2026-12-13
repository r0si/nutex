// Package session 从已捕获的流量里自动发现认证身份（角色）。
//
// 越权测试的前提是"至少两个身份"。真实项目里操作员往往只登录了一个账号，
// 所以发现逻辑要能：
//  1. 认出哪些头是认证态（会话 cookie / Bearer / 自定义 token）
//  2. 按认证指纹把请求分组，一个指纹 = 一个角色
//  3. 指纹只取**会话相关的 cookie**，忽略 _ga / lang 这类噪声
//
// 这条链路不联网、不需要用户输入。发现不到两个身份时，CLI 会明确告诉操作员
// "用第二个账号再登录一次"，而不是静默跳过越权测试。
package session

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/requester"
)

// authHeaderNames 可能承载认证态的头（小写）。
var authHeaderNames = []string{
	"authorization", "cookie", "x-auth-token", "x-api-key",
	"x-access-token", "x-session-id", "x-csrf-token",
}

// sessionCookieRe 会话类 cookie 的名字特征。
var sessionCookieRe = regexp.MustCompile(`(?i)(sess|sid|auth|token|jwt|remember|login|user|uid|pass|key|csrf|xsrf)`)

// noiseCookieRe 明确的噪声 cookie（统计/偏好），即使名字命中特征也排除。
var noiseCookieRe = regexp.MustCompile(`(?i)^(_ga|_gid|_gat|_fbp|_hjid|_clck|_clsk|lang|locale|theme|tz|timezone|currency)$`)

// get 大小写无关地取头值（HTTP 头名不区分大小写）。
func get(h map[string]string, name string) (string, bool) {
	if v, ok := h[name]; ok && v != "" {
		return v, true
	}
	for k, v := range h {
		if strings.EqualFold(k, name) && v != "" {
			return v, true
		}
	}
	return "", false
}

// fingerprint 计算一条请求的认证指纹，附带该身份实际需要的头。
//
// 返回值 ok=false 表示这条请求没有任何认证态（匿名流量）。
func fingerprint(h map[string]string) (string, map[string]string, bool) {
	keep := map[string]string{}
	var parts []string

	if raw, ok := get(h, "cookie"); ok {
		var sess []string
		for _, item := range strings.Split(raw, ";") {
			item = strings.TrimSpace(item)
			name, _, found := strings.Cut(item, "=")
			if !found {
				continue
			}
			name = strings.TrimSpace(name)
			if noiseCookieRe.MatchString(name) {
				continue
			}
			if sessionCookieRe.MatchString(name) {
				sess = append(sess, item)
			}
		}
		sort.Strings(sess)
		if len(sess) > 0 {
			val := strings.Join(sess, "; ")
			keep["Cookie"] = val
			parts = append(parts, "ck:"+hash(val))
		}
	}

	for _, name := range authHeaderNames {
		if name == "cookie" {
			continue
		}
		if v, ok := get(h, name); ok {
			keep[canonical(name)] = v
			parts = append(parts, name+":"+hash(v))
		}
	}

	if len(parts) == 0 {
		return "", nil, false
	}
	sort.Strings(parts)
	return strings.Join(parts, "|"), keep, true
}

// Ident 一个被发现的身份。
type Ident struct {
	Role       string            `json:"role"`
	Headers    map[string]string `json:"headers"`
	Samples    int               `json:"samples"`
	FirstURL   string            `json:"first_url"`
	Hint       string            `json:"hint,omitempty"`
}

// Session 转成 Requester 认识的结构。
func (i Ident) Session() requester.Session {
	return requester.Session{Role: i.Role, Headers: i.Headers}
}

// Discover 从观测流量里聚合出认证身份。
//
// minSamples 用来过滤偶发指纹（比如一次性 token）：默认为 2。
func Discover(exchanges []model.Exchange, minSamples int) []Ident {
	if minSamples <= 0 {
		minSamples = 2
	}
	type bucket struct {
		headers map[string]string
		n       int
		first   string
	}
	seen := map[string]*bucket{}
	for _, ex := range exchanges {
		fp, keep, ok := fingerprint(ex.Req.Headers)
		if !ok {
			continue
		}
		b, ok := seen[fp]
		if !ok {
			b = &bucket{headers: keep, first: ex.Req.URL}
			seen[fp] = b
		}
		b.n++
	}

	// 稳定性排序：出现次数多的在前，其次按指纹字典序（保证可复现）
	type kv struct {
		fp string
		b  *bucket
	}
	list := make([]kv, 0, len(seen))
	for fp, b := range seen {
		if b.n >= minSamples {
			list = append(list, kv{fp, b})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].b.n != list[j].b.n {
			return list[i].b.n > list[j].b.n
		}
		return list[i].fp < list[j].fp
	})

	out := make([]Ident, 0, len(list))
	for i, e := range list {
		out = append(out, Ident{
			Role:     fmt.Sprintf("role%d", i+1),
			Headers:  e.b.headers,
			Samples:  e.b.n,
			FirstURL: e.b.first,
			Hint:     describe(e.b.headers),
		})
	}
	return out
}

// describe 给操作员看的一行摘要（脱敏：只显示前 6 位）。
func describe(h map[string]string) string {
	var parts []string
	if c, ok := h["Cookie"]; ok {
		names := []string{}
		for _, item := range strings.Split(c, ";") {
			name, val, _ := strings.Cut(strings.TrimSpace(item), "=")
			names = append(names, name+"="+mask(val))
		}
		parts = append(parts, strings.Join(names, ";"))
	}
	if a, ok := h["Authorization"]; ok {
		scheme, _, _ := strings.Cut(a, " ")
		parts = append(parts, scheme+" "+mask(a))
	}
	return strings.Join(parts, " / ")
}

func mask(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ' '); i >= 0 && i < 12 { // "Bearer xxx"
		v = v[i+1:]
	}
	if len(v) <= 8 {
		return "…"
	}
	return v[:6] + "…"
}

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

func canonical(lower string) string {
	switch lower {
	case "authorization":
		return "Authorization"
	case "x-auth-token":
		return "X-Auth-Token"
	case "x-api-key":
		return "X-Api-Key"
	case "x-access-token":
		return "X-Access-Token"
	case "x-session-id":
		return "X-Session-Id"
	case "x-csrf-token":
		return "X-CSRF-Token"
	}
	return lower
}

// Pick 返回用于反证/正证的一个角色对（确定性，不随机）。
func Pick(ids []Ident) (a, b Ident, ok bool) {
	if len(ids) < 2 {
		return Ident{}, Ident{}, false
	}
	return ids[0], ids[1], true
}

// Match 判断一条请求的认证态属于哪个已知身份。
// 越权测试里这一步很关键：必须知道"样本资源是谁的"，否则方向会反。
func Match(h map[string]string, ids []Ident) (Ident, bool) {
	fp, _, ok := fingerprint(h)
	if !ok {
		return Ident{}, false
	}
	for _, id := range ids {
		want, _, ok := fingerprint(id.Headers)
		if ok && want == fp {
			return id, true
		}
	}
	return Ident{}, false
}

// Other 返回除 except 之外的第一个身份（确定性顺序）。
func Other(ids []Ident, except string) (Ident, bool) {
	for _, id := range ids {
		if id.Role != except {
			return id, true
		}
	}
	return Ident{}, false
}
