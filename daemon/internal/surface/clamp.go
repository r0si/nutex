package surface

import (
	"net/url"
	"strings"
)

// ClampToOrigin 把模型给出的 URL 收敛到目标同源。
//
// 返回 (url, true) 表示放行；(「」, false) 表示拒绝。
// 所有出站 URL 都先过这里，再由 Requester 过 ScopeGuard —— 两道校验各管一段：
// 这一道保证「模型不会把请求发到别的域名」，下一道保证「别的域名确实没被授权」。
//
// 相对路径拼到 scheme://host 根上，而不是拼到 target 的路径上：
// 目标首页是 /login 时，"/users" 拼成 /login/users 会得到一串 SPA 回落假象（实测踩过）。
func ClampToOrigin(target, raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	base, err := url.Parse(target)
	if err != nil || base.Host == "" {
		return "", false
	}
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") {
		return base.Scheme + "://" + base.Host + raw, true
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	// 协议相对（//host/path）在这里无法判断意图，直接拒绝：
	// 它到底是 http 还是 https 由浏览器决定，工具里没有这个上下文。
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", false
	}
	if !strings.EqualFold(u.Host, base.Host) {
		return "", false
	}
	return raw, true
}
