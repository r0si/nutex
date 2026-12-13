// Package report 负责把 Exchange 渲染成人读得懂的形态。
//
// 报文查看器要的不是 JSON —— 安全测试员习惯看 Burp 那种原始 HTTP 文本。
// 直接看 JSON 会丢掉头顺序、大小写和正文编码，排查问题时很别扭。
package report

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"nutex/daemon/internal/model"
)

// MaxBodyRender 单次渲染的正文上限。再大就截断 ——
// 浏览器 DOM 顶不住几 MB 的 <pre>，而人眼也看不过来。
const MaxBodyRender = 256 * 1024

// RequestLine 还原成 "GET /path?q=1 HTTP/1.1" 形式（Burp 风格）。
func RequestLine(ex model.Exchange) string {
	method := ex.Req.Method
	if method == "" {
		method = "GET"
	}
	target := "/"
	if u, err := url.Parse(ex.Req.URL); err == nil {
		target = u.RequestURI()
		if target == "" {
			target = "/"
		}
	}
	return method + " " + target + " HTTP/1.1"
}

// RequestRaw 渲染完整请求文本。
func RequestRaw(ex model.Exchange) string {
	var b strings.Builder
	b.WriteString(RequestLine(ex))
	b.WriteString("\n")

	host := ""
	if u, err := url.Parse(ex.Req.URL); err == nil {
		host = u.Host
	}
	headers := ex.Req.Headers
	if _, ok := lookupHeader(headers, "Host"); !ok && host != "" {
		b.WriteString("Host: " + host + "\n")
	}
	for _, k := range sortedKeys(headers) {
		b.WriteString(k + ": " + headers[k] + "\n")
	}
	b.WriteString("\n")
	if len(ex.Req.Body) > 0 {
		body := ex.Req.Body
		if len(body) > MaxBodyRender {
			body = body[:MaxBodyRender]
			b.Write(body)
			b.WriteString("\n\n… (请求正文已截断，原始 " + fmt.Sprint(len(ex.Req.Body)) + " 字节)")
		} else {
			b.Write(body)
		}
	}
	return b.String()
}

// StatusLine 还原成 "HTTP/1.1 200 OK" 形式。
func StatusLine(ex model.Exchange) string {
	return fmt.Sprintf("HTTP/1.1 %d %s", ex.Resp.Status, httpStatusText(ex.Resp.Status))
}

// ResponseRaw 渲染完整响应文本。
func ResponseRaw(ex model.Exchange) string {
	var b strings.Builder
	b.WriteString(StatusLine(ex))
	b.WriteString("\n")

	headers := ex.Resp.Headers
	for _, k := range sortedKeys(headers) {
		b.WriteString(canonicalHeader(k) + ": " + headers[k] + "\n")
	}
	if _, ok := lookupHeader(headers, "Content-Length"); !ok && ex.Size() > 0 {
		b.WriteString(fmt.Sprintf("Content-Length: %d\n", ex.Size()))
	}
	b.WriteString("\n")

	body := ex.Resp.Body
	if len(body) == 0 {
		return b.String()
	}
	truncated := len(body) > MaxBodyRender
	if truncated {
		body = body[:MaxBodyRender]
	}
	text := string(body)
	// 二进制内容不硬塞进 <pre>，给个说明就行
	if isBinary(body) {
		b.WriteString(fmt.Sprintf("… (二进制内容，%d 字节，前 16 字节: % x)", ex.Size(), firstN(body, 16)))
	} else {
		b.WriteString(text)
		if truncated {
			b.WriteString(fmt.Sprintf("\n\n… (正文已截断，原始 %d 字节)", ex.Size()))
		}
	}
	return b.String()
}

// ─────────────────────────────────────────── 辅助

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return strings.ToLower(keys[i]) < strings.ToLower(keys[j])
	})
	return keys
}

func lookupHeader(m map[string]string, name string) (string, bool) {
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

// canonicalHeader 头名首字母大写（存储时是小写）。
func canonicalHeader(k string) string {
	parts := strings.Split(k, "-")
	for i, p := range parts {
		if p == "" {
			continue
		}
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, "-")
}

func isBinary(b []byte) bool {
	n := len(b)
	if n > 512 {
		n = 512
	}
	for i := 0; i < n; i++ {
		if b[i] == 0 {
			return true
		}
	}
	return false
}

func firstN(b []byte, n int) []byte {
	if len(b) < n {
		return b
	}
	return b[:n]
}

func httpStatusText(code int) string {
	text := map[int]string{
		200: "OK", 201: "Created", 202: "Accepted", 204: "No Content",
		301: "Moved Permanently", 302: "Found", 303: "See Other",
		304: "Not Modified", 307: "Temporary Redirect", 308: "Permanent Redirect",
		400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
		405: "Method Not Allowed", 406: "Not Acceptable", 409: "Conflict",
		410: "Gone", 413: "Payload Too Large", 415: "Unsupported Media Type",
		422: "Unprocessable Entity", 429: "Too Many Requests",
		500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway",
		503: "Service Unavailable", 504: "Gateway Timeout",
	}
	if t, ok := text[code]; ok {
		return t
	}
	if code == 0 {
		return "(no response)"
	}
	return ""
}
