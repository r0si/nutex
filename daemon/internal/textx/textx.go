// Package textx 把响应正文按它自己声明的字符集还原成 UTF-8。
//
// 为什么需要它：国内站大量用 GBK/GB2312/gb18030 输出 HTML。
// 直接把字节当 UTF-8 用，`<title>` 会变成「ħ\ufffd޵\ufffdͼ」这种乱码 ——
// 资产画像里最关键的一栏（站点标题）等于没有，判断「200 回落首页」
// 这种靠标题的判据也跟着失效。
//
// 判定顺序（先便宜后昂贵，且只在必要时才做转换）：
//  1. 正文本身就合法 UTF-8 → 原样返回（绝大多数目标走到这里就结束）；
//  2. Content-Type 里的 charset；
//  3. 正文前 2KB 的 <meta charset> / <meta http-equiv=content-type>；
//  4. 都没有 → 按 gb18030 兜底（国内站概率最高），失败则做无损替换。
package textx

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	"golang.org/x/text/transform"
)

// MetaCharset 从正文头部抓 <meta charset> / <meta http-equiv content-type>。
func MetaCharset(body []byte) string {
	head := body
	if len(head) > 2048 {
		head = head[:2048]
	}
	low := bytes.ToLower(head)
	if i := bytes.Index(low, []byte("charset=")); i >= 0 {
		rest := head[i+len("charset="):]
		if len(rest) > 64 {
			rest = rest[:64]
		}
		rest = bytes.TrimLeft(rest, ` "'`)
		end := 0
		for end < len(rest) {
			c := rest[end]
			if c == '"' || c == '\'' || c == ';' || c == '>' || c == ' ' || c == '\t' {
				break
			}
			end++
		}
		return strings.ToLower(string(rest[:end]))
	}
	return ""
}

// Charset 解析 Content-Type 的 charset= 参数。
func Charset(contentType string) string {
	low := strings.ToLower(contentType)
	i := strings.Index(low, "charset=")
	if i < 0 {
		return ""
	}
	v := contentType[i+len("charset="):]
	v = strings.TrimLeft(v, ` "'`)
	end := 0
	for end < len(v) {
		c := v[end]
		if c == '"' || c == '\'' || c == ';' || c == ' ' || c == '\t' {
			break
		}
		end++
	}
	return strings.ToLower(v[:end])
}

// ToUTF8 尽最大努力把正文还原成 UTF-8 文本。
func ToUTF8(body []byte, contentType string) string {
	if len(body) == 0 {
		return ""
	}
	if utf8.Valid(body) {
		return string(body)
	}
	cs := Charset(contentType)
	if cs == "" || cs == "utf-8" || cs == "utf8" {
		cs = MetaCharset(body)
	}
	switch cs {
	case "gbk", "gb2312", "gb18030", "x-gbk", "cp936":
		if out, err := decode(body, simplifiedchinese.GB18030); err == nil {
			return string(out)
		}
	case "big5", "big-5", "cp950":
		if out, err := decode(body, traditionalchinese.Big5); err == nil {
			return string(out)
		}
	}
	// 没有声明或声明不可用：先试 gb18030（国内中文站最常见），
	// 也覆盖了「gbk 内容但忘了写 charset」的情况。
	if out, err := decode(body, simplifiedchinese.GB18030); err == nil {
		return string(out)
	}
	return string(bytes.ToValidUTF8(body, []byte("?")))
}

func decode(body []byte, enc encoding.Encoding) ([]byte, error) {
	out, _, err := transform.Bytes(enc.NewDecoder(), body)
	return out, err
}
