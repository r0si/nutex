// Package filter 实现流量列表的过滤表达式。
//
// 简单子串匹配在几百条流量时够用，上千条就不好使了——
// 想找"状态 5xx 且响应体大于 1KB 的 POST"时，只能靠肉眼翻。
//
// 语法（参考 Caido / Burp 的习惯，但更克制，只做 AND）：
//
//	status:200          精确匹配
//	status:2xx          按百位匹配
//	status:>=400        比较
//	size>1000           字节数比较
//	method:POST
//	via:proxy
//	url:/api/           子串
//	url~/invoice\?id/   正则
//	-status:404         前缀 - 表示取反
//
// 多个条件用空格分隔，全部满足才命中（AND）。不做 OR —— 真需要时用两条正则。
package filter

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Row 参与过滤的最小字段集。
type Row struct {
	Method string
	URL    string
	// Decoded 是 URL 解码后的形式。安全测试员习惯搜 `AND 1=2`、`<script>`，
	// 而原始 URL 里是 `AND+1%3D2`、`%3Cscript%3E` —— 两个都要能匹配上。
	Decoded string
	Status  int
	Size    int
	Via     string
	CT      string
}

// Predicate 谓词。
type Predicate func(Row) bool

// Err 解析失败。
type Err struct{ Expr, Reason string }

func (e *Err) Error() string {
	return fmt.Sprintf("过滤表达式「%s」无法解析：%s", e.Expr, e.Reason)
}

// Parse 把表达式编译成谓词。空表达式返回"全通过"。
func Parse(expr string) (Predicate, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return func(Row) bool { return true }, nil
	}
	tokens := tokenize(expr)
	if len(tokens) == 0 {
		return func(Row) bool { return true }, nil
	}
	var preds []Predicate
	for _, tok := range tokens {
		p, err := compile(tok, expr)
		if err != nil {
			return nil, err
		}
		preds = append(preds, p)
	}
	return func(r Row) bool {
		for _, p := range preds {
			if !p(r) {
				return false
			}
		}
		return true
	}, nil
}

// tokenize 按空格切分，但保留正则里的空格（url~/a b/ 这种）。
func tokenize(s string) []string {
	var out []string
	var cur strings.Builder
	inRe := false
	for _, c := range s {
		switch {
		case c == '/' && !inRe && strings.Contains(cur.String(), "~"):
			inRe = true
			cur.WriteRune(c)
		case c == '/' && inRe:
			inRe = false
			cur.WriteRune(c)
		case (c == ' ' || c == '\t') && !inRe:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func compile(tok, expr string) (Predicate, error) {
	neg := false
	if strings.HasPrefix(tok, "-") {
		neg = true
		tok = tok[1:]
	}
	p, err := compileOne(tok, expr)
	if err != nil {
		return nil, err
	}
	if neg {
		return func(r Row) bool { return !p(r) }, nil
	}
	return p, nil
}

func compileOne(tok, expr string) (Predicate, error) {
	key, val, ok := splitKey(tok)
	if !ok {
		return nil, &Err{expr, "缺少 key:value 形式（" + tok + "）"}
	}
	key = strings.ToLower(key)

	switch key {
	case "status":
		return compileStatus(val, expr)
	case "size", "len", "bytes":
		return compileNumber(val, expr, func(r Row) int { return r.Size })
	case "method":
		v := strings.ToUpper(val)
		return func(r Row) bool { return strings.EqualFold(r.Method, v) }, nil
	case "via", "src", "source":
		v := strings.ToLower(val)
		return func(r Row) bool { return strings.EqualFold(r.Via, v) }, nil
	case "ct", "type":
		v := strings.ToLower(val)
		return func(r Row) bool { return strings.Contains(strings.ToLower(r.CT), v) }, nil
	case "url", "u":
		if strings.HasPrefix(val, "~") {
			re, err := compileRegex(strings.TrimPrefix(val, "~"), expr)
			if err != nil {
				return nil, err
			}
			return func(r Row) bool {
				return re.MatchString(r.URL) || re.MatchString(r.Decoded)
			}, nil
		}
		v := strings.ToLower(val)
		return func(r Row) bool {
			return strings.Contains(strings.ToLower(r.URL), v) ||
				strings.Contains(strings.ToLower(r.Decoded), v)
		}, nil
	}
	return nil, &Err{expr, "不认识的字段 " + key + "（可用 status/size/method/url/via/ct）"}
}

// splitKey 支持 key:val、key>val、key>=val、key<val、key=val。
//
// 冒号优先：status:>=400 里的冒号先切出 key，比较符留给值的解析层。
// 否则会切出 key="status:" 这种带冒号的怪东西。
func splitKey(tok string) (string, string, bool) {
	// 正则分隔符最优先：url~/a\?b=1/ 里的 = 不能被当成分隔符
	if i := strings.Index(tok, "~/"); i > 0 {
		return tok[:i], tok[i:], true
	}
	if i := strings.Index(tok, ":"); i > 0 {
		return tok[:i], tok[i+1:], true
	}
	for _, sep := range []string{">=", "<=", ">", "<", "="} {
		if i := strings.Index(tok, sep); i > 0 {
			return tok[:i], tok[i:], true
		}
	}
	return "", "", false
}

func compileStatus(val, expr string) (Predicate, error) {
	// 2xx 形式
	if len(val) == 3 && (val[1:] == "xx" || val[1:] == "XX") {
		base, err := strconv.Atoi(string(val[0]))
		if err != nil || base < 1 || base > 5 {
			return nil, &Err{expr, "非法状态码段 " + val}
		}
		lo, hi := base*100, base*100+99
		return func(r Row) bool { return r.Status >= lo && r.Status <= hi }, nil
	}
	return compileNumber(val, expr, func(r Row) int { return r.Status })
}

// compileNumber 处理 "200"、">=400"、"<300"、"=500" 几种形态。
func compileNumber(val, expr string, get func(Row) int) (Predicate, error) {
	op := "=="
	num := strings.TrimPrefix(strings.TrimSpace(val), "=")
	for _, o := range []string{">=", "<=", ">", "<"} {
		if strings.HasPrefix(val, o) {
			op = o
			num = strings.TrimPrefix(val, o)
			break
		}
	}
	n, err := strconv.Atoi(strings.TrimSpace(num))
	if err != nil {
		return nil, &Err{expr, "「" + val + "」不是数字"}
	}
	switch op {
	case ">=":
		return func(r Row) bool { return get(r) >= n }, nil
	case "<=":
		return func(r Row) bool { return get(r) <= n }, nil
	case ">":
		return func(r Row) bool { return get(r) > n }, nil
	case "<":
		return func(r Row) bool { return get(r) < n }, nil
	}
	return func(r Row) bool { return get(r) == n }, nil
}

func compileRegex(pattern, expr string) (*regexp.Regexp, error) {
	pattern = strings.TrimSpace(pattern)
	pattern = strings.TrimPrefix(pattern, "/")
	pattern = strings.TrimSuffix(pattern, "/")
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		return nil, &Err{expr, "正则不合法：" + err.Error()}
	}
	return re, nil
}
