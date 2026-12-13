package hypothesis

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"nutex/daemon/internal/model"
)

// PathParamPrefix 路径参数的前缀。path:0 表示"路径里第 0 段含动态值"。
const PathParamPrefix = "path:"

// slotDynamic 路径段里"看起来像动态值"的片段。
//
// 只认连续数字：它覆盖了绝大多数真实站点（/thread-12345-1-1.html、/api/user/88）。
// 中文 slug、uuid 之类暂不处理 —— 替换错位置比测不出来更糟。
var slotDynamic = regexp.MustCompile(`\d+`)

// IsPathParam 判断是不是路径参数。
func IsPathParam(p string) bool { return strings.HasPrefix(p, PathParamPrefix) }

// pathSegIndex 解析 path:N 里的 N。
func pathSegIndex(p string) (int, error) {
	return strconv.Atoi(strings.TrimPrefix(p, PathParamPrefix))
}

// fillPathParam 替换路径里的动态段。
//
// 关键点：不能把整段替换掉。/thread-12345-1-1.html 换成 /1 AND 1=2 之后
// 目标根本认不出这是哪个页面，测出来的一定是 404 —— 看起来"没有漏洞"，
// 实际是把自己测瞎了。
//
// 正确做法是只替换段里的数字：thread-12345 AND 1=2-1-1.html。
func fillPathParam(ex model.Exchange, param, value string) (model.Request, error) {
	idx, err := pathSegIndex(param)
	if err != nil {
		return model.Request{}, fmt.Errorf("非法的路径参数 %q", param)
	}
	u, err := url.Parse(ex.Req.URL)
	if err != nil {
		return model.Request{}, err
	}

	// 保留前导斜杠，按段切
	raw := u.EscapedPath()
	lead := strings.HasPrefix(raw, "/")
	segs := strings.Split(strings.Trim(raw, "/"), "/")
	if idx < 0 || idx >= len(segs) {
		return model.Request{}, fmt.Errorf("路径里没有第 %d 段（共 %d 段）", idx, len(segs))
	}

	decoded, derr := url.PathUnescape(segs[idx])
	if derr != nil {
		decoded = segs[idx]
	}
	loc := slotDynamic.FindStringIndex(decoded)
	if loc == nil {
		return model.Request{}, fmt.Errorf("第 %d 段 %q 里没有可替换的数字", idx, decoded)
	}
	mutated := decoded[:loc[0]] + value + decoded[loc[1]:]
	segs[idx] = url.PathEscape(mutated)

	out := strings.Join(segs, "/")
	if lead {
		out = "/" + out
	}
	u.RawPath = ""
	u.Path = ""
	u.Opaque = ""
	req := ex.Req.Clone()
	req.URL = u.Scheme + "://" + u.Host + out
	if u.RawQuery != "" {
		req.URL += "?" + u.RawQuery
	}
	return req, nil
}

// PathParamVulns 路径参数适用的漏洞类。
//
// 路径参数没有名字可参考（不像 ?id= 能查先验表），所以按"资源 ID 的通性"给：
// 注入类最常命中，有双身份时越权也值得试。
func PathParamVulns(hasTwoRoles bool) []string {
	if hasTwoRoles {
		return []string{"sqli", "idor"}
	}
	return []string{"sqli"}
}
