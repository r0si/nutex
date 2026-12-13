package logic

import (
	"net/url"
	"sort"
	"regexp"
	"strconv"
	"strings"

	"nutex/daemon/internal/model"
)

// 可篡改参数的先验名。分两类：金额和数量。
//
// 这两类之所以单独拎出来，是因为它们的"非法值"有共识：
// 金额不能为负、数量不能为负或零。业务方看到这种值还在往下走，
// 基本可以确定服务端没做校验。
var (
	moneyParams = map[string]bool{
		"price": true, "amount": true, "total": true, "fee": true, "cost": true,
		"money": true, "balance": true, "discount": true, "credit": true,
		"pay_amount": true, "order_amount": true, "unit_price": true,
	}
	countParams = map[string]bool{
		"qty": true, "quantity": true, "count": true, "num": true, "number": true,
		"quantity_num": true, "item_count": true, "copies": true,
	}
)

// Tamper 一条参数篡改的不变式。
type Tamper struct {
	Name    string `json:"name"`
	Step    Step   `json:"step"`
	Param   string `json:"param"`
	Kind    string `json:"kind"`    // money | count
	Orig    string `json:"orig"`
	Profile string `json:"profile"`
}

// TamperCandidates 找出可以做参数篡改的步骤。
//
// 只挑"能看出来是金额/数量"的参数 —— 名字不认识的一律不动，
// 乱改参数值（比如把 username 改成 -1）只会制造噪声。
func TamperCandidates(flows []Flow) []Tamper {
	var out []Tamper
	seen := map[string]bool{}
	for _, f := range flows {
		for _, st := range f.Steps {
			if st.Status < 200 || st.Status >= 300 {
				continue
			}
			params := stepParams(st.Ex)
			// map 遍历顺序随机 → 每次挑中的参数不同，结果不可复现。
			// 排序后再选，测试和真实运行才会稳定。
			names := make([]string, 0, len(params))
			for name := range params {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				val := params[name]
				ln := strings.ToLower(name)
				kind := ""
				switch {
				case moneyParams[ln]:
					kind = "money"
				case countParams[ln]:
					kind = "count"
				default:
					continue
				}
				if !isNumeric(val) {
					continue // 不是纯数字，篡改规则没法定
				}
				k := st.Method + " " + stripQuery(st.URL) + "#" + ln
				if seen[k] {
					continue
				}
				seen[k] = true
				out = append(out, Tamper{
					Name: "param-tamper", Step: st, Param: name,
					Kind: kind, Orig: val, Profile: "tamper_v1",
				})
			}
		}
	}
	return out
}

// TamperValues 生成三件套的取值。
//
//	baseline = 原值
//	signal   = 语义非法的值（金额/数量取负）
//	benign   = 另一个合法值（原值×2），用来证明"改数值本身不会被拒"
func TamperValues(orig string, kind string) (baseline, signal, benign string, ok bool) {
	n, err := strconv.ParseFloat(strings.TrimSpace(orig), 64)
	if err != nil {
		return "", "", "", false
	}
	base := trimNum(n)
	bad := "-" + trimNum(absFloat(n))
	if n == 0 {
		// 原值就是 0，取一个明显非法的负数
		bad = "-1"
	}
	if kind == "count" && n == 0 {
		bad = "-1"
	}
	good := trimNum(n * 2)
	if good == base {
		good = trimNum(n + 1)
	}
	return base, bad, good, true
}

// MoneyAccepted 判定"篡改值被服务端接受"。
//
// 判据是响应体里出现了那个非法值 —— 服务端不仅没拒绝，
// 还把它当成正常数据回显/持久化了。这比"状态码是 200"强得多：
// 很多接口对失败也返回 200 + {"code":1001}。
func MoneyAccepted(body []byte, badValue string) bool {
	text := string(body)
	if badValue == "" {
		return false
	}
	// 去掉负号后的核心数字也要能对上（-100 与 amount:-100）
	for _, form := range []string{badValue, strings.TrimPrefix(badValue, "-")} {
		if form == "" {
			continue
		}
		if strings.Contains(text, `:`+form) || strings.Contains(text, `":`+form) ||
			strings.Contains(text, `"`+form+`"`) || strings.Contains(text, `=`+form) {
			// 负号必须真的出现过，否则可能是别的字段碰巧等于 100
			if strings.HasPrefix(badValue, "-") && !strings.Contains(text, "-"+strings.TrimPrefix(badValue, "-")) &&
				!strings.Contains(text, "-0") {
				continue
			}
			return true
		}
	}
	return false
}

// stepParams 提取步骤请求里的参数（query + form）。
func stepParams(ex model.Exchange) map[string]string {
	out := map[string]string{}
	if u, err := url.Parse(ex.Req.URL); err == nil {
		for k, vs := range u.Query() {
			if len(vs) > 0 {
				out[k] = vs[0]
			}
		}
	}
	if len(ex.Req.Body) > 0 {
		if vals, err := url.ParseQuery(string(ex.Req.Body)); err == nil {
			for k, vs := range vals {
				if len(vs) > 0 {
					if _, exists := out[k]; !exists {
						out[k] = vs[0]
					}
				}
			}
		}
	}
	return out
}

func isNumeric(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

func trimNum(f float64) string {
	s := strconv.FormatFloat(f, 'f', 2, 64)
	s = strings.TrimRight(s, "0")
	s = strings.TrimRight(s, ".")
	if s == "" || s == "-" {
		return "0"
	}
	return s
}

func absFloat(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}


// negAmount 响应里出现的负数值（金额/数量被篡改后回显的形态）。
var negAmount = regexp.MustCompile(`(?:amount|price|total|fee|cost|qty|quantity|count)"?\s*[:=]\s*-\d`)

// HasNegativeAmount 响应体里有没有被接受的负值。
//
// 只看"金额/数量字段等于负数"这种形态，不做全文搜 "-" ——
// 时间戳、UUID、正负号混在普通文本里的情况太多。
func HasNegativeAmount(body []byte) bool {
	return negAmount.Match(body)
}
