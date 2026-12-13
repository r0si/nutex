package filter

import "testing"

func rows() []Row {
	return []Row{
		{Method: "GET", URL: "http://t/api/invoice?id=1", Status: 200, Size: 2780, Via: "proxy", CT: "text/html"},
		{Method: "GET", URL: "http://t/api/invoice?id=99", Status: 403, Size: 120, Via: "proxy", CT: "text/html"},
		{Method: "POST", URL: "http://t/api/order/create", Status: 500, Size: 4096, Via: "crawl", CT: "application/json"},
		{Method: "GET", URL: "http://t/static/app.js", Status: 200, Size: 51200, Via: "crawl", CT: "application/javascript"},
		{Method: "GET", URL: "http://t/login", Status: 302, Size: 0, Via: "flow", CT: "text/html"},
	}
}

func count(expr string) int {
	p, err := Parse(expr)
	if err != nil {
		panic(err)
	}
	n := 0
	for _, r := range rows() {
		if p(r) {
			n++
		}
	}
	return n
}

func TestFilters(t *testing.T) {
	cases := []struct {
		expr string
		want int
	}{
		{"", 5},
		{"status:200", 2},
		{"status:2xx", 2},
		{"status:3xx", 1},
		{"status:>=400", 2},
		{"status:<300", 2},
		{"size>1000", 3},
		{"size<=120", 2},
		{"method:POST", 1},
		{"method:get", 4},
		{"via:proxy", 2},
		{"ct:json", 1},
		{"url:invoice", 2},
		{"url~/invoice\\?id=9/", 1},
		{"status:200 size>1000", 2},
		{"status:200 -url:static", 1},
		{"-status:200", 3},
		{"method:GET status:>=400", 1},
		{"url~/^http:\\/\\/t\\/api\\//", 3},
	}
	for _, c := range cases {
		if got := count(c.expr); got != c.want {
			t.Errorf("「%s」期望 %d 条，实际 %d", c.expr, c.want, got)
		}
	}
}

func TestFilterErrors(t *testing.T) {
	bad := []string{
		"status",           // 没有冒号
		"status:abc",       // 不是数字
		"size>",            // 缺数字
		"foo:bar",          // 未知字段
		"url~/[/",          // 正则不合法
		"status:9xx",       // 百位越界
	}
	for _, e := range bad {
		if _, err := Parse(e); err == nil {
			t.Errorf("「%s」应当报错却通过了", e)
		} else {
			t.Logf("已拒绝「%s」: %v", e, err)
		}
	}
}

func TestNegationAndRegexWithSpace(t *testing.T) {
	// 正则里带空格不应该被 tokenize 切开
	p, err := Parse(`url~/invoice id=1/ status:200`)
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	hit := 0
	for _, r := range []Row{
		{URL: "http://t/invoice id=1", Status: 200},
		{URL: "http://t/invoice", Status: 200},
	} {
		if p(r) {
			hit++
		}
	}
	if hit != 1 {
		t.Errorf("带空格的正则应只命中 1 条，实际 %d", hit)
	}
}
