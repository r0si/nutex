package tests

import (
	"context"
	"strings"
	"testing"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/tool"
)

func epCard(method, url string, params ...string) model.ClusterCard {
	return model.ClusterCard{Method: method, URLTemplate: url, Params: params, Score: 5}
}

// TestSuggestToolsRouting 各类端点要推荐对应工具。
func TestSuggestToolsRouting(t *testing.T) {
	cases := []struct {
		name    string
		card    model.ClusterCard
		session bool
		want    []string
	}{
		{"无参数", epCard("GET", "http://t/home"), false, []string{"scan_unauth"}},
		{"无参数+有身份", epCard("GET", "http://t/home"), true, []string{"scan_unauth", "map_access"}},
		{"创建类", epCard("POST", "http://t/order/create", "item"), false, []string{"test_logic"}},
		{"金额参数", epCard("POST", "http://t/cart/add", "price"), false, []string{"test_logic"}},
		// invoice 没有金额/创建特征，不该推荐 test_logic
		{"资源型+有身份", epCard("GET", "http://t/api/invoice", "id"), true,
			[]string{"compare_sessions", "enum_idor", "test_timing"}},
		{"URL 参数", epCard("GET", "http://t/fetch", "url"), false,
			[]string{"send_request", "check_oob"}},
		{"数字参数", epCard("GET", "http://t/product", "id"), false,
			[]string{"test_timing"}},
		{"兜底", epCard("POST", "http://t/misc", "note"), false, []string{"send_request"}},
	}
	for _, c := range cases {
		got := tool.SuggestForCard(c.card, c.session)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: 期望 %v，实际 %v", c.name, c.want, got)
		} else {
			t.Logf("%-16s %v", c.name, got)
		}
	}
}

// TestListEndpointsReturnsSuggestions 工具返回里要带 try 字段。
func TestListEndpointsReturnsSuggestions(t *testing.T) {
	cards := []model.ClusterCard{
		epCard("POST", "http://t/order/create", "price", "qty"),
		epCard("GET", "http://t/product", "id"),
		epCard("GET", "http://t/home"),
	}
	reg := tool.NewRegistry()
	reg.Add(tool.ListEndpoints{
		Clusters:   func() []model.ClusterCard { return cards },
		HasSession: func() bool { return true },
	})
	out := reg.Call(context.Background(), "list_endpoints", nil)
	if !out.OK {
		t.Fatalf("失败: %s", out.Err)
	}
	eps, _ := out.Data["endpoints"].([]map[string]any)
	if len(eps) != 3 {
		t.Fatalf("应有 3 个端点，实际 %d", len(eps))
	}
	for _, e := range eps {
		try, ok := e["try"].([]string)
		if !ok || len(try) == 0 {
			t.Errorf("%v 没有建议", e["url"])
			continue
		}
		t.Logf("%-32s → %v", e["url"], try)
	}
	// 创建类必须有 test_logic
	found := false
	for _, e := range eps {
		if strings.Contains(e["url"].(string), "create") {
			try, _ := e["try"].([]string)
			for _, x := range try {
				if x == "test_logic" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Error("创建类端点应推荐 test_logic")
	}
}

// TestSuggestNoDuplicate 建议不能重复。
func TestSuggestNoDuplicate(t *testing.T) {
	// price + create 都会推荐 test_logic，不能重复
	c := epCard("POST", "http://t/order/create", "price", "amount", "qty")
	got := tool.SuggestForCard(c, true)
	seen := map[string]int{}
	for _, g := range got {
		seen[g]++
	}
	for k, n := range seen {
		if n > 1 {
			t.Errorf("%s 重复出现 %d 次", k, n)
		}
	}
	t.Logf("%v", got)
}
