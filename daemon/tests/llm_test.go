package tests

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"nutex/daemon/internal/llm"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/session"
)

// fakeLLM 起一个 OpenAI 兼容的假服务端。
// handler 拿到原始请求体，返回 (状态码, 助手文本内容)。
func fakeLLM(t *testing.T, handler func(reqBody map[string]any) (int, string)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		code, content := handler(body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if code != 200 {
			fmt.Fprintf(w, `{"error":{"message":%q,"type":"invalid_request_error"}}`, content)
			return
		}
		resp := map[string]any{
			"choices": []any{map[string]any{
				"message":       map[string]any{"content": content},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{"prompt_tokens": 1200, "completion_tokens": 180},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
}

func cards() []model.ClusterCard {
	return []model.ClusterCard{
		{ClusterID: "c_aaa", Method: "GET",
			URLTemplate: "http://t/api/invoice?id={num}", Params: []string{"id"},
			Requests: 12, StatusCodes: []int{200}, LenRange: [2]int{2600, 2700},
			Sources: []string{"proxy"}, Score: 6.7},
		{ClusterID: "c_bbb", Method: "GET",
			URLTemplate: "http://t/search?q={id}", Params: []string{"q"},
			Requests: 5, StatusCodes: []int{200}, LenRange: [2]int{2000, 2100},
			Sources: []string{"crawl"}, Score: 4.7},
	}
}

func roles() []session.Ident {
	return []session.Ident{
		{Role: "role1", Headers: map[string]string{"Cookie": "sid=AAA"}, Hint: "sid=AAA…"},
		{Role: "role2", Headers: map[string]string{"Cookie": "sid=BBB"}, Hint: "sid=BBB…"},
	}
}

const goodJSON = `{"hypotheses":[
 {"cluster_id":"c_aaa","vuln_class":"idor",
  "slot":{"param":"id","role_a":"role1","role_b":"role2"},
  "claim":"invoice 接口可能缺少资源级权限校验",
  "rationale":"id 指向具体资源，存在两个身份，簇内 12 条请求均为 200",
  "test_plan":{"action":"cross_session","profile":"idor_cross_session_v1","variant_count":2,"oob":false},
  "expected_evidence":"另一身份以 200 拿到同一资源且内容一致",
  "confidence":0.7},
 {"cluster_id":"c_bbb","vuln_class":"xss",
  "slot":{"param":"q","role_a":"","role_b":""},
  "claim":"q 参数疑似反射型 XSS",
  "rationale":"q 是搜索关键词，通常直接回显到页面",
  "test_plan":{"action":"differential_probe","profile":"xss_reflect_v1","variant_count":3,"oob":false},
  "expected_evidence":"payload 以可执行 HTML 上下文反射",
  "confidence":0.5}]}`

// TestLLMPlannerHappyPath 正常路径，并检查请求里真的带上了 cluster_id enum。
func TestLLMPlannerHappyPath(t *testing.T) {
	var sawSchema map[string]any
	srv := fakeLLM(t, func(body map[string]any) (int, string) {
		rf, _ := body["response_format"].(map[string]any)
		if rf != nil {
			if js, ok := rf["json_schema"].(map[string]any); ok {
				sawSchema, _ = js["schema"].(map[string]any)
			}
			if rf["type"] != "json_schema" {
				t.Errorf("期望 response_format=json_schema，实际 %v", rf["type"])
			}
		}
		return 200, goodJSON
	})
	defer srv.Close()

	p := llm.NewPlanner(llm.New(llm.Config{
		Endpoint: srv.URL, Model: "fake-model", JSONSchema: true,
	}), 10, 5)
	p.SetRoles(roles())

	got := p.Next(cards(), nil, 10)
	if len(got) != 2 {
		t.Fatalf("期望 2 条假设，实际 %d", len(got))
	}
	for _, h := range got {
		t.Logf("%s / %s / param=%s / action=%s", h.ClusterID, h.VulnClass,
			h.Slot["param"], h.TestPlan.Action)
	}
	if got[0].VulnClass != "idor" || got[0].Slot["role_a"] == got[0].Slot["role_b"] {
		t.Errorf("越权假设构造错误: %+v", got[0])
	}
	if got[1].Slot["param"] != "q" {
		t.Errorf("参数替换错误: %v", got[1].Slot)
	}

	// schema 必须是强约束的：cluster_id / profile / role 都是 enum
	if sawSchema == nil {
		t.Fatal("请求里没有 json_schema")
	}
	items, _ := dig(sawSchema, "properties", "hypotheses", "items", "properties").(map[string]any)
	if items == nil {
		t.Fatal("schema 结构不符合预期")
	}
	ids := dig(items, "cluster_id", "enum")
	if fmt.Sprint(ids) != "[c_aaa c_bbb]" {
		t.Errorf("cluster_id 未做 enum 锁定: %v", ids)
	}
	if dig(items, "slot", "properties", "role_a", "enum") == nil {
		t.Error("role_a 未做 enum 锁定")
	}
	if dig(items, "test_plan", "properties", "profile", "enum") == nil {
		t.Error("profile 未做 enum 锁定")
	}

	st := p.Report()
	t.Logf("统计: rounds=%d rejects=%d prompt_tokens=%d schema_mode=%s",
		st.Rounds, st.Rejects, st.LLM.PromptTok, st.LLM.SchemaMode)
	if st.LLM.PromptTok != 1200 {
		t.Errorf("token 统计未生效: %d", st.LLM.PromptTok)
	}
}

// TestLLMPlannerRejectsHallucination 模型编造参数/画像时必须在规划器层就被拦。
func TestLLMPlannerRejectsHallucination(t *testing.T) {
	cases := map[string]string{
		"参数是编的": `{"hypotheses":[{"cluster_id":"c_aaa","vuln_class":"sqli",
			"slot":{"param":"user_id"},"claim":"c","rationale":"r",
			"test_plan":{"action":"differential_probe","profile":"sqli_boolean_v1","variant_count":3,"oob":false},
			"expected_evidence":"e","confidence":0.5}]}`,
		"簇是编的": `{"hypotheses":[{"cluster_id":"c_zzz","vuln_class":"sqli",
			"slot":{"param":"id"},"claim":"c","rationale":"r",
			"test_plan":{"action":"differential_probe","profile":"sqli_boolean_v1","variant_count":3,"oob":false},
			"expected_evidence":"e","confidence":0.5}]}`,
		"画像与漏洞类不匹配": `{"hypotheses":[{"cluster_id":"c_aaa","vuln_class":"sqli",
			"slot":{"param":"id"},"claim":"c","rationale":"r",
			"test_plan":{"action":"differential_probe","profile":"xss_reflect_v1","variant_count":3,"oob":false},
			"expected_evidence":"e","confidence":0.5}]}`,
	}

	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			srv := fakeLLM(t, func(map[string]any) (int, string) { return 200, payload })
			defer srv.Close()
			p := llm.NewPlanner(llm.New(llm.Config{
				Endpoint: srv.URL, Model: "fake", JSONSchema: true}), 10, 5)
			p.SetRoles(roles())
			got := p.Next(cards(), nil, 10)
			if len(got) != 0 {
				t.Fatalf("幻觉竟然通过了: %+v", got)
			}
			t.Logf("已拦截: %s", p.Report().LastErr)
		})
	}
}

// TestLLMPlannerRejectsIDORWithoutRoles 只有一个身份时不允许提越权。
func TestLLMPlannerRejectsIDORWithoutRoles(t *testing.T) {
	srv := fakeLLM(t, func(map[string]any) (int, string) { return 200, goodJSON })
	defer srv.Close()
	p := llm.NewPlanner(llm.New(llm.Config{
		Endpoint: srv.URL, Model: "fake", JSONSchema: true}), 10, 5)
	p.SetRoles(roles()[:1]) // 只有一个身份

	got := p.Next(cards(), nil, 10)
	for _, h := range got {
		if h.VulnClass == "idor" {
			t.Fatalf("单身份下越权假设未被拦截: %+v", h)
		}
	}
	t.Logf("保留 %d 条（越权已被拦）", len(got))
}

// TestLLMPlannerSchemaDowngrade 服务端不认 json_schema 时自动降级，而不是整体失败。
func TestLLMPlannerSchemaDowngrade(t *testing.T) {
	var calls int
	srv := fakeLLM(t, func(body map[string]any) (int, string) {
		calls++
		rf, _ := body["response_format"].(map[string]any)
		if rf != nil && rf["type"] == "json_schema" {
			return 400, "response_format json_schema is not supported"
		}
		return 200, goodJSON
	})
	defer srv.Close()

	p := llm.NewPlanner(llm.New(llm.Config{
		Endpoint: srv.URL, Model: "fake", JSONSchema: true}), 10, 5)
	p.SetRoles(roles())
	got := p.Next(cards(), nil, 10)
	if len(got) != 2 {
		t.Fatalf("降级后应仍能产出假设，实际 %d", len(got))
	}
	t.Logf("调用 %d 次，最终 schema_mode=%s", calls, p.Report().LLM.SchemaMode)
	if p.Report().LLM.SchemaMode == "json_schema" {
		t.Error("降级后 schema_mode 未更新")
	}
}

// TestLLMPlannerFallsBackOnServerError 模型全挂时返回空，交给编排器降级。
func TestLLMPlannerFallsBackOnServerError(t *testing.T) {
	srv := fakeLLM(t, func(map[string]any) (int, string) { return 500, "boom" })
	defer srv.Close()
	p := llm.NewPlanner(llm.New(llm.Config{
		Endpoint: srv.URL, Model: "fake"}), 10, 5)
	p.SetRoles(roles())
	got := p.Next(cards(), nil, 10)
	if len(got) != 0 {
		t.Fatalf("服务端 500 时不应产出假设，实际 %d", len(got))
	}
	rep := p.Report()
	t.Logf("失败已记录: calls=%d failures=%d lastErr=%s",
		rep.LLM.Calls, rep.LLM.Failures, rep.LastErr)
	if rep.LLM.Failures == 0 {
		t.Error("失败统计未记录")
	}
}

// TestLLMPlannerParsesFencedJSON 本地小模型常带 ```json 围栏。
func TestLLMPlannerParsesFencedJSON(t *testing.T) {
	srv := fakeLLM(t, func(map[string]any) (int, string) {
		return 200, "好的，以下是假设：\n```json\n" + goodJSON + "\n```\n以上。"
	})
	defer srv.Close()
	p := llm.NewPlanner(llm.New(llm.Config{
		Endpoint: srv.URL, Model: "fake"}), 10, 5)
	p.SetRoles(roles())
	got := p.Next(cards(), nil, 10)
	if len(got) != 2 {
		t.Fatalf("围栏 JSON 未解析出假设，实际 %d（%s）", len(got), p.Report().LastErr)
	}
}

// dig 按路径取嵌套 map。
func dig(m map[string]any, path ...string) any {
	var cur any = m
	for _, k := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}
