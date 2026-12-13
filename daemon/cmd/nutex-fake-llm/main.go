// Command nutex-fake-llm 是一个确定性的"假 LLM"服务端。
//
// 用途有三个：
//  1. 没有 API Key / 没有本地模型时，也能跑通 LLM Planner 的完整链路
//  2. 回归测试用 —— 卡片 → 假设 → 执行 → 验证，不该因为模型随机而不可测
//  3. 对照实验 —— 想量化"NUTEX 的收益来自模型还是来自验证器"时，用它当基线
//
// 它不是模型：没有推理，只是按 URL 特征做先验匹配，输出与真模型完全相同的 JSON 结构。
//
//	nutex-fake-llm -addr 127.0.0.1:18081
//	nutexd -target http://127.0.0.1:18080 -llm http://127.0.0.1:18081/v1 -llm-model heuristic
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

type clusterCard struct {
	ClusterID   string   `json:"cluster_id"`
	Method      string   `json:"method"`
	URLTemplate string   `json:"url_template"`
	Params      []string `json:"params"`
	Requests    int      `json:"requests"`
	StatusCodes []int    `json:"status_codes"`
	Sources     []string `json:"sources"`
	Score       float64  `json:"score"`
}

type want struct {
	vuln, profile, needle string
}

// 先验表：URL 特征 → 漏洞类。故意做得粗糙 —— 它的价值在确定性，不在精度。
var wants = []want{
	{"sqli", "sqli_boolean_v1", "product"},
	{"sqli", "sqli_boolean_v1", "id="},
	{"xss", "xss_reflect_v1", "search"},
	{"open_redirect", "open_redirect_v1", "redirect"},
	{"open_redirect", "open_redirect_v1", "next="},
	{"path_traversal", "path_traversal_v1", "download"},
	{"ssrf", "ssrf_v1", "url="},
}

func main() {
	addr := flag.String("addr", "127.0.0.1:18081", "监听地址")
	verbose := flag.Bool("v", true, "打印每轮决策")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, `{"error":{"message":"bad json"}}`, 400)
			return
		}
		cards, roles := parsePrompt(body)
		hyps := decide(cards, roles)

		if *verbose {
			log.Printf("收到 %d 张卡片 / %d 个身份 → 产出 %d 条假设", len(cards), roles, len(hyps))
		}

		out, _ := json.Marshal(map[string]any{"hypotheses": hyps})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"message":       map[string]any{"content": string(out)},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{
				"prompt_tokens":     estimateTokens(body) ,
				"completion_tokens": len(hyps) * 60,
			},
		})
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	})

	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("nutex-fake-llm 监听 http://%s/v1 （模型名任意，建议 heuristic）", *addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

// parsePrompt 从 <candidates> 与 <roles> 里抠出结构化输入。
func parsePrompt(body map[string]any) ([]clusterCard, int) {
	msgs, _ := body["messages"].([]any)
	var content string
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			continue
		}
		if role, _ := mm["role"].(string); role == "user" {
			content, _ = mm["content"].(string)
		}
	}
	var cards []clusterCard
	if s := strings.Index(content, "<candidates>"); s >= 0 {
		if e := strings.Index(content, "</candidates>"); e > s {
			_ = json.Unmarshal([]byte(content[s+len("<candidates>"):e]), &cards)
		}
	}
	roles := 0
	if s := strings.Index(content, `<roles count="`); s >= 0 {
		fmt.Sscanf(content[s+len(`<roles count="`):], "%d", &roles)
	}
	return cards, roles
}

func decide(cards []clusterCard, roles int) []map[string]any {
	var out []map[string]any
	used := map[string]bool{}

	add := func(c clusterCard, w want) {
		if len(c.Params) == 0 || used[c.ClusterID+"|"+w.vuln] {
			return
		}
		used[c.ClusterID+"|"+w.vuln] = true
		out = append(out, map[string]any{
			"cluster_id": c.ClusterID,
			"vuln_class": w.vuln,
			"slot": map[string]string{
				"param": c.Params[0], "role_a": "", "role_b": "",
			},
			"claim": fmt.Sprintf("%s %s 的 %s 参数疑似存在 %s",
				c.Method, c.URLTemplate, c.Params[0], w.vuln),
			"rationale": fmt.Sprintf("URL 命中 %s 先验；该簇 %d 条请求，状态码 %v，来源 %v，分数 %.1f",
				w.vuln, c.Requests, c.StatusCodes, c.Sources, c.Score),
			"test_plan": map[string]any{
				"action": "differential_probe", "profile": w.profile,
				"variant_count": 3, "oob": false,
			},
			"expected_evidence": w.vuln + " 的因果差分成立且良性对照不触发同等证据",
			"confidence":        0.55,
		})
	}

	for _, w := range wants {
		for _, c := range cards {
			if strings.Contains(c.URLTemplate, w.needle) || containsParam(c, strings.TrimSuffix(w.needle, "=")) {
				add(c, w)
				break
			}
		}
	}

	// 有至少两个身份才提越权
	if roles >= 2 {
		for _, c := range cards {
			low := strings.ToLower(c.URLTemplate)
			if !strings.Contains(low, "invoice") && !strings.Contains(low, "order") &&
				!strings.Contains(low, "user") {
				continue
			}
			if len(c.Params) == 0 {
				continue
			}
			out = append(out, map[string]any{
				"cluster_id": c.ClusterID,
				"vuln_class": "idor",
				"slot": map[string]string{
					"param": c.Params[0], "role_a": "role1", "role_b": "role2",
				},
				"claim": fmt.Sprintf("%s 的资源级权限校验可能缺失（水平越权）", c.URLTemplate),
				"rationale": fmt.Sprintf("参数 %s 指向具体资源，已发现 %d 个身份，可构造跨身份对照",
					c.Params[0], roles),
				"test_plan": map[string]any{
					"action": "cross_session", "profile": "idor_cross_session_v1",
					"variant_count": 2, "oob": false,
				},
				"expected_evidence": "另一身份以 200 拿到同一资源且内容一致；访问不存在的资源被拒绝",
				"confidence":        0.6,
			})
			break
		}
	}
	return out
}

func containsParam(c clusterCard, p string) bool {
	if p == "" {
		return false
	}
	for _, q := range c.Params {
		if strings.EqualFold(q, p) {
			return true
		}
	}
	return false
}

func estimateTokens(body map[string]any) int {
	b, _ := json.Marshal(body)
	return len(b) / 3
}
