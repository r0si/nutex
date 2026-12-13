// Package chat 是控制台里的对话层：把操作员的自然语言转成
// "基于当前扫描事实的回答"，而不是让它凭空生成结论。
//
// 关键约束：模型只能看到我们喂给它的状态数据（目标、阶段、请求集合、
// 已确认问题、最近假设），它没有工具、不能发请求、不能新增结论。
// 这条边界和 hypothesis 包的红线一致 —— 对话层同样只是"说"，不是"做"。
package chat

import (
	"context"
	"fmt"
	"strings"
	"time"

	"nutex/daemon/internal/llm"
)

// Turn 一轮对话。前端把历史一起带上来，服务端保持无状态。
type Turn struct {
	Role    string `json:"role"` // user | assistant
	Content string `json:"content"`
}

// maxHistory 最多带多少轮历史。太多会稀释当前状态，太少又记不住上下文。
const maxHistory = 12

// Endpoint 一个请求集合的摘要，让模型能看到"目标长什么样"。
type Endpoint struct {
	Method string   `json:"method"`
	URL    string   `json:"url"`
	Params []string `json:"params"`
	Score  float64  `json:"score"`
}

// Fact 一条可引用的事实。
type Fact struct {
	Class    string `json:"class"`
	Where    string `json:"where"`
	Detail   string `json:"detail"`
	Severity string `json:"severity,omitempty"`
}

// Context 喂给模型的事实快照。全部来自引擎与数据库，不含模型自述。
type Context struct {
	Target     string     `json:"target"`
	Phase      string     `json:"phase"`
	Round      int        `json:"round"`
	MaxRounds  int        `json:"max_rounds"`
	Requests   int        `json:"requests"`
	Probes     int        `json:"probes"`
	Clusters   int        `json:"clusters"`
	Sessions   int        `json:"sessions"`
	Findings   []Fact     `json:"findings"`
	Hypotheses []Fact     `json:"hypotheses"`
	Blocked    []string   `json:"blocked"`
	StopReason string     `json:"stop_reason"`
	Recon      string     `json:"recon"`
	Surface    []Endpoint `json:"surface"`
}

// Service 对话服务。
type Service struct {
	Client *llm.Client
	Model  string
}

// New 构造。client 为 nil 表示纯本地回答。
func New(client *llm.Client, model string) *Service {
	return &Service{Client: client, Model: model}
}

const systemPrompt = `你是 NUTEX 的渗透测试助手，嵌在一个自主扫描系统的控制台里。操作员会就当前目标向你提问。

<职责>
1. 分析：从 state 里的请求集合、假设判定、结论，反推出攻击面特征与下一步方向。
2. 解释：说清某个参数为什么被判 FAIL（长度没变 / 被编码 / 状态码变了），不要只说"不成立"。
3. 建议：给出具体到参数名的测试方向，必要时给 payload 形态。
4. 承认盲区：哪些需要登录态、哪些需要带外、哪些本系统测不了，直说。
</职责>

<硬约束>
- 只依据 <state> 里的事实。没有的东西说"当前数据里没有"，绝不编造漏洞、URL、编号、CVE。
- 不要建议超出授权范围的动作（横向移动、持久化、拖库）。
- 不要重复操作员刚说过的话，直接给增量信息。
</硬约束>

<风格>
- 简体中文，先结论后依据，200 字以内，除非操作员要求展开。
- 用短句和列表，不要 Markdown 标题层级。
- 参数名、URL、状态码用反引号包起来。
</风格>`

// Ask 回答一个问题。history 可以为空。
func (s *Service) Ask(ctx context.Context, question string, history []Turn, c Context) (string, error) {
	question = strings.TrimSpace(question)
	if question == "" {
		return "", fmt.Errorf("问题为空")
	}
	// 没有模型时走本地规则 —— 界面永远有回应，不会转圈。
	if s.Client == nil {
		return answerLocally(question, c), nil
	}

	msgs := make([]llm.Message, 0, len(history)+2)
	msgs = append(msgs, llm.Message{Role: "system", Content: systemPrompt})
	// 历史只保留最近的若干轮
	h := history
	if len(h) > maxHistory {
		h = h[len(h)-maxHistory:]
	}
	for _, t := range h {
		role := t.Role
		if role != "assistant" {
			role = "user"
		}
		if strings.TrimSpace(t.Content) == "" {
			continue
		}
		msgs = append(msgs, llm.Message{Role: role, Content: t.Content})
	}
	// 每轮都把最新状态附在问题前面 —— 历史里的旧状态已经被刷新
	msgs = append(msgs, llm.Message{Role: "user",
		Content: "<state>\n" + renderState(c) + "</state>\n\n问题：" + question})

	sub, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	text, err := s.Client.Chat(sub, msgs, nil)
	if err != nil {
		return answerLocally(question, c) + "\n\n（模型调用失败：" + err.Error() + "，以上为本地规则回答）", nil
	}
	return strings.TrimSpace(text), nil
}

func renderState(c Context) string {
	var b strings.Builder
	fmt.Fprintf(&b, "目标：%s\n阶段：%s（第 %d/%d 轮）\n", orDash(c.Target), orDash(c.Phase), c.Round, c.MaxRounds)
	fmt.Fprintf(&b, "请求：观测 %d 条 / 探测 %d 条 / 请求集合 %d 个 / 身份 %d 个\n",
		c.Requests, c.Probes, c.Clusters, c.Sessions)
	if c.StopReason != "" {
		fmt.Fprintf(&b, "停止原因：%s\n", c.StopReason)
	}
	if c.Recon != "" {
		fmt.Fprintf(&b, "采集质量：%s\n", c.Recon)
	}
	if len(c.Surface) > 0 {
		b.WriteString("请求集合（按风险分排序，最多 10 个）：\n")
		for _, x := range c.Surface {
			fmt.Fprintf(&b, "- %s %s  参数:%s  分数:%.1f\n",
				x.Method, x.URL, strings.Join(x.Params, ","), x.Score)
		}
	}
	if len(c.Findings) > 0 {
		b.WriteString("已确认问题：\n")
		for _, f := range c.Findings {
			fmt.Fprintf(&b, "- [%s] %s @ %s：%s\n", strings.ToUpper(f.Severity), f.Class, f.Where, f.Detail)
		}
	} else {
		b.WriteString("已确认问题：无\n")
	}
	if len(c.Hypotheses) > 0 {
		b.WriteString("最近的假设与判定：\n")
		for _, h := range c.Hypotheses {
			fmt.Fprintf(&b, "- %s @ %s：%s\n", h.Class, h.Where, h.Detail)
		}
	}
	for _, x := range c.Blocked {
		fmt.Fprintf(&b, "被策略拦截：%s\n", x)
	}
	return b.String()
}

// answerLocally 无模型时的确定性回答。刻意做得诚实：只复述事实 + 给通用建议。
func answerLocally(q string, c Context) string {
	low := strings.ToLower(q)
	var b strings.Builder

	switch {
	case strings.Contains(low, "下一步") || strings.Contains(low, "建议") || strings.Contains(low, "测什么"):
		b.WriteString("基于当前数据：\n")
		if c.Clusters == 0 {
			b.WriteString("· 还没整理出请求集合 —— 目标可能没返回有效内容，或爬取被拦。建议换「代理辅助抓包」，用真实浏览器打开目标后再启动。\n")
		} else {
			fmt.Fprintf(&b, "· 已整理 %d 个请求集合、%d 个身份。\n", c.Clusters, c.Sessions)
			if c.Sessions < 2 {
				fmt.Fprintf(&b, "· 只有 %d 个身份 → 越权类测不了。用第二个账号登录后再采集一次即可解锁 IDOR。\n", c.Sessions)
			}
			if len(c.Findings) > 0 {
				b.WriteString("· 已确认的问题可以顺藤摸瓜：同一接口换参数、换方法、换漏洞类再试。\n")
			} else {
				b.WriteString("· 暂无确认结论，优先看高分的请求集合（带参数、响应长度易变的那批）。\n")
			}
		}
	case strings.Contains(low, "漏洞") || strings.Contains(low, "结论") || strings.Contains(low, "问题"):
		if len(c.Findings) == 0 {
			b.WriteString("当前没有确认的问题。")
			if c.Phase != "REPORTED" {
				b.WriteString("任务阶段是 " + orDash(c.Phase) + "，还没跑完。")
			}
			b.WriteString("\n只有通过三重验证（因果差分 + 良性对照 + 可复现性，带外类还要求回连）的假设才会升级成结论。")
		} else {
			fmt.Fprintf(&b, "已确认 %d 条：\n", len(c.Findings))
			for _, f := range c.Findings {
				fmt.Fprintf(&b, "· [%s] %s — %s\n", strings.ToUpper(f.Severity), f.Class, f.Where)
			}
		}
	case strings.Contains(low, "为什么") || strings.Contains(low, "慢") || strings.Contains(low, "卡"):
		b.WriteString("可能的原因（按概率）：\n")
		if c.Requests <= 2 {
			b.WriteString("· 目标几乎没返回内容，爬取在超时/被断开 —— 看采集质量的失败数。\n")
		}
		b.WriteString("· 模型思考需要时间：每轮规划 40–60 秒是正常的，期间状态是 HYPOTHESIZING。\n")
		b.WriteString("· 带外回连验证会等最多 10 秒。\n")
	default:
		b.WriteString("当前状态：目标 " + orDash(c.Target) + "，阶段 " + orDash(c.Phase) + "，")
		fmt.Fprintf(&b, "请求集合 %d 个，已确认 %d 条。\n", c.Clusters, len(c.Findings))
		b.WriteString("（未配置模型或模型不可用，这里是本地规则回答。可以问我：下一步测什么 / 有哪些漏洞 / 为什么这么慢。）")
	}
	return b.String()
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}
