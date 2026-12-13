// Package agent 是模型主导的观察-行动循环（ReAct）。
//
// 和 autopilot 的区别：
//
//	autopilot：折叠攻击面 → 每轮让模型从候选里选 → 跑固定画像 → 验证
//	agent    ：给模型工具和事实，让它自己决定先看什么、发什么、再看什么
//
// 前者确定性强、可预测；后者能顺着响应往下挖（比如发现 401 后去试登录接口），
// 但需要更硬的边界。这里的边界是：
//   - 步数上限（默认 16）
//   - 每步都要落审计
//   - 工具只能调白名单里的
//   - 结论照样由验证器判定，模型说"有漏洞"不算数
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"nutex/daemon/internal/llm"
	"nutex/daemon/internal/tool"
)

// Step 一步的完整记录。这份数据是后续复盘的依据。
type Step struct {
	Index    int            `json:"index"`
	Thought  string         `json:"thought"`
	Tool     string         `json:"tool,omitempty"`
	Args     map[string]any `json:"args,omitempty"`
	Observed string         `json:"observed,omitempty"`
	OK       bool           `json:"ok"`
	Ms       int64          `json:"ms"`
	Err      string         `json:"error,omitempty"`
}

// Result 一次 agent 运行的产出。
type Result struct {
	Steps      []Step `json:"steps"`
	StopReason string `json:"stop_reason"`
	ElapsedMs  int64  `json:"elapsed_ms"`
}

// Emit 事件回调（转成 SSE）。
type Emit func(kind, message string, data map[string]any)

// MaxSteps 单个任务的步数上限。超过就停 —— 自主性不是无限步。
const MaxSteps = 24

const systemPrompt = `你是一个自主渗透测试执行器。你可以调用工具观察目标并逐步推进。

<工作方式>
每一步只做一件事：
1. 先想清楚"现在最需要确认什么"（thought，一句话）
2. 调用一个工具（action）
3. 看到结果后，再决定下一步

不要一次给多个工具调用。
**不要重复已经做过的动作**：同样的工具 + 同样的参数再调一次只会得到同样的结果，系统会直接把你上一次的观察返回给你，等于浪费一步。
</工作方式>

<收敛要求>
你的目标是产出可验证的发现，不是无限探索。请控制节奏：
- 前 1/3 步用于了解形态（看端点、读关键 JS、探测鉴权）。
- 中间用于验证具体疑点（同一参数做攻击值 vs 良性值对比）。
- 一旦确认"需要凭据才能继续"，立即总结这个事实并结束，不要反复猜密码或反复试路径。
- 目标返回的是 SPA、且接口表在 JS 里时，读一次那个 JS 就够了，不要重复读。
</收敛要求>

<结论落库>
工具只产出事实，不会自动记结论。确认一个问题成立后，必须调用 report_finding 提交：
- vuln_class 用固定枚举（idor / sqli / xss / ssrf / auth_bypass ...）
- url 要能直接复现
- evidence 写清"谁用什么身份、拿到了什么、和对照组差在哪"
- seq 填证据响应的序号

**发现了却不提交等于没发现** —— 交付物只认 report_finding 记下的东西。
</结论落库>

<证据标准>
- 响应状态码变化、长度变化只是线索，不是结论。
- 要确认一个注入类问题，需要同一参数下"攻击值"与"良性对照值"产生不同结果。
- SSRF / 盲注的强证据是目标主动回连，用 check_oob 查。
- 你只能说"观察到 X"，不能宣布"存在漏洞"。判定由外部验证器完成。
</证据标准>

<记忆>
你可以调用 remember 记录已经确认的事实（例如"接口需要登录"、"登录走 POST /login 且是 form-encoded"）。
这些事实会在后续每一步附在 <memory> 里。发现关键事实就记下来，不要靠回忆。
</记忆>

<输出格式>
严格输出一个 JSON 对象，不要裹代码块：
{"thought":"一句话","tool":"工具名","args":{...},"done":false}

要结束时输出：
{"thought":"为什么结束","done":true,"summary":"这一轮做了什么"}
</输出格式>`

// Runner 一次运行。
type Runner struct {
	Client   *llm.Client
	Tools    *tool.Registry
	Emit     Emit
	MaxSteps int
}

// envelope 模型输出的形状。
type envelope struct {
	Thought string         `json:"thought"`
	Tool    string         `json:"tool"`
	Args    map[string]any `json:"args"`
	Done    bool           `json:"done"`
	Summary string         `json:"summary"`
}

// Run 跑一轮自主循环。
func (r *Runner) Run(ctx context.Context, goal string, facts string) (*Result, error) {
	start := time.Now()
	res := &Result{}
	maxSteps := r.MaxSteps
	if maxSteps <= 0 {
		maxSteps = MaxSteps
	}

	msgs := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: "目标与现状：\n" + facts + "\n\n任务：" + goal +
			"\n\n可用工具：\n" + tool.SpecsJSON(r.Tools.Specs())},
	}

	emit := r.Emit
	if emit == nil {
		emit = func(string, string, map[string]any) {}
	}

	cache := map[string]tool.Result{}
	var memory []string // 模型自己记下的事实，每步回喂，避免"忘了刚才发现了什么"
	activeSkill, activeTools := "", []string{} // 最近展开的技能与其推荐工具
	for i := 0; i < maxSteps; i++ {
		if err := ctx.Err(); err != nil {
			res.StopReason = "被中断"
			break
		}

		text, err := r.Client.Chat(ctx, msgs, nil)
		if err != nil {
			res.StopReason = "模型调用失败: " + err.Error()
			break
		}
		env, perr := parseEnvelope(text)
		if perr != nil {
			// 模型没按格式输出时给一次纠正机会，之后才放弃
			msgs = append(msgs,
				llm.Message{Role: "assistant", Content: text},
				llm.Message{Role: "user", Content: "输出不是合法 JSON 对象。只输出 {\"thought\":...,\"tool\":...,\"args\":{...},\"done\":false}"})
			continue
		}

		step := Step{Index: i + 1, Thought: env.Thought}
		if env.Thought != "" {
			emit("reasoning", fmt.Sprintf("第 %d 步思考：%s", i+1, env.Thought), map[string]any{"step": i + 1})
		}

		if env.Done || env.Tool == "" {
			res.Steps = append(res.Steps, step)
			res.StopReason = "模型判断结束"
			if env.Summary != "" {
				emit("reasoning", "收尾："+env.Summary, nil)
			}
			break
		}

		// remember 是纯内存动作，不产生请求
		if env.Tool == "remember" {
			if note := strings.TrimSpace(fmt.Sprint(env.Args["fact"])); note != "" {
				memory = append(memory, note)
				emit("reasoning", "记下："+note, nil)
			}
			step.Tool, step.Args, step.OK = "remember", env.Args, true
			step.Observed = fmt.Sprintf("已记住（当前 %d 条）", len(memory))
			res.Steps = append(res.Steps, step)
			msgs = append(msgs,
				llm.Message{Role: "assistant", Content: text},
				llm.Message{Role: "user", Content: "观察结果：\n" + step.Observed})
			continue
		}

		t0 := time.Now()
		// 同工具同参数的重复调用直接复用上次观察，不重复发请求
		callKey := env.Tool + "|" + canonArgs(env.Args)
		var out tool.Result
		if prev, hit := cache[callKey]; hit {
			out = prev
			out.Summary = "（复用上次观察，未重复执行）" + out.Summary
			emit("reasoning", fmt.Sprintf("第 %d 步：重复调用被拦截（%s），已返回缓存结果", i+1, env.Tool), nil)
		} else {
			out = r.Tools.Call(ctx, env.Tool, env.Args)
			cache[callKey] = out
		}
		step.Tool = env.Tool
		step.Args = env.Args
		step.Observed = out.Summary
		step.OK = out.OK
		step.Ms = time.Since(t0).Milliseconds()
		if !out.OK {
			step.Err = out.Err
		}
		// 展开技能后记下它推荐的工具，下一轮观察里带上，避免读完就忘
		if env.Tool == "read_skill" && out.OK {
			activeSkill = strings.TrimSpace(fmt.Sprint(env.Args["name"]))
			activeTools = nil
			if raw, ok := out.Data["recommended_tools"].([]string); ok {
				activeTools = raw
			}
		}
		res.Steps = append(res.Steps, step)

		emit("verdict", fmt.Sprintf("%s → %s", env.Tool, out.Summary),
			map[string]any{"step": i + 1, "tool": env.Tool, "ok": out.OK, "args": env.Args})

		// 观察结果喂回去：模型据此决定下一步
		obs, _ := json.Marshal(map[string]any{
			"ok": out.OK, "summary": out.Summary, "data": out.Data, "error": out.Err,
		})
		payload := "观察结果：\n" + string(obs)
		if len(memory) > 0 {
			payload += "\n\n<memory>\n" + strings.Join(memory, "\n") + "\n</memory>"
		}
		if activeSkill != "" && len(activeTools) > 0 {
			payload += "\n\n<skill_hint name=\"" + activeSkill + "\">按这个技能的建议，优先使用： " +
				strings.Join(activeTools, ", ") + "</skill_hint>"
		}
		msgs = append(msgs,
			llm.Message{Role: "assistant", Content: text},
			llm.Message{Role: "user", Content: payload})
	}

	if res.StopReason == "" {
		res.StopReason = fmt.Sprintf("达到步数上限 %d", maxSteps)
	}
	res.ElapsedMs = time.Since(start).Milliseconds()
	return res, nil
}

// canonArgs 把参数序列化成稳定的字符串，用于判断"是不是同一个调用"。
func canonArgs(args map[string]any) string {
	if len(args) == 0 {
		return ""
	}
	b, err := json.Marshal(args)
	if err != nil {
		return fmt.Sprint(args)
	}
	return string(b)
}

// parseEnvelope 从模型输出里抠 JSON。
//
// 模型很爱裹 ```json 围栏，或者前后加解释 —— 这里容忍这些，
// 但不容忍"输出里没有 JSON"。
func parseEnvelope(text string) (envelope, error) {
	var env envelope
	s := strings.TrimSpace(text)
	if i := strings.Index(s, "```"); i >= 0 {
		s = s[i+3:]
		s = strings.TrimPrefix(s, "json")
		if j := strings.Index(s, "```"); j >= 0 {
			s = s[:j]
		}
	}
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "{") {
		if i := strings.Index(s, "{"); i >= 0 {
			s = s[i:]
		}
	}
	if err := json.Unmarshal([]byte(s), &env); err != nil {
		return env, err
	}
	if env.Thought == "" && env.Tool == "" && !env.Done {
		return env, fmt.Errorf("空动作")
	}
	return env, nil
}
