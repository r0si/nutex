// Package llm 是 NUTEX 的模型接入层：一个最小、可审计的 OpenAI 兼容客户端。
//
// 为什么要自己写而不是引 SDK：这个客户端需要做的不是"对话"，而是
// **把模型输出钉死在 JSON Schema 上**，并且对失败有明确的降级语义。
// 一百多行的标准库实现比引入一个 SDK 更可控，也更容易单测。
//
// 支持的端点（都走 /chat/completions 协议）：
//   - OpenAI / DeepSeek / Moonshot / 各类中转
//   - Ollama（http://127.0.0.1:11434/v1，这就是离线方案）
//   - vLLM / SGLang / LM Studio 等本地推理服务
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Config 连接配置。
type Config struct {
	Endpoint    string  `json:"endpoint"`     // 例如 https://api.openai.com/v1
	Model       string  `json:"model"`        // 例如 gpt-4o-mini / qwen2.5:7b
	APIKey      string  `json:"-"`            // 不进日志
	Temperature float64 `json:"temperature"`
	MaxTokens   int     `json:"max_tokens"`
	Timeout     time.Duration
	// JSONSchema 服务端是否支持 response_format=json_schema。
	// 首次收到 400 会自动关掉并重试一次（见 Chat）。
	JSONSchema bool
}

// Configured 是否具备调用条件。
func (c Config) Configured() bool { return c.Endpoint != "" && c.Model != "" }

// Stats 调用统计。进报告，也让操作员知道花了多少钱。
type Stats struct {
	Calls       int     `json:"calls"`
	OK          int     `json:"ok"`
	Retries     int     `json:"retries"`
	Failures    int     `json:"failures"`
	PromptTok   int     `json:"prompt_tokens"`
	ComplTok    int     `json:"completion_tokens"`
	LatencyMs   int64   `json:"latency_ms"`
	SchemaMode  string  `json:"schema_mode"` // json_schema | json_object | prompt_only
	LastError   string  `json:"last_error,omitempty"`
}

// Message 一条对话消息。
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Client 最小客户端。并发安全。
type Client struct {
	cfg Config
	hc  *http.Client

	mu          sync.Mutex
	stats       Stats
	schemaMode  string
}

// New 构造客户端。
func New(cfg Config) *Client {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 120 * time.Second
	}
	// reasoning 模型的思考 token 也算在 max_tokens 里，
	// 3072 会被思考吃掉导致正文截断（实测 deepseek-v4.1-flash 单条假设就烧 258 个思考 token）。
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = 4096
	}
	if cfg.Temperature == 0 {
		cfg.Temperature = 0.2
	}
	mode := "prompt_only"
	if cfg.JSONSchema {
		mode = "json_schema"
	}
	return &Client{
		cfg:        cfg,
		hc:         &http.Client{Timeout: cfg.Timeout},
		schemaMode: mode,
	}
}

// Stats 返回统计快照。
func (c *Client) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	s.SchemaMode = c.schemaMode
	return s
}

// Model 返回模型名。
func (c *Client) Model() string { return c.cfg.Model }

// ErrNotConfigured 未配置端点。
var ErrNotConfigured = errors.New("llm: 未配置 endpoint/model")

// Chat 发一次对话，返回助手文本。
//
// schema 非 nil 时优先用 response_format=json_schema 约束输出；
// 服务端不认这个字段会返回 400，此时自动降级为 json_object，
// 再不行就只靠 prompt 约束（调用方仍必须做本地校验）。
func (c *Client) Chat(ctx context.Context, msgs []Message, schema map[string]any) (string, error) {
	if !c.cfg.Configured() {
		return "", ErrNotConfigured
	}

	text, err := c.chatOnce(ctx, msgs, schema, c.currentMode())
	if err == nil {
		return text, nil
	}

	// 400/422 多半是 response_format 不被支持，逐级降级后重试一次
	if isUnsupportedFormat(err) {
		c.mu.Lock()
		switch c.schemaMode {
		case "json_schema":
			c.schemaMode = "json_object"
		default:
			c.schemaMode = "prompt_only"
		}
		mode := c.schemaMode
		c.mu.Unlock()
		return c.chatOnce(ctx, msgs, schema, mode)
	}
	return "", err
}

func (c *Client) currentMode() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.schemaMode
}

type chatRequest struct {
	Model       string      `json:"model"`
	Messages    []Message   `json:"messages"`
	Temperature float64     `json:"temperature"`
	MaxTokens   int         `json:"max_tokens,omitempty"`
	Stream      bool        `json:"stream"`
	ResponseFmt any         `json:"response_format,omitempty"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    any    `json:"code"`
	} `json:"error"`
}

func (c *Client) chatOnce(ctx context.Context, msgs []Message, schema map[string]any, mode string) (string, error) {
	body := chatRequest{
		Model:       c.cfg.Model,
		Messages:    msgs,
		Temperature: c.cfg.Temperature,
		MaxTokens:   c.cfg.MaxTokens,
	}
	switch mode {
	case "json_schema":
		body.ResponseFmt = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   "nutex_hypotheses",
				"strict": true,
				"schema": schema,
			},
		}
	case "json_object":
		body.ResponseFmt = map[string]any{"type": "json_object"}
	}

	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}

	url := strings.TrimRight(c.cfg.Endpoint, "/") + "/chat/completions"
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			c.mu.Lock()
			c.stats.Retries++
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(time.Duration(attempt) * 800 * time.Millisecond):
			}
		}

		start := time.Now()
		text, usage, err := c.do(ctx, url, raw)
		c.mu.Lock()
		c.stats.Calls++
		c.stats.LatencyMs += time.Since(start).Milliseconds()
		if err == nil {
			c.stats.OK++
			c.stats.PromptTok += usage[0]
			c.stats.ComplTok += usage[1]
		} else {
			c.stats.LastError = err.Error()
		}
		c.mu.Unlock()

		if err == nil {
			return text, nil
		}
		lastErr = err
		if !retryable(err) {
			break
		}
	}
	c.mu.Lock()
	c.stats.Failures++
	c.mu.Unlock()
	return "", lastErr
}

func (c *Client) do(ctx context.Context, url string, payload []byte) (string, [2]int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return "", [2]int{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}

	resp, err := c.hc.Do(req)
	if err != nil {
		return "", [2]int{}, fmt.Errorf("llm: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))

	if resp.StatusCode != http.StatusOK {
		var cr chatResponse
		_ = json.Unmarshal(data, &cr)
		msg := strings.TrimSpace(cr.ErrorMessage())
		if msg == "" {
			msg = strings.TrimSpace(string(data))
		}
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return "", [2]int{}, &HTTPError{Status: resp.StatusCode, Body: msg}
	}

	var cr chatResponse
	if err := json.Unmarshal(data, &cr); err != nil {
		return "", [2]int{}, fmt.Errorf("llm: 响应不是合法 JSON: %w", err)
	}
	if len(cr.Choices) == 0 {
		return "", [2]int{}, fmt.Errorf("llm: 空 choices")
	}
	return cr.Choices[0].Message.Content,
		[2]int{cr.Usage.PromptTokens, cr.Usage.CompletionTokens}, nil
}

// ErrorMessage 兼容不同服务端错误结构。
func (r *chatResponse) ErrorMessage() string {
	if r.Error != nil {
		return r.Error.Message
	}
	return ""
}

// HTTPError 服务端返回非 200。
type HTTPError struct {
	Status int
	Body   string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("llm http %d: %s", e.Status, e.Body)
}

func isUnsupportedFormat(err error) bool {
	var he *HTTPError
	if errors.As(err, &he) {
		if he.Status == http.StatusBadRequest || he.Status == http.StatusUnprocessableEntity {
			b := strings.ToLower(he.Body)
			return strings.Contains(b, "response_format") || strings.Contains(b, "json_schema") ||
				strings.Contains(b, "unsupported") || strings.Contains(b, "unknown")
		}
	}
	return false
}

func retryable(err error) bool {
	var he *HTTPError
	if errors.As(err, &he) {
		switch he.Status {
		case 408, 409, 425, 429, 500, 502, 503, 504:
			return true
		default:
			return false // 4xx 里除上述之外重试也没用
		}
	}
	return true // 网络层错误可以重试
}
