// Package plugin 是工具总线：引擎不内嵌任何工具逻辑，只认一套 TaskSpec 协议。
//
// 设计约束（三条硬线，缺一条就退化成"给每个工具开一个绕过护栏的口子"）：
//
//  1. 插件不直接联网。它拿到的只有本机回环端点，所有请求仍然过 Requester
//     的 Scope / Policy / 审计。
//  2. 插件返回结构化 Exchange 列表，不是自然语言结论。判定权在验证器。
//  3. 插件自己声明的 risk 只是"申请"，由策略引擎裁决；插件无权自我提权。
//
// 传输层：stdio + JSON-RPC 2.0（MCP 兼容子集）。进程隔离，崩溃不影响主循环。
package plugin

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"time"

	"nutex/daemon/internal/model"
)

// Spec 插件清单（tools/list 的返回项）。
type Spec struct {
	Name        string          `json:"name"`
	Version     string          `json:"version"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
	// 插件申请的最高风险等级。策略引擎可以降级，不能升级。
	MaxRisk model.RiskLevel `json:"max_risk"`
	// NetAccess 必须为 false。为 true 的插件在加载阶段就被拒绝。
	NetAccess bool `json:"net_access"`
}

// Request 一次插件调用。
type Request struct {
	Tool string          `json:"tool"`
	Args json.RawMessage `json:"args"`
	// Scope 本机回环端点，插件只能往这里发包。
	Scope ScopeHandle `json:"scope"`
}

// ScopeHandle 交给插件的网络入口。
type ScopeHandle struct {
	BaseURL string `json:"base_url"` // 例如 http://127.0.0.1:45512/proxy
	Token   string `json:"token"`
}

// Result 插件返回值。只能是结构化流量 + 自述，不能是结论。
type Result struct {
	Exchanges []model.Exchange `json:"exchanges"`
	Notes     string           `json:"notes,omitempty"`
	Cost      int              `json:"cost,omitempty"`
}

// ─────────────────────────────────────────── JSON-RPC 2.0 最小实现

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Client 一个插件进程的连接。
type Client struct {
	spec   Spec
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	mu     sync.Mutex
	nextID int64
	closed bool
}

// Launch 启动插件进程并完成握手。
//
// 安全门：NetAccess=true 的插件直接拒绝加载 —— 它必须走 Scope 回环。
func Launch(ctx context.Context, path string, args ...string) (*Client, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("plugin launch: %w", err)
	}
	c := &Client{cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout)}

	spec, err := c.listSpec()
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("plugin handshake: %w", err)
	}
	if spec.NetAccess {
		_ = c.Close()
		return nil, fmt.Errorf("plugin %q 声明需要直连网络，拒绝加载（必须走 Scope 回环）", spec.Name)
	}
	c.spec = spec
	return c, nil
}

// Spec 返回插件清单。
func (c *Client) Spec() Spec { return c.spec }

// Call 调用一个工具。
func (c *Client) Call(ctx context.Context, tool string, args any, sh ScopeHandle) (*Result, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	params, _ := json.Marshal(Request{Tool: tool, Args: raw, Scope: sh})
	out, err := c.roundTrip(ctx, "tools/call", params)
	if err != nil {
		return nil, err
	}
	var res Result
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, fmt.Errorf("plugin 返回格式非法（只接受结构化 Exchange）: %w", err)
	}
	return &res, nil
}

func (c *Client) listSpec() (Spec, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := c.roundTrip(ctx, "tools/list", json.RawMessage(`{}`))
	if err != nil {
		return Spec{}, err
	}
	var spec Spec
	if err := json.Unmarshal(out, &spec); err != nil {
		return Spec{}, err
	}
	return spec, nil
}

func (c *Client) roundTrip(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, fmt.Errorf("plugin 已关闭")
	}
	c.nextID++
	req := rpcRequest{JSONRPC: "2.0", ID: c.nextID, Method: method, Params: params}
	b, _ := json.Marshal(req)
	if _, err := c.stdin.Write(append(b, '\n')); err != nil {
		return nil, err
	}

	type outcome struct {
		line []byte
		err  error
	}
	ch := make(chan outcome, 1)
	go func() {
		line, err := c.stdout.ReadBytes('\n')
		ch <- outcome{line, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case o := <-ch:
		if o.err != nil {
			return nil, o.err
		}
		var resp rpcResponse
		if err := json.Unmarshal(o.line, &resp); err != nil {
			return nil, err
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("plugin error %d: %s", resp.Error.Code, resp.Error.Message)
		}
		return resp.Result, nil
	}
}

// Close 结束插件进程。
func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	_ = c.stdin.Close()
	if c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
	return c.cmd.Wait()
}
