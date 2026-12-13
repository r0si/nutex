// Package config 管理本地配置文件（Workspace 根目录下的 config.json）。
//
// 存在的理由：模型端点和 Key 每次都用环境变量传太麻烦 ——
// 双击 NUTEX.exe 时根本没有环境变量可传。
//
// 安全约定：
//   - 文件权限 0600，只写 Key 的原文，不写进日志
//   - Masked() 给界面/接口用，Key 永远脱敏输出
//   - 环境变量优先于文件，方便临时切换而不改文件
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// FileName 配置文件名。
const FileName = "config.json"

// LLM 模型接入配置。
type LLM struct {
	Endpoint  string `json:"endpoint"`
	Model     string `json:"model"`
	Key       string `json:"key"`
	MaxTokens int    `json:"max_tokens,omitempty"`
	Cards     int    `json:"cards,omitempty"`
	MaxHyps   int    `json:"max_hyps,omitempty"`
}

// Configured 是否具备调用条件。
func (l LLM) Configured() bool {
	return strings.TrimSpace(l.Endpoint) != "" && strings.TrimSpace(l.Model) != ""
}

// Config 顶层配置。
type Config struct {
	LLM LLM `json:"llm"`
}

// Load 从目录读配置，环境变量覆盖文件值。
//
// 环境变量：
//
//	NUTEX_LLM        端点
//	NUTEX_LLM_MODEL  模型
//	NUTEX_LLM_KEY    Key（也接受 OPENAI_API_KEY）
func Load(dir string) Config {
	var c Config
	if b, err := os.ReadFile(filepath.Join(dir, FileName)); err == nil {
		_ = json.Unmarshal(b, &c)
	}
	if v := os.Getenv("NUTEX_LLM"); v != "" {
		c.LLM.Endpoint = v
	}
	if v := os.Getenv("NUTEX_LLM_MODEL"); v != "" {
		c.LLM.Model = v
	}
	if v := os.Getenv("NUTEX_LLM_KEY"); v != "" {
		c.LLM.Key = v
	} else if c.LLM.Key == "" {
		if v := os.Getenv("OPENAI_API_KEY"); v != "" {
			c.LLM.Key = v
		}
	}
	// 兜底默认值
	if c.LLM.Configured() {
		if c.LLM.MaxTokens <= 0 {
			c.LLM.MaxTokens = 8192 // reasoning 模型要留足思考预算
		}
		if c.LLM.Cards <= 0 {
			c.LLM.Cards = 40
		}
		if c.LLM.MaxHyps <= 0 {
			c.LLM.MaxHyps = 12
		}
	}
	return c
}

// Save 写配置（0600）。
func Save(dir string, c Config) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, FileName), b, 0o600)
}

// Masked 返回一份 Key 脱敏的副本，用于接口输出和界面展示。
func (c Config) Masked() Config {
	out := c
	k := out.LLM.Key
	if len(k) > 12 {
		out.LLM.Key = k[:6] + "…" + k[len(k)-4:]
	} else if k != "" {
		out.LLM.Key = "…"
	}
	return out
}

// KeyMask 单独的脱敏函数（也用于日志）。
func KeyMask(k string) string {
	if k == "" {
		return ""
	}
	if len(k) <= 12 {
		return "…"
	}
	return k[:6] + "…" + k[len(k)-4:]
}
