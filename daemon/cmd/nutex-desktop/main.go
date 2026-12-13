//go:build windows

// Command nutex-desktop 是双击即用的桌面入口。
//
// 它和 nutexd 是同一个引擎，区别只在"怎么启动"：
//   - 用 -H=windowsgui 编译，双击不弹黑框
//   - 没有 stdout，日志写文件
//   - **不自动打开浏览器**：只在数据目录放一个「控制台.url」快捷方式，
//     想开的时候双击它。加 -open 参数才会自动拉起默认浏览器。
//   - 已经在跑就什么都不做（避免重复实例）
//
// 需要看日志或做脚本化调用时用 nutexd。
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"nutex/daemon/internal/api"
	"nutex/daemon/internal/config"
	"nutex/daemon/internal/engine"
)

const (
	defaultPort = 8898
	appName     = "NUTEX"
)

func main() {
	openFlag := flag.Bool("open", false, "启动后自动打开默认浏览器（默认不打开）")
	flag.Parse()

	base := exeDir()
	root := filepath.Join(base, "nutex-data")
	if !writable(base) {
		if la, err := os.UserCacheDir(); err == nil {
			root = filepath.Join(la, "nutex")
		}
	}
	_ = os.MkdirAll(root, 0o700)

	// 日志落文件：GUI 子系统没有控制台，出事只能靠它
	logPath := filepath.Join(root, "desktop.log")
	if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		log.SetOutput(f)
		defer f.Close()
	}
	log.Printf("=== %s 启动 %s ===", appName, time.Now().Format(time.RFC3339))

	addr := fmt.Sprintf("127.0.0.1:%d", defaultPort)
	url := "http://" + addr + "/"

	// 单实例：端口已在监听就直接退出，不再起第二个引擎
	if portInUse(addr) {
		log.Printf("已有实例在 %s，本次退出", addr)
		if *openFlag {
			openBrowser(url)
		}
		return
	}

	cfg := config.Load(root)
	llmOpts := engine.LLMOpts{
		Endpoint: cfg.LLM.Endpoint, Model: cfg.LLM.Model, Key: cfg.LLM.Key,
		Cards: cfg.LLM.Cards, MaxHyps: cfg.LLM.MaxHyps, Tokens: cfg.LLM.MaxTokens,
	}
	eng, err := engine.New(engine.Options{
		Root: root, ProxyAddr: "127.0.0.1:8899",
		Collect: 30 * time.Second, RPS: 8, Workers: 4, TopK: 80,
		MaxPages: 120, MaxDepth: 3,
		LLM:      llmOpts,
	})
	if err != nil {
		log.Printf("引擎初始化失败: %v", err)
		fatalBox("NUTEX 启动失败", err.Error()+"\n\n日志: "+logPath)
		return
	}

	// 放一个快捷方式，用户想开控制台时双击它 —— 比自动弹浏览器安静得多
	shortcut := filepath.Join(root, "控制台.url")
	_ = os.WriteFile(shortcut, []byte("[InternetShortcut]\r\nURL="+url+"\r\n"), 0o600)

	if cfg.LLM.Configured() {
		log.Printf("模型：%s @ %s（key %s）", cfg.LLM.Model, cfg.LLM.Endpoint,
			config.KeyMask(cfg.LLM.Key))
	} else {
		log.Printf("模型：未配置，使用规则引擎")
	}
	log.Printf("控制台 %s", url)
	log.Printf("快捷方式 %s", shortcut)
	log.Printf("工作区 %s", root)

	if *openFlag {
		openBrowser(url)
	}

	if err := api.Serve(addr, eng); err != nil && err != http.ErrServerClosed {
		log.Printf("服务退出: %v", err)
		fatalBox("NUTEX 服务异常退出", err.Error()+"\n\n日志: "+logPath)
	}
}

// ─────────────────────────────────────────── 辅助

func exeDir() string {
	p, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(p)
}

func writable(dir string) bool {
	f, err := os.CreateTemp(dir, ".wtest-*")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	_ = os.Remove(name)
	return true
}

func portInUse(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// openBrowser 只在显式 -open 时调用。
func openBrowser(url string) {
	if err := exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start(); err == nil {
		return
	}
	_ = exec.Command("cmd", "/c", "start", "", url).Start()
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}
