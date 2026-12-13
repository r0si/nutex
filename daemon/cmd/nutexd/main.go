// Command nutexd 是 NUTEX 本地守护引擎（控制台版）。
//
// 它把内核交给 internal/engine，自己只负责三件事：解析参数、暴露 HTTP API、打印摘要。
// 界面上的"+ 新目标"走的就是同一个 engine.Start —— 运行中切目标不需要重启进程。
//
// 无窗口桌面启动请用 cmd/nutex-desktop。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"nutex/daemon/internal/api"
	"nutex/daemon/internal/config"
	"nutex/daemon/internal/engine"
	"nutex/daemon/internal/store"
)

func main() {
	var (
		target   = flag.String("target", "", "目标根 URL（留空则只起控制台，在界面上添加目标）")
		scopeF   = flag.String("scope", "", "授权清单 JSON 路径；缺省按 target 推导")
		workdir  = flag.String("workdir", ".nutex", "Workspace 根目录")
		proxyAdr = flag.String("proxy", "127.0.0.1:8899", "MITM 代理监听地址")
		collect  = flag.Duration("collect", 30*time.Second, "采集时长；0 表示等到 Ctrl+C")
		out      = flag.String("out", "", "报告输出路径（CLI 模式）")
		workers  = flag.Int("workers", 4, "内循环并发数")
		topk     = flag.Int("topk", 80, "送入规划的卡片数上限")
		rps      = flag.Float64("rps", 8, "全局速率上限")
		apiAddr  = flag.String("api", "127.0.0.1:8898", "控制台监听地址；空字符串表示纯 CLI")
		initCA   = flag.Bool("init-ca", false, "只生成 CA 证书后退出")
		passive  = flag.Bool("passive", false, "只做被动审计，不发主动探测请求")
		resume   = flag.Bool("resume", false, "断点续测（复用 Workspace 里的流量与已测组合）")
		crawlOn  = flag.Bool("crawl", false, "从 -target 起步爬取（不用代理/浏览器）")
		maxPages = flag.Int("max-pages", 120, "爬取页数上限")
		maxDepth = flag.Int("max-depth", 3, "爬取深度上限")
		maxSteps = flag.Int("max-steps", 0, "单 agent 步数上限；0 表示按端点规模自动分配")

		llmEndpoint = flag.String("llm", "", "OpenAI 兼容端点，如 http://127.0.0.1:11434/v1")
		llmModel    = flag.String("llm-model", "", "模型名")
		llmKey      = flag.String("llm-key", "", "API Key（也读 NUTEX_LLM_KEY / OPENAI_API_KEY）")
		llmCards    = flag.Int("llm-cards", 40, "每轮送给模型的卡片数")
		llmMaxHyps  = flag.Int("llm-max", 12, "每轮模型最多产出几条假设")
		llmTokens   = flag.Int("llm-max-tokens", 4096, "模型单次输出 token 上限")
	)
	flag.Parse()

	// 优先级：命令行 > 环境变量 > config.json
	cfg := config.Load(*workdir)
	if *llmEndpoint != "" {
		cfg.LLM.Endpoint = *llmEndpoint
	}
	if *llmModel != "" {
		cfg.LLM.Model = *llmModel
	}
	if *llmKey != "" {
		cfg.LLM.Key = *llmKey
	}
	if *llmTokens > 0 {
		cfg.LLM.MaxTokens = *llmTokens
	}
	if *llmCards > 0 {
		cfg.LLM.Cards = *llmCards
	}
	if *llmMaxHyps > 0 {
		cfg.LLM.MaxHyps = *llmMaxHyps
	}

	eng, err := engine.New(engine.Options{
		Root: *workdir, ProxyAddr: *proxyAdr, Collect: *collect, RPS: *rps,
		Workers: *workers, TopK: *topk, MaxPages: *maxPages, MaxDepth: *maxDepth,
		Passive: *passive,
		LLM: engine.LLMOpts{Endpoint: cfg.LLM.Endpoint, Model: cfg.LLM.Model,
			Key: cfg.LLM.Key, Cards: cfg.LLM.Cards, MaxHyps: cfg.LLM.MaxHyps,
			Tokens: cfg.LLM.MaxTokens},
	})
	if err != nil {
		log.Fatalf("nutexd: %v", err)
	}
	if *initCA {
		fmt.Println("CA 已就绪:", eng.CAPath())
		return
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// 带 target 就直接开始；不带就先起控制台，让用户在界面上添加
	so := engine.StartOpts{
		Target: *target, Collect: *collect, Crawl: *crawlOn, Resume: *resume,
		ProxyAddr: *proxyAdr, LLMEndpoint: *llmEndpoint, LLMModel: *llmModel,
		MaxSteps: *maxSteps,
	}
	if f := *scopeF; f != "" {
		if b, err := os.ReadFile(f); err == nil {
			so.ScopeJSON = string(b)
		} else {
			log.Fatalf("读取 scope 失败: %v", err)
		}
	}

	if *apiAddr == "" {
		// 纯 CLI：跑完就退
		if err := eng.Start(so); err != nil {
			log.Fatalf("nutexd: %v", err)
		}
		<-ctx.Done()
		if rep := eng.Report(); rep != nil {
			printSummary(rep)
			if *out != "" {
				b, _ := json.MarshalIndent(rep, "", "  ")
				_ = os.WriteFile(*out, b, 0o600)
				fmt.Println("报告已写入:", *out)
			}
		}
		return
	}

	go func() {
		if *target != "" || *resume {
			if err := eng.Start(so); err != nil {
				log.Printf("启动目标失败: %v", err)
			}
		}
	}()

	fmt.Println("控制台: http://" + *apiAddr)
	if err := api.ServeContext(ctx, *apiAddr, eng); err != nil && err != http.ErrServerClosed {
		log.Fatalf("API: %v", err)
	}
	eng.Stop()
}

func printSummary(r *engine.RunReport) {
	fmt.Printf("\n%s\n", strings.Repeat("─", 70))
	fmt.Printf("折叠: %d 条流量 → %d 个簇（%.1f× 压缩）\n",
		r.Fold.RawExchanges, r.Fold.Selected, r.Fold.Compression)
	fmt.Printf("自主循环: %d 轮，停止原因：%s\n", len(r.Rounds), r.StopReason)
	for _, rd := range r.Rounds {
		fmt.Printf("  轮 %d: 计划 %d / 执行 %d / 通过 %d / 失败 %d / 新增 %d  (%dms)\n",
			rd.Index, rd.Planned, rd.Valid, rd.Passed, rd.Failed, rd.NewFindings, rd.DurationMs)
		if rd.Intent != "" {
			fmt.Printf("        意图: %s\n", rd.Intent)
		}
	}
	fmt.Printf("记忆: 已确认 %d / 已排除 %d / 不稳定 %d / 请求 %d\n",
		r.Memory.ConfirmedCount, r.Memory.ExcludedCount, r.Memory.UnstableCount, r.Requests)
	if st, ok := r.Store.(store.Stats); ok {
		fmt.Printf("Workspace: 流量 %d / 簇 %d / 结论 %d / 审计 %d / 库 %.1f KB\n",
			st.Exchanges, st.Clusters, st.Findings, st.Audit, float64(st.DBBytes)/1024)
	}
	fmt.Printf("%s\n", strings.Repeat("─", 70))
	if len(r.Findings) == 0 {
		fmt.Println("未确认问题。")
		return
	}
	for i, f := range r.Findings {
		fmt.Printf("%d. [%s] %s\n", i+1, strings.ToUpper(f.Severity), f.Title)
		fmt.Printf("   %s  cvss=%.1f  class=%s\n", f.URL, f.CVSS, f.VulnClass)
		fmt.Printf("   证据: baseline=%dB signal=%dB",
			f.Evidence.Baseline.Resp.Size(), f.Evidence.Signal.Resp.Size())
		if f.Evidence.Benign != nil {
			fmt.Printf(" benign=%dB", f.Evidence.Benign.Resp.Size())
		}
		fmt.Println()
	}
}

// ─────────────────────────────────────────── 入口
