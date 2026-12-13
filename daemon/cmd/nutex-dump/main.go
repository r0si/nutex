// Command dump 是 Workspace 排障工具：不开引擎也能看库里有什么。
//
//	nutexd-dump -workdir .nutex -exchanges 30
//	nutexd-dump -workdir .nutex -findings
//	nutexd-dump -workdir .nutex -clusters
//	nutexd-dump -workdir .nutex -audit 40
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"nutex/daemon/internal/store"
)

func main() {
	var (
		workdir   = flag.String("workdir", ".nutex", "Workspace 目录")
		nEx       = flag.Int("exchanges", 20, "显示多少条观测流量（0=不显示）")
		nProbe    = flag.Int("probes", 0, "显示多少条探测流量")
		showCl    = flag.Bool("clusters", false, "显示攻击面簇")
		showFind  = flag.Bool("findings", false, "显示结论")
		nAudit    = flag.Int("audit", 0, "显示多少条审计")
		bodyChars = flag.Int("body", 0, "每条流量附带多少字符的响应正文（0=不显示）")
	)
	flag.Parse()

	db, err := store.Open(*workdir, store.Meta{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		os.Exit(1)
	}
	defer db.Close()

	st := db.Stats()
	fmt.Printf("Workspace %s\n  观测 %d / 探测 %d / 簇 %d / 假设 %d / 结论 %d / 审计 %d / 库 %.1f KB\n\n",
		st.Workspace, st.Exchanges, st.Probes, st.Clusters, st.Hypotheses,
		st.Findings, st.Audit, float64(st.DBBytes)/1024)

	if *nEx > 0 {
		exs, _ := db.Exchanges(*nEx)
		fmt.Printf("── 观测流量（前 %d 条）\n", len(exs))
		for _, e := range exs {
			fmt.Printf("  %-4s %-3d %6dB  %-4s %s\n", e.Req.Method, e.Resp.Status,
				e.Size(), e.Via, truncate(e.Req.URL, 110))
			if *bodyChars > 0 {
				t := strings.ReplaceAll(string(e.Resp.Body), "\n", " ")
				fmt.Printf("        ct=%q  %s\n", e.Resp.Header("content-type"),
					truncate(t, *bodyChars))
			}
		}
		fmt.Println()
	}
	if *nProbe > 0 {
		exs, _ := db.ProbeExchanges(*nProbe)
		fmt.Printf("── 探测流量（前 %d 条）\n", len(exs))
		for _, e := range exs {
			fmt.Printf("  %-4s %-3d %6dB  %s\n", e.Req.Method, e.Resp.Status,
				e.Size(), truncate(e.Req.URL, 120))
		}
		fmt.Println()
	}
	if *showCl {
		cs, _ := db.Clusters()
		fmt.Printf("── 攻击面簇（%d）\n", len(cs))
		for _, c := range cs {
			fmt.Printf("  %-12s %5.1f  n=%-4d %-10v %s\n", c.ID, c.Score,
				c.RequestCount, c.StatusCodes, truncate(c.URLTemplate, 90))
		}
		fmt.Println()
	}
	if *showFind {
		fs, _ := db.Findings()
		fmt.Printf("── 结论（%d）\n", len(fs))
		for _, f := range fs {
			fmt.Printf("  [%s] %-14s cvss=%4.1f  %s\n", strings.ToUpper(f.Severity),
				f.VulnClass, f.CVSS, truncate(f.URL, 100))
		}
		fmt.Println()
	}
	if *nAudit > 0 {
		recs, _ := db.Audit(*nAudit)
		fmt.Printf("── 审计（最近 %d 条）\n", len(recs))
		for _, r := range recs {
			fmt.Printf("  %s %-14s %-5s %s %s\n", r.TS.Format("15:04:05"), r.Action,
				r.Verdict, r.Rule, truncate(r.URL, 80))
		}
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
