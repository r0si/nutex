package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"nutex/daemon/internal/leak"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/orchestrator"
)

// 静态敏感面阶段的默认预算（请求数）。
//
// 为什么要有上限：这一阶段是"清单式"的，清单可以无限长（每个 CMS 都有一堆
// 备份后缀、每个主题目录都能再猜三层），没有上限就会把一次扫描变成目录爆破。
// 默认 16 条：够覆盖 Discuz 的模板 + 机密文件 + 存在性面，又不至于喧宾夺主。
const defaultStaticBudget = 16

// runStaticLeak 静态敏感面探测：模板源码 / 配置备份 / .env / .git / 安装锁。
//
// 放在爬取之后、agent 之前：agent 看的是"被渲染过的页面"，
// 而模板源码、.env、备份文件这类暴露面永远不会出现在渲染结果里。
// 这是确定性清单，不需要模型参与，也不该占用模型的步数。
//
// 返回新写入的结论条数。
func (e *Engine) runStaticLeak(ctx context.Context, rt *runtime, traffic []model.Exchange) int {
	if !rt.staticLeak || ctx.Err() != nil {
		return 0
	}
	limit := e.opt.StaticPaths
	if limit <= 0 {
		limit = defaultStaticBudget
	}

	profile := leak.Detect(traffic)
	themes := leak.ThemesFrom(traffic)
	plan := leak.Plan(profile, themes, limit)
	if len(plan) == 0 {
		return 0
	}

	rt.setPhase(orchestrator.PhaseSurface)
	e.emitEvent(orchestrator.Event{Kind: "phase", Message: fmt.Sprintf(
		"静态敏感面：%d 条候选（画像 %s%s）", len(plan), profile, themeNote(themes))})

	base := strings.TrimRight(rt.target, "/")

	// ── 对照组：一个必定不存在的路径。
	// 没有它，站点把"200 + 404 页"当兜底时，所有候选都会被误判成存在。
	baseline, baselineSeq := e.staticGet(rt, base+"/__nutex_missing_"+randTag()+".htm")
	if baseline.Resp.Status != 0 {
		e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
			"静态面对照组：不存在路径 → %d / %d 字节（用来识别 200 回落）",
			baseline.Resp.Status, baseline.Resp.Size())})
	}

	existing := map[string]bool{}
	if fs, err := rt.db.Findings(); err == nil {
		for _, f := range fs {
			existing[f.URL+"|"+f.VulnClass] = true
		}
	}

	var leaks, exists, blocked int
	for _, c := range plan {
		if ctx.Err() != nil {
			break
		}
		urlStr := base + c.Path
		ex, seq := e.staticGet(rt, urlStr)
		if ex.Resp.Status == 0 {
			continue // 请求失败/被 scope 拦下：不猜，直接跳过
		}
		v := leak.Classify(c, ex, baseline)

		switch v.Kind {
		case leak.KindLeak:
			leaks++
			e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
				"静态面命中 %s → %d / %d 字节：%s", c.Path, v.Status, v.Bytes, v.Reason)})
		case leak.KindExistence:
			exists++
			e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
				"静态面存在 %s → %d / %d 字节：%s", c.Path, v.Status, v.Bytes, v.Reason)})
		case leak.KindBlocked:
			blocked++
			e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
				"静态面被拒 %s → %d：%s", c.Path, v.Status, v.Reason)})
		case leak.KindFallback:
			e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
				"静态面回落 %s → %s", c.Path, v.Reason)})
		}

		// 只有"真的外泄"和"明确的机密文件存在性"才记结论：
		// 目录 200 但空、普通 404、WAF 拦截都不该污染结论表。
		if v.Kind != leak.KindLeak && !(v.Kind == leak.KindExistence && c.ReportExistence) {
			continue
		}
		if existing[urlStr+"|info_leak"] {
			continue
		}
		if err := e.saveStaticFinding(rt, c, v, urlStr, baseline, baselineSeq, ex, seq); err != nil {
			e.emitEvent(orchestrator.Event{Kind: "error", Message: "静态面结论落库失败: " + err.Error()})
			continue
		}
		existing[urlStr+"|info_leak"] = true
	}

	e.emitEvent(orchestrator.Event{Kind: "phase", Message: fmt.Sprintf(
		"静态面结束：泄露 %d · 存在 %d · 被拒 %d（共 %d 条候选）",
		leaks, exists, blocked, len(plan))})
	return leaks + exists
}

// staticGet 发一条只读请求，并返回它在 Workspace 里的行号。
//
// 行号用于结论页"点证据直接看报文"：静态面没有差分过程，
// 证据就是「基线 404」和「泄露响应」这两条报文本身。
func (e *Engine) staticGet(rt *runtime, rawURL string) (model.Exchange, int64) {
	ex, err := rt.rq.Send(model.Request{
		Method: "GET", URL: rawURL, Risk: model.RiskL0,
		Via: "static", HypothesisID: "static-leak",
	})
	if err != nil {
		return model.Exchange{}, 0
	}
	var seq int64
	// 取"刚写进去的那一行"：Exchanges() 是 harvest 正序，拿到的会是爬取的第一页。
	if last, err := rt.db.LastSeq(); err == nil {
		seq = last
	}
	return ex, seq
}

// saveStaticFinding 把一条静态面判定写成带证据的结论。
func (e *Engine) saveStaticFinding(rt *runtime, c leak.Candidate, v leak.Verdict,
	urlStr string, baseline model.Exchange, baselineSeq int64, ex model.Exchange, seq int64) error {

	sev, cvss, conf := c.Severity, c.CVSS, 0.95
	summary := fmt.Sprintf("未认证 GET %s → %d/%d 字节。%s。对照：不存在路径 %d/%d 字节，不含该特征。",
		c.Path, v.Status, v.Bytes, v.Reason, baseline.Resp.Status, baseline.Resp.Size())
	if v.Kind == leak.KindExistence {
		// 存在性不等于内容泄露：档位统一压到 low，避免报告虚高。
		sev, cvss, conf = "low", 3.1, 0.7
		summary = fmt.Sprintf("未认证 GET %s → %d/%d 字节。%s，但未取到文件内容（仅证明可访问）。",
			c.Path, v.Status, v.Bytes, v.Reason)
	}
	if v.Title != "" {
		summary += " 页面标题：" + v.Title + "。"
	}

	f := model.Finding{
		ID:              staticFindingID(urlStr, "info_leak"),
		HypothesisID:    "static-leak",
		Title:           c.Title,
		EvidenceSummary: summary,
		VulnClass:       "info_leak",
		Severity:        sev,
		CVSS:            cvss,
		Confidence:      conf,
		URL:             urlStr,
		Evidence: model.EvidenceBundle{
			Baseline: baseline,
			Signal:   ex,
		},
		ReplayRequest: []model.Request{{
			Method: "GET", URL: urlStr, Risk: model.RiskL0, Via: "static",
		}},
		Triage: "untriaged",
		TS:     time.Now(),
	}
	if baselineSeq > 0 || seq > 0 {
		f.EvidenceSeq = map[string]int64{}
		if baselineSeq > 0 {
			f.EvidenceSeq["baseline"] = baselineSeq
		}
		if seq > 0 {
			f.EvidenceSeq["signal"] = seq
		}
	}

	if err := rt.db.SaveFinding(f); err != nil {
		return err
	}
	e.emit(orchestrator.Event{Kind: "finding", Message: f.Title, Data: f})
	return nil
}

// staticFindingID 由 URL + 漏洞类派生稳定 ID：重扫同一目标时是同一条结论，
// 不会因为再扫一遍就多出一条重复项（triage 也能跟着保留）。
func staticFindingID(rawURL, vulnClass string) string {
	sum := sha256.Sum256([]byte(rawURL + "|" + vulnClass))
	return "static-" + hex.EncodeToString(sum[:6])
}

func randTag() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "0"
	}
	return hex.EncodeToString(b[:])
}

func themeNote(themes []string) string {
	if len(themes) == 0 {
		return ""
	}
	return "，主题 " + strings.Join(themes, "/")
}
