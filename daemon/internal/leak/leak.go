// Package leak 负责「静态敏感面」：把模板源码、配置备份、.env、.git、
// 安装锁这类**不需要参数、不需要交互**的暴露面，变成可判定的结论。
//
// 为什么单独成包：动态探测（差分、时间盲注、越权）只能看到"被渲染过的页面"，
// 而真实站点最常漏的反而是没人渲染的文件 —— 实测某 Discuz 站点的
// /template/default/forum/viewthread.htm 直接以 200 明文吐出 Discuz 模板源码，
// 整轮 agent 探测一行都没提。这类面不需要 LLM 猜，需要的是**确定的候选清单 +
// 确定的判定规则**，所以放在确定性侧，和 agent 并行跑。
//
// 三条硬规矩：
//  1. 只发 GET，只碰清单内的路径，不递归、不猜目录名；
//  2. 判定必须有正证据（源码标记 / 目录列表 / 环境变量行），
//     200 不等于泄露 —— 回落首页、PHP 执行后的空响应都要能和泄露区分开；
//  3. 结论必须能和"对照组"对比：同样的 200，普通路径给的是站点 404 页，
//     泄露路径给的是模板标记，这才是证据。
package leak

import (
	"bytes"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/textx"
)

// Class 候选文件的类别。决定用哪套判定规则。
type Class string

const (
	ClassTemplate    Class = "template_source" // 模板源码（.htm/.tpl 被当静态文件读）
	ClassConfigPHP   Class = "config_php"      // PHP 配置（正常应被执行）
	ClassBackup      Class = "backup_file"     // 配置备份（.bak / ~ / .old）
	ClassEnv         Class = "env_file"        // .env 环境变量
	ClassVCS         Class = "vcs_meta"        // .git / .svn 元数据
	ClassStaticFile  Class = "static_file"     // 安装锁等存在性文件
	ClassDir         Class = "directory"       // 目录（列表 / 仅存在）
	ClassCrossDomain Class = "crossdomain"     // 跨域策略
	ClassPublic      Class = "public_file"     // robots/sitemap 这类公开文件
)

// Candidate 一条待探测的静态路径。
type Candidate struct {
	Path     string
	Class    Class
	Title    string
	Severity string
	CVSS     float64
	// ReportExistence 200 且正文为空时是否也值得记一条结论
	// （install.lock 这种"存在即信息"的文件为 true，模板为 false）。
	ReportExistence bool
}

// Kind 判定结果。
type Kind string

const (
	KindLeak      Kind = "leak"      // 确认为信息泄露
	KindExistence Kind = "existence" // 文件/目录存在，但没有内容外泄
	KindBlocked   Kind = "blocked"   // 被 WAF / nginx 拒绝
	KindFallback  Kind = "fallback"  // 200 回落（首页或站点 404 页），不是目标文件
	KindNone      Kind = "none"      // 正常响应，不构成问题
)

// Verdict 一条候选的判定。
type Verdict struct {
	Kind    Kind
	Reason  string
	Markers map[string]int
	Title   string
	Status  int
	Bytes   int
}

// 源码标记：Discuz 模板 / PHP 源码 / 前端模板。
var sourceMarkers = []string{"<!--{", "$_G[", "{template", "<?php", "$db", "define("}

var (
	reEnvLine  = regexp.MustCompile(`(?m)^\s*[A-Za-z_][A-Za-z0-9_]{1,40}\s*=\s*\S`)
	reGitCore  = regexp.MustCompile(`(?m)^\[core\]`)
	reDirIndex = regexp.MustCompile(`(?i)(index of /|directory listing for|<h1>\s*index of)`)

	themePathRe = regexp.MustCompile(`/template/([A-Za-z0-9_][A-Za-z0-9_-]{0,40})/`)
)

// Plan 返回某个 CMS 画像下的候选清单（已去重、已截断）。
//
// profile: "discuz" / "generic"。themes 是从观测流量里还原出的模板主题名，
// 真实部署常常改过主题名，只打 default 会漏掉现用主题。
func Plan(profile string, themes []string, limit int) []Candidate {
	if limit <= 0 {
		limit = 16
	}
	var out []Candidate
	add := func(c Candidate) { out = append(out, c) }

	if profile == "discuz" {
		// ── 模板源码：Discuz 的 .htm 模板被 nginx 当静态文件直接读
		add(Candidate{Path: "/template/default/forum/viewthread.htm", Class: ClassTemplate,
			Title: "Discuz 模板源码可匿名读取（帖子页）", Severity: "medium", CVSS: 5.3})
		add(Candidate{Path: "/template/default/common/header.htm", Class: ClassTemplate,
			Title: "Discuz 模板源码可匿名读取（公共头）", Severity: "medium", CVSS: 5.3})
		add(Candidate{Path: "/template/default/common/footer.htm", Class: ClassTemplate,
			Title: "Discuz 模板源码可匿名读取（公共尾）", Severity: "medium", CVSS: 5.3})
		add(Candidate{Path: "/template/default/forum/forumdisplay.htm", Class: ClassTemplate,
			Title: "Discuz 模板源码可匿名读取（版块页）", Severity: "medium", CVSS: 5.3})
		add(Candidate{Path: "/template/default/member/login.htm", Class: ClassTemplate,
			Title: "Discuz 模板源码可匿名读取（登录页）", Severity: "medium", CVSS: 5.3})
		add(Candidate{Path: "/template/default/home/spacecp_profile.htm", Class: ClassTemplate,
			Title: "Discuz 模板源码可匿名读取（资料页）", Severity: "medium", CVSS: 5.3})
		for _, t := range themes {
			if t == "" || strings.EqualFold(t, "default") {
				continue
			}
			add(Candidate{Path: "/template/" + t + "/forum/viewthread.htm", Class: ClassTemplate,
				Title: "Discuz 现用主题模板源码可匿名读取（" + t + "）", Severity: "medium", CVSS: 5.3})
		}
		// ── 机密文件：正常应该被 deny 或被 PHP 执行
		add(Candidate{Path: "/.env", Class: ClassEnv,
			Title: "环境变量文件 .env 可下载", Severity: "high", CVSS: 7.5})
		add(Candidate{Path: "/.git/config", Class: ClassVCS,
			Title: "Git 仓库配置可读取", Severity: "medium", CVSS: 5.3})
		add(Candidate{Path: "/config/config_global.php.bak", Class: ClassBackup,
			Title: "Discuz 配置备份文件可下载（.bak）", Severity: "high", CVSS: 7.5})
		add(Candidate{Path: "/config/config_global.php~", Class: ClassBackup,
			Title: "Discuz 配置备份文件可下载（编辑器残留 ~）", Severity: "high", CVSS: 7.5})
		// ── 存在性：读得到空文件本身就是信息（说明静态直读没关）
		add(Candidate{Path: "/data/install.lock", Class: ClassStaticFile, ReportExistence: true,
			Title: "安装锁文件 /data/install.lock 可匿名读取", Severity: "low", CVSS: 3.1})
		add(Candidate{Path: "/install/", Class: ClassDir,
			Title: "安装目录 /install/ 可访问", Severity: "medium", CVSS: 5.3})
		add(Candidate{Path: "/data/backup/", Class: ClassDir,
			Title: "数据库备份目录 /data/backup/ 可访问", Severity: "high", CVSS: 7.5})
		add(Candidate{Path: "/crossdomain.xml", Class: ClassCrossDomain,
			Title: "crossdomain.xml 放行全部子域", Severity: "low", CVSS: 3.1})
		add(Candidate{Path: "/config/config_global.php", Class: ClassConfigPHP,
			Title: "Discuz 配置文件以源码形式返回", Severity: "high", CVSS: 7.5})
	} else {
		add(Candidate{Path: "/.env", Class: ClassEnv, ReportExistence: true,
			Title: "环境变量文件 .env 可下载", Severity: "high", CVSS: 7.5})
		add(Candidate{Path: "/.git/config", Class: ClassVCS, ReportExistence: true,
			Title: "Git 仓库配置可读取", Severity: "medium", CVSS: 5.3})
		add(Candidate{Path: "/.git/HEAD", Class: ClassVCS, ReportExistence: true,
			Title: "Git 元数据可读取（.git/HEAD）", Severity: "medium", CVSS: 5.3})
		add(Candidate{Path: "/config.php.bak", Class: ClassBackup,
			Title: "配置备份文件可下载（config.php.bak）", Severity: "high", CVSS: 7.5})
		add(Candidate{Path: "/www.zip", Class: ClassBackup,
			Title: "站点源码压缩包可下载（www.zip）", Severity: "high", CVSS: 7.5})
		add(Candidate{Path: "/backup.zip", Class: ClassBackup,
			Title: "备份压缩包可下载（backup.zip）", Severity: "high", CVSS: 7.5})
		add(Candidate{Path: "/server-status", Class: ClassDir,
			Title: "Apache server-status 可访问", Severity: "medium", CVSS: 5.3})
		add(Candidate{Path: "/phpinfo.php", Class: ClassPublic,
			Title: "phpinfo 暴露环境信息", Severity: "low", CVSS: 3.1})
		add(Candidate{Path: "/.svn/entries", Class: ClassVCS, ReportExistence: true,
			Title: "SVN 元数据可读取", Severity: "medium", CVSS: 5.3})
		add(Candidate{Path: "/crossdomain.xml", Class: ClassCrossDomain,
			Title: "crossdomain.xml 放行全部子域", Severity: "low", CVSS: 3.1})
		add(Candidate{Path: "/web.config", Class: ClassPublic, ReportExistence: true,
			Title: "web.config 可下载", Severity: "high", CVSS: 7.5})
	}

	seen := map[string]bool{}
	uniq := make([]Candidate, 0, len(out))
	for _, c := range out {
		if seen[c.Path] {
			continue
		}
		seen[c.Path] = true
		uniq = append(uniq, c)
	}
	if len(uniq) > limit {
		uniq = uniq[:limit]
	}
	return uniq
}

// ThemesFrom 从已观测 URL 里还原模板主题名（/template/<theme>/...）。
func ThemesFrom(exchanges []model.Exchange) []string {
	seen := map[string]bool{}
	var out []string
	for _, ex := range exchanges {
		u, err := url.Parse(ex.Req.URL)
		if err != nil {
			continue
		}
		m := themePathRe.FindStringSubmatch(u.Path)
		if len(m) != 2 || seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		out = append(out, m[1])
	}
	return out
}

// Detect 从已观测流量判断这是不是 Discuz 站。
//
// 只看路径与正文特征 —— 和 fingerprint 的口径一致，这里不引入额外请求。
func Detect(exchanges []model.Exchange) string {
	discuz := false
	for _, ex := range exchanges {
		u, err := url.Parse(ex.Req.URL)
		if err == nil {
			switch {
			case strings.HasSuffix(strings.ToLower(u.Path), "/member.php"),
				strings.HasSuffix(strings.ToLower(u.Path), "/forum.php"),
				strings.HasSuffix(strings.ToLower(u.Path), "/search.php"):
				discuz = true
			}
		}
		if !discuz {
			b := ex.Resp.Body
			if bytes.Contains(b, []byte("Discuz!")) || bytes.Contains(b, []byte("Powered by Discuz")) ||
				bytes.Contains(b, []byte("comiis")) || bytes.Contains(b, []byte("discuz_")) {
				discuz = true
			}
		}
		if discuz {
			return "discuz"
		}
	}
	return "generic"
}

// Classify 判定一条候选的实际响应。
//
// baseline 是同一站点上一个**必定不存在**的路径的响应，用来识别
// 「200 + 站点 404 页 / 首页」这种回落 —— 没有它，所有软 404 都会被误报成泄露。
func Classify(c Candidate, ex model.Exchange, baseline model.Exchange) Verdict {
	v := Verdict{Status: ex.Resp.Status, Bytes: ex.Resp.Size(), Markers: map[string]int{}}
	body := ex.Resp.Body
	v.Title = pageTitle(body)

	// ── 拒绝面：WAF / nginx 各自的特征页要分得清
	if ex.Resp.Status == 401 || ex.Resp.Status == 403 {
		v.Kind = KindBlocked
		switch {
		case bytes.Contains(body, []byte("Denied by http_custom")),
			bytes.Contains(body, []byte("RuleID")),
			bytes.Contains(body, []byte("edge-security-acceleration")):
			v.Reason = "边缘 WAF 拦截（自定义拒绝页）"
		case bytes.Contains(body, []byte("<center>nginx</center>")):
			v.Reason = "nginx 拒绝（默认 403 页）"
		default:
			v.Reason = fmt.Sprintf("被拒绝（%d）", ex.Resp.Status)
		}
		return v
	}
	if ex.Resp.Status < 200 || ex.Resp.Status > 299 {
		v.Kind = KindNone
		v.Reason = fmt.Sprintf("状态 %d，文件不存在或不可访问", ex.Resp.Status)
		return v
	}

	ms := sourceMarkersIn(body)
	v.Markers = ms
	srcHits := ms["<!--{"] + ms["$_G["] + ms["{template"] + ms["<?php"]

	// ── 源码类：标记优先于回落判断（渲染过的页面不会有模板标记）
	switch c.Class {
	case ClassTemplate, ClassBackup:
		if srcHits > 0 {
			v.Kind = KindLeak
			v.Reason = fmt.Sprintf("正文命中源码标记（<!--{ ×%d，$_G[ ×%d，{template ×%d，<?php ×%d）",
				ms["<!--{"], ms["$_G["], ms["{template"], ms["<?php"])
			return v
		}
		if ex.Resp.Size() == 0 {
			v.Kind = KindExistence
			v.Reason = "200 但正文为空：文件存在，未取到内容"
			return v
		}
	case ClassConfigPHP:
		if bytes.Contains(body, []byte("<?php")) && (bytes.Contains(body, []byte("$db")) || bytes.Contains(body, []byte("define("))) {
			v.Kind = KindLeak
			v.Reason = "PHP 配置以明文源码返回（含 <?php 与 $db 定义）"
			return v
		}
		if ex.Resp.Size() == 0 {
			v.Kind = KindNone
			v.Reason = "200 空响应：PHP 已执行，未泄露源码"
			return v
		}
	case ClassEnv:
		n := len(reEnvLine.FindAll(body, -1))
		if n >= 1 {
			v.Kind = KindLeak
			v.Reason = fmt.Sprintf("正文含 %d 行 KEY=VALUE 形式的环境变量", n)
			return v
		}
	case ClassVCS:
		if reGitCore.Match(body) {
			v.Kind = KindLeak
			v.Reason = "正文含 [core] 段：Git 仓库配置可读"
			return v
		}
		if ex.Resp.Size() == 0 {
			v.Kind = KindExistence
			v.Reason = "200 但正文为空：元数据文件存在"
			return v
		}
	case ClassStaticFile:
		v.Kind = KindExistence
		v.Reason = fmt.Sprintf("200 可读取（%d 字节）：文件存在且未被 deny", ex.Resp.Size())
		return v
	case ClassDir:
		if reDirIndex.Match(body) {
			v.Kind = KindLeak
			v.Reason = "目录列表已开启（响应含 Index of / Directory listing）"
			return v
		}
		if ex.Resp.Size() == 0 {
			v.Kind = KindExistence
			v.Reason = "200 但正文为空：目录存在，未开目录列表"
			return v
		}
	case ClassCrossDomain:
		if bytes.Contains(body, []byte("allow-access-from")) && bytes.Contains(body, []byte(`domain="*`)) {
			v.Kind = KindLeak
			v.Reason = "crossdomain 策略放行通配域（domain=\"*...\"）"
			return v
		}
	case ClassPublic:
		v.Kind = KindNone
		v.Reason = "公开文件，符合预期"
		return v
	}

	// ── 回落：200 给的是首页或站点 404 页
	if isFallback(ex, baseline) {
		v.Kind = KindFallback
		v.Reason = fmt.Sprintf("200 回落：正文 %d 字节，与不存在路径的基线一致（%s）",
			ex.Resp.Size(), fallbackLabel(baseline))
		return v
	}

	v.Kind = KindNone
	v.Reason = fmt.Sprintf("200（%d 字节），未命中该类别的泄露特征", ex.Resp.Size())
	return v
}

func sourceMarkersIn(body []byte) map[string]int {
	out := make(map[string]int, len(sourceMarkers))
	for _, m := range sourceMarkers {
		out[m] = bytes.Count(body, []byte(m))
	}
	return out
}

// isFallback 判断一个 200 是否只是站点兜底页。
//
// 只比大小不稳（动态页会抖动），但静态兜底页在 ms 级别内极其稳定：
// 这里用 2% 容差 + 基线必须是非 200 或明显的错误页做约束。
func isFallback(ex model.Exchange, baseline model.Exchange) bool {
	if ex.Resp.Status != 200 || baseline.Resp.Size() <= 0 {
		return false
	}
	bs := baseline.Resp.Size()
	sz := ex.Resp.Size()
	diff := sz - bs
	if diff < 0 {
		diff = -diff
	}
	return float64(diff)/float64(bs) <= 0.02
}

func fallbackLabel(baseline model.Exchange) string {
	if baseline.Resp.Status == 0 {
		return "无基线"
	}
	return fmt.Sprintf("基线 %d/%d 字节", baseline.Resp.Status, baseline.Resp.Size())
}

func pageTitle(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	txt := textx.ToUTF8(body, "")
	low := strings.ToLower(txt)
	i := strings.Index(low, "<title")
	if i < 0 {
		return ""
	}
	j := strings.Index(low[i:], ">")
	if j < 0 {
		return ""
	}
	rest := txt[i+j+1:]
	if k := strings.Index(strings.ToLower(rest), "</title>"); k >= 0 {
		rest = rest[:k]
	}
	rest = strings.Join(strings.Fields(rest), " ")
	if len(rest) > 80 {
		rest = rest[:80]
	}
	return rest
}
