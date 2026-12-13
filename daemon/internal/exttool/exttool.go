// Package exttool 把外部 CLI（whatweb / whatwaf / sqlmap / nmap / nuclei）
// 接进工具总线，而不是在引擎里重写它们的指纹库和 payload 库。
//
// 四条硬约束（少一条就变成"给外部工具开一个绕过护栏的口子"）：
//
//  1. 不用 shell。exec.Command(bin, args...) 逐参数传，目标 URL 永远是一个独立 argv，
//     不存在命令注入面；参数由固定模板生成，模型不能自由拼命令行。
//  2. 目标必须过 scope：host 必须等于当前目标 host，端口必须在允许集合里。
//  3. 危险动作在模板层就不存在：sqlmap 只做检测（--batch --level=1 --risk=1 --smart），
//     没有 --dump / --os-shell / --file-write；nmap 只扫目标自己的端口。
//  4. 超时与输出上限固定（默认 120s / 256KB），输出截断标记写进结果。
//
// 工具不存在时不报错，返回安装提示 —— 渗透现场经常一个工具都没有。
package exttool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"strings"
	"time"
)

// Params 一次调用的受限参数。模型只能填这几项。
type Params struct {
	URL   string `json:"url"`
	Param string `json:"param,omitempty"` // sqlmap：要测的参数名
}

// Scope 调用方给定的授权边界。
type Scope struct {
	Host  string   `json:"host"`
	Ports []string `json:"ports"`
}

// Result 一次外部工具调用的结构化结果。
type Result struct {
	Tool      string         `json:"tool"`
	Command   string         `json:"command"`
	ExitCode  int            `json:"exit_code"`
	DurationMs int64         `json:"duration_ms"`
	Summary   map[string]any `json:"summary,omitempty"`
	Output    string         `json:"output,omitempty"`
	Truncated bool           `json:"truncated,omitempty"`
}

// Definition 一个工具的支持方式。
type Definition struct {
	Name string
	Desc string
	// Kind fingerprint|waf|injection|portscan
	Kind string
	// Candidates 依次尝试的可执行文件（Name 为 PATH 中的命令名）
	Candidates []Candidate
	// Build 生成 argv（不含可执行文件本身）
	Build func(p Params, s Scope) ([]string, error)
	// Parse 从 stdout 提取摘要
	Parse func(out string) map[string]any
	// Hint 未安装时的安装提示
	Hint string
	// Timeout 默认超时
	Timeout time.Duration
	// ProxyFlag 把出站代理拼成 argv；nil 表示该工具不支持 HTTP 代理
	// （例如 nmap 是原始套接字，只能直连）。
	// whatweb / whatwaf 这类读 http_proxy 环境变量的工具不需要它。
	ProxyFlag func(proxy string) []string
}

// Candidate 一种可执行形态：直接命令，或解释器 + 脚本路径。
type Candidate struct {
	Bin  []string
	Hint string
}

// Tool 发现结果：定义 + 实际可执行路径。
type Tool struct {
	Def       Definition
	Bin       []string
	Available bool
	Missing   string
}

var (
	// ErrOutOfScope 目标不在授权范围内。
	ErrOutOfScope = errors.New("exttool: 目标不在授权范围")
	// ErrUnsupported 参数不被模板接受。
	ErrUnsupported = errors.New("exttool: 参数不被支持")
	// ErrNotInstalled 工具没装。
	ErrNotInstalled = errors.New("exttool: 工具未安装")
)

// Definitions 支持的工具体系。顺序即展示顺序。
var Definitions = []Definition{
	{
		Name: "whatweb", Kind: "fingerprint", Timeout: 90 * time.Second,
		Desc: "Web 指纹：CMS / 框架 / 中间件 / 版本，比内置规则库全得多",
		Candidates: []Candidate{
			{Bin: []string{"whatweb"}},
			{Bin: []string{"ruby", "whatweb.rb"}},
		},
		Build: func(p Params, s Scope) ([]string, error) {
			u, err := checkScope(p.URL, s)
			if err != nil {
				return nil, err
			}
			return []string{"--no-errors", "--color=never", "--user-agent", browserUA(), u.String()}, nil
		},
		Parse: parseWhatweb,
		Hint:  "Ruby 版：gem install whatweb（或 git clone 后 ruby whatweb）",
	},
	{
		Name: "whatwaf", Kind: "waf", Timeout: 90 * time.Second,
		Desc: "WAF 识别：厂商 + 拦截页面特征",
		Candidates: []Candidate{
			{Bin: []string{"whatwaf"}},
			{Bin: []string{"python", "-m", "whatwaf"}},
		},
		Build: func(p Params, s Scope) ([]string, error) {
			u, err := checkScope(p.URL, s)
			if err != nil {
				return nil, err
			}
			return []string{"-u", u.String(), "--json"}, nil
		},
		Parse: parseWhatwaf,
		Hint:  "pip install whatwaf",
	},
	{
		Name: "nmap", Kind: "portscan", Timeout: 90 * time.Second,
		Desc: "端口/服务识别；只扫目标自己的端口，不做全网段扫描",
		Candidates: []Candidate{
			{Bin: []string{"nmap"}},
		},
		Build: func(p Params, s Scope) ([]string, error) {
			u, err := checkScope(p.URL, s)
			if err != nil {
				return nil, err
			}
			port := portOf(u, s)
			if port == "" {
				return nil, ErrOutOfScope
			}
			return []string{"-Pn", "-n", "-sV", "--version-light", "-p", port, u.Hostname()}, nil
		},
		Parse: parseNmap,
		Hint:  "https://nmap.org/download （Windows 安装包）",
	},
	{
		Name: "sqlmap", Kind: "injection", Timeout: 180 * time.Second,
		Desc: "SQL 注入检测；只跑检测档（level=1 risk=1 smart），模板里没有 dump/os-shell",
		Candidates: []Candidate{
			{Bin: []string{"sqlmap"}},
			{Bin: []string{"python", "sqlmap.py"}},
		},
		Build: func(p Params, s Scope) ([]string, error) {
			u, err := checkScope(p.URL, s)
			if err != nil {
				return nil, err
			}
			// 只允许测 URL 里真实存在的参数名
			if p.Param == "" {
				return nil, fmt.Errorf("%w: sqlmap 需要 param（URL 里的参数名）", ErrUnsupported)
			}
			if !u.Query().Has(p.Param) {
				return nil, fmt.Errorf("%w: 参数 %q 不在 URL 查询串里", ErrUnsupported, p.Param)
			}
			return []string{
				"-u", u.String(),
				"--batch", "--smart", "--level=1", "--risk=1",
				"--threads=1", "--timeout=10", "--retries=0",
				"--disable-coloring", "--parse-errors", "--flush-session",
				// 产物落在我们的临时目录（cmd.Dir），别往用户目录写
				"--output-dir=sqlmap-out",
			}, nil
		},
		Parse: parseSQLMap,
		Hint:  "pip install sqlmap 或 https://github.com/sqlmapproject/sqlmap",
		ProxyFlag: func(p string) []string {
			return []string{"--proxy=" + p}
		},
	},
	{
		Name: "nuclei", Kind: "vulnscan", Timeout: 180 * time.Second,
		Desc: "模板化漏扫（默认只跑 low..critical，限速 10rps）",
		Candidates: []Candidate{
			{Bin: []string{"nuclei"}},
		},
		Build: func(p Params, s Scope) ([]string, error) {
			u, err := checkScope(p.URL, s)
			if err != nil {
				return nil, err
			}
			return []string{
				"-u", u.String(), "-silent", "-no-color",
				"-severity", "low,medium,high,critical",
				"-rate-limit", "10", "-timeout", "10", "-retries", "0",
			}, nil
		},
		Parse: parseNuclei,
		Hint:  "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
		ProxyFlag: func(p string) []string {
			return []string{"-proxy", p}
		},
	},
}

// Discover 探测本机可用的外部工具。结果按 Definitions 顺序返回，包含未安装的。
func Discover() []Tool {
	out := make([]Tool, 0, len(Definitions))
	for _, def := range Definitions {
		t := Tool{Def: def, Missing: ""}
		for _, cand := range def.Candidates {
			if bin, ok := resolveCandidate(cand.Bin); ok {
				t.Bin = bin
				t.Available = true
				break
			}
		}
		if !t.Available {
			t.Missing = def.Hint
		}
		out = append(out, t)
	}
	return out
}

// Run 执行一次外部工具调用。
func (t Tool) Run(ctx context.Context, p Params, s Scope) (Result, error) {
	if !t.Available {
		return Result{Tool: t.Def.Name}, ErrNotInstalled
	}
	args, err := t.Def.Build(p, s)
	if err != nil {
		return Result{Tool: t.Def.Name}, err
	}
	timeout := t.Def.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// 出站代理：很多目标只对特定出口放行（Cloudflare 地域、机房 IP 段）。
	// argv 里能表达的（sqlmap/nuclei）显式加参数；其余靠环境变量（whatweb/whatwaf）。
	proxy := ProxyFromEnv()
	if proxy != "" && t.Def.ProxyFlag != nil {
		args = append(args, t.Def.ProxyFlag(proxy)...)
	}

	argv := append(append([]string{}, t.Bin[1:]...), args...)
	cmd := exec.CommandContext(cctx, t.Bin[0], argv...)
	// 用固定的可写临时目录，别继承宿主进程的 TMP ——
	// 沙箱/服务化运行时里 TMP 常常指向一个已删除或不可写的目录，
	// sqlmap 这类 Python 工具会直接死在 tempfile.gettempdir()。
	tmp, tmpOK := toolTempDir()
	if tmpOK {
		cmd.Dir = tmp
		env := append(os.Environ(),
			"NO_COLOR=1", "TERM=dumb",
			"TMP="+tmp, "TEMP="+tmp, "TMPDIR="+tmp,
		)
		// sqlmap 之类的工具会往 LOCALAPPDATA 写 output/history；
		// 子进程里把它指到临时目录，避免污染用户目录或撞权限。
		if runtime.GOOS == "windows" {
			env = append(env, "LOCALAPPDATA="+tmp)
		}
		if proxy != "" {
			// 小写形式也要给：Ruby / curl 系工具只认小写
			env = append(env, "http_proxy="+proxy, "https_proxy="+proxy, "all_proxy="+proxy)
		}
		cmd.Env = env
	} else {
		cmd.Env = append(os.Environ(), "NO_COLOR=1", "TERM=dumb")
		if proxy != "" {
			cmd.Env = append(cmd.Env, "http_proxy="+proxy, "https_proxy="+proxy, "all_proxy="+proxy)
		}
	}

	start := time.Now()
	out, err := cmd.CombinedOutput()
	res := Result{
		Tool:       t.Def.Name,
		Command:    t.Def.Name + " " + strings.Join(args, " "),
		DurationMs: time.Since(start).Milliseconds(),
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = ee.ExitCode()
		} else {
			// 进程根本没起来（找不到解释器 / 工作目录不可用）：
			// 这是调用方要处理的错误，不能吞掉当成"跑了但没输出"。
			res.ExitCode = -1
			return res, fmt.Errorf("exttool: 启动 %s 失败: %w", t.Def.Name, err)
		}
	} else if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}

	text := string(out)
	if len(text) > 256*1024 {
		text = text[:256*1024]
		res.Truncated = true
	}
	res.Output = text
	if t.Def.Parse != nil {
		res.Summary = t.Def.Parse(text)
	}
	if cctx.Err() == context.DeadlineExceeded {
		return res, fmt.Errorf("exttool: %s 超时（%s）", t.Def.Name, timeout)
	}
	return res, nil
}

// Find 按名字取一个已发现工具。
func Find(name string) (Tool, bool) {
	for _, t := range Discover() {
		if strings.EqualFold(t.Def.Name, name) {
			return t, true
		}
	}
	return Tool{}, false
}

// ─────────────────────────────────────────── 最近一次结果

// 外部工具由 AI 按需调用，页面不再自己触发。为了让资产页能看到
// "AI 刚才跑过什么"，这里留一份按 目标+工具 的最近结果。
var (
	lastMu      sync.Mutex
	lastResults = map[string]map[string]map[string]any{}
)

// RecordLast 记录一次工具结果（供 /api/asset 展示）。
func RecordLast(target, tool string, data map[string]any) {
	key := TargetKey(target)
	if key == "" || tool == "" || data == nil {
		return
	}
	lastMu.Lock()
	defer lastMu.Unlock()
	if lastResults[key] == nil {
		lastResults[key] = map[string]map[string]any{}
	}
	data["ts"] = time.Now().Format(time.RFC3339)
	lastResults[key][tool] = data
}

// LastResult 取某个目标最近一次某工具的结果。
func LastResult(target, tool string) (map[string]any, bool) {
	key := TargetKey(target)
	lastMu.Lock()
	defer lastMu.Unlock()
	m, ok := lastResults[key]
	if !ok {
		return nil, false
	}
	data, ok := m[tool]
	return data, ok
}

// TargetKey 把 URL 归一成 scheme://host，避免同主机不同路径算成两次。
func TargetKey(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	return u.Scheme + "://" + u.Host
}

// ─────────────────────────────────────────── 参数校验

func checkScope(raw string, s Scope) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("%w: 缺少 url", ErrUnsupported)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: URL 非法", ErrUnsupported)
	}
	if s.Host != "" && !strings.EqualFold(u.Hostname(), s.Host) {
		return nil, ErrOutOfScope
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if len(s.Ports) > 0 && !contains(s.Ports, port) {
		return nil, ErrOutOfScope
	}
	return u, nil
}

func portOf(u *url.URL, s Scope) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// resolveCandidate 依次尝试：PATH 里的命令、NUTEX_TOOLS 目录、
// 常见安装目录（python Scripts / Gem bin / go bin）。
func resolveCandidate(bin []string) ([]string, bool) {
	if len(bin) == 0 {
		return nil, false
	}
	head := bin[0]
	if p, err := exec.LookPath(head); err == nil {
		if len(bin) == 1 {
			return []string{p}, true
		}
		// 解释器 + 脚本：脚本也得存在
		if script := findScript(bin[1]); script != "" {
			return append([]string{p}, append([]string{script}, bin[2:]...)...), true
		}
		return nil, false
	}
	// PATH 里没有时，去工具目录找同名可执行文件
	if p := findExecutable(head); p != "" {
		if len(bin) == 1 {
			return []string{p}, true
		}
		if script := findScript(bin[1]); script != "" {
			return append([]string{p}, append([]string{script}, bin[2:]...)...), true
		}
	}
	return nil, false
}

// toolDirs 工具搜索目录：NUTEX_TOOLS（分号/冒号分隔）+ 常见安装位置。
func toolDirs() []string {
	dirs := []string{"."}
	if v := os.Getenv("NUTEX_TOOLS"); v != "" {
		dirs = append(dirs, strings.Split(v, string(os.PathListSeparator))...)
	}
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "windows":
		dirs = append(dirs,
			filepath.Join(home, "AppData", "Roaming", "Python", "Python313", "Scripts"),
			filepath.Join(home, "AppData", "Roaming", "Python", "Scripts"),
			filepath.Join(home, "AppData", "Local", "Programs", "Python", "Python313", "Scripts"),
			`C:\tools`, `C:\Program Files`, `C:\ProgramData\chocolatey\bin`,
		)
	default:
		dirs = append(dirs, "/usr/share", "/opt", filepath.Join(home, "tools"), filepath.Join(home, ".local", "bin"))
	}
	return dirs
}

func findExecutable(name string) string {
	exts := []string{""}
	if runtime.GOOS == "windows" {
		exts = []string{".exe", ".cmd", ".bat", ""}
	}
	for _, d := range toolDirs() {
		if d == "" {
			continue
		}
		for _, ext := range exts {
			p := filepath.Join(d, name+ext)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	return ""
}

func findScript(name string) string {
	if name == "" {
		return ""
	}
	if filepath.IsAbs(name) {
		if _, err := os.Stat(name); err == nil {
			return name
		}
		return ""
	}
	for _, d := range toolDirs() {
		if d == "" {
			continue
		}
		p := filepath.Join(d, name)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	// 再按 PATH 找一遍（脚本可能本身就在 PATH 里）
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

// ProxyFromEnv 取一个出站代理：优先 HTTPS，其次 HTTP，最后 ALL。
// 大小写都看 —— Go 只认大写，Ruby/curl 系只认小写，操作员的机器上两种都可能出现。
func ProxyFromEnv() string {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		v := strings.TrimSpace(os.Getenv(k))
		if v == "" {
			continue
		}
		// 只写 127.0.0.1:7897 的工具会解析失败，补个 scheme
		if !strings.Contains(v, "://") {
			v = "http://" + v
		}
		return v
	}
	return ""
}

func browserUA() string {
	return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
}

// toolTempDir 外部工具专用临时目录。第一个能建、能写的目录胜出；
// 全都失败时返回 false，调用方就不再设置 cmd.Dir（让工具用系统默认）。
func toolTempDir() (string, bool) {
	var bases []string
	if runtime.GOOS == "windows" {
		if v := os.Getenv("LOCALAPPDATA"); v != "" {
			bases = append(bases, v)
		}
	}
	if v, err := os.UserCacheDir(); err == nil {
		bases = append(bases, v)
	}
	bases = append(bases, os.TempDir())
	for _, b := range bases {
		if b == "" {
			continue
		}
		d := filepath.Join(b, "nutex-exttool")
		if err := os.MkdirAll(d, 0o700); err != nil {
			continue
		}
		// 真写一次：有些目录 MkdirAll 成功但不可写
		f := filepath.Join(d, ".probe")
		if err := os.WriteFile(f, []byte("ok"), 0o600); err != nil {
			continue
		}
		_ = os.Remove(f)
		return d, true
	}
	return "", false
}

// ─────────────────────────────────────────── 输出解析

// parseWhatweb 解析 whatweb 输出（文本或 JSON 两种形态都吃）。
//
// 目标是结构化，不是留一坨原文：
//
//	target / status / title / server / ip / plugins["Discuz![3.4]"] /
//	components[{name,version}] / cms{name,version}
//
// 文本形态：
//
//	https://x [200 OK] Country[US], HTTPServer[nginx], Discuz![3.4], jQuery[1.12.4]
func parseWhatweb(out string) map[string]any {
	res := map[string]any{}
	trimmed := strings.TrimSpace(out)
	if strings.HasPrefix(trimmed, "[") {
		if m := parseWhatwebJSON(trimmed); m != nil {
			return m
		}
	}
	var plugins []string
	var comps []map[string]any
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "ERROR") {
			continue
		}
		// 目标行：<url> [<status>] Country[..], Plugin[..]  —— 插件就在同一行
		if i := strings.Index(line, " ["); i > 0 && strings.Contains(line[:i], "://") {
			res["target"] = strings.TrimSpace(line[:i])
			rest := line[i:]
			if j := strings.Index(rest, "]"); j > 0 {
				res["status"] = strings.TrimSpace(rest[2:j])
				line = strings.TrimSpace(rest[j+1:])
			}
		}
		if i := strings.Index(strings.ToLower(line), "plugins:"); i >= 0 {
			line = line[i+len("plugins:"):]
		}
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), ","))
		for _, part := range splitPlugins(line) {
			name, ver := splitPlugin(part)
			if name == "" {
				continue
			}
			label := name
			if ver != "" {
				label += "[" + ver + "]"
			}
			plugins = append(plugins, label)
			switch strings.ToLower(name) {
			case "title":
				res["title"] = ver
			case "httpserver", "server":
				res["server"] = ver
			case "ip":
				res["ip"] = ver
			case "x-powered-by":
				res["powered_by"] = ver
			}
			if isComponent(name) {
				comps = append(comps, map[string]any{"name": name, "version": ver, "from": "whatweb"})
			}
			if isCMS(name) && res["cms"] == nil {
				res["cms"] = map[string]any{"name": name, "version": ver, "evidence": "whatweb"}
			}
		}
	}
	sort.Strings(plugins)
	if len(plugins) > 0 {
		res["plugins"] = plugins
	}
	if len(comps) > 0 {
		res["components"] = comps
	}
	return res
}

func parseWhatwebJSON(raw string) map[string]any {
	var arr []struct {
		Target  string `json:"target"`
		Status  int    `json:"http_status"`
		Plugins map[string]struct {
			Version []string `json:"version"`
			String  []string `json:"string"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal([]byte(raw), &arr); err != nil || len(arr) == 0 {
		return nil
	}
	res := map[string]any{"target": arr[0].Target, "status": arr[0].Status}
	var plugins []string
	var comps []map[string]any
	for name, pv := range arr[0].Plugins {
		ver := ""
		if len(pv.Version) > 0 {
			ver = pv.Version[0]
		}
		label := name
		if ver != "" {
			label += "[" + ver + "]"
		}
		plugins = append(plugins, label)
		if isComponent(name) {
			comps = append(comps, map[string]any{"name": name, "version": ver, "from": "whatweb"})
		}
		if isCMS(name) && res["cms"] == nil {
			res["cms"] = map[string]any{"name": name, "version": ver, "evidence": "whatweb"}
		}
	}
	sort.Strings(plugins)
	res["plugins"] = plugins
	if len(comps) > 0 {
		res["components"] = comps
	}
	return res
}

// splitPlugins 按 ", " 切，但别切坏 "Discuz![3.4]" 里的内容。
func splitPlugins(line string) []string {
	var out []string
	depth := 0
	start := 0
	for i, r := range line {
		switch r {
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(line[start:i]))
				start = i + 1
			}
		}
	}
	if start < len(line) {
		out = append(out, strings.TrimSpace(line[start:]))
	}
	return out
}

// splitPlugin "Discuz![3.4]" -> ("Discuz!", "3.4")；"Title[foo, bar]" -> ("Title", "foo, bar")
func splitPlugin(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if i := strings.Index(s, "["); i > 0 && strings.HasSuffix(s, "]") {
		return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1 : len(s)-1])
	}
	return s, ""
}

func isCMS(name string) bool {
	switch strings.ToLower(name) {
	case "discuz!", "discuz", "wordpress", "joomla", "drupal", "phpbb", "typecho", "xiunobbs":
		return true
	}
	return false
}

func isComponent(name string) bool {
	switch strings.ToLower(name) {
	case "jquery", "bootstrap", "vue", "react", "angularjs", "modernizr", "font-awesome", "swiper":
		return true
	}
	return false
}

func parseWhatwaf(out string) map[string]any {
	res := map[string]any{}
	lower := strings.ToLower(out)
	for _, vendor := range []string{"cloudflare", "akamai", "sucuri", "aws", "imperva", "f5", "modsecurity", "wordfence", "aliyun", "tencent"} {
		if strings.Contains(lower, vendor) {
			res["waf"] = appendAny(res["waf"], vendor)
		}
	}
	return res
}

func parseNmap(out string) map[string]any {
	res := map[string]any{}
	var ports []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "/tcp") && strings.Contains(line, "open") {
			ports = append(ports, strings.Join(strings.Fields(line), " "))
		}
	}
	if len(ports) > 0 {
		res["open"] = ports
	}
	return res
}

func parseSQLMap(out string) map[string]any {
	lower := strings.ToLower(out)
	res := map[string]any{"vulnerable": strings.Contains(lower, "is vulnerable") || strings.Contains(lower, "injectable")}
	var params, techniques []string
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(l, "Parameter:"):
			params = append(params, strings.TrimSpace(strings.TrimPrefix(l, "Parameter:")))
		case strings.HasPrefix(l, "Type:"):
			techniques = append(techniques, strings.TrimSpace(strings.TrimPrefix(l, "Type:")))
		}
	}
	if len(params) > 0 {
		res["params"] = params
	}
	if len(techniques) > 0 {
		res["techniques"] = techniques
	}
	return res
}

func parseNuclei(out string) map[string]any {
	var ids []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if i := strings.Index(line, "[") ; i >= 0 {
			if j := strings.Index(line[i:], "]"); j > 0 {
				ids = append(ids, line[i+1:i+j])
			}
		}
	}
	res := map[string]any{"hits": len(ids)}
	if len(ids) > 0 {
		res["templates"] = ids
	}
	return res
}

func appendAny(v any, s string) []string {
	if v == nil {
		return []string{s}
	}
	if xs, ok := v.([]string); ok {
		return append(xs, s)
	}
	return []string{s}
}
