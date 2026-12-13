// Package engine 是 daemon 的运行内核。
//
// 它把"一个目标的一次完整扫描"封装成一个可启动、可停止、可查询的 runtime，
// 这样界面才能在运行中切换目标 —— 而不是必须重启进程、重填命令行。
//
// 一次 runtime 的生命周期：
//
//	build（建 Workspace / 护栏 / Requester / 编排器）
//	  → harvest（代理抓包 或 起步爬取 或 断点恢复）
//	  → test（折叠 → 假设 → 执行 → 验证）
//	  → report（合并历史结论、落盘）
package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"nutex/daemon/internal/agent"
	"nutex/daemon/internal/autopilot"
	"nutex/daemon/internal/chat"
	"nutex/daemon/internal/config"
	"nutex/daemon/internal/form"
	"nutex/daemon/internal/hypothesis"
	"nutex/daemon/internal/llm"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/oob"
	"nutex/daemon/internal/orchestrator"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/proxy"
	"nutex/daemon/internal/recon"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/session"
	"nutex/daemon/internal/store"
	"nutex/daemon/internal/surface"
	"nutex/daemon/internal/tool"
	"nutex/daemon/internal/verify"
)

// LLMOpts 模型接入参数。全空表示纯规则模式。
type LLMOpts struct {
	Endpoint string
	Model    string
	Key      string
	Cards    int
	MaxHyps  int
	Tokens   int
}

// Configured 是否启用模型。
func (o LLMOpts) Configured() bool { return o.Endpoint != "" && o.Model != "" }

// Options 引擎级配置（跨目标不变的部分）。
type Options struct {
	Root      string // Workspace 根目录，每个目标在其下建子目录
	ProxyAddr string
	Collect   time.Duration
	RPS       float64
	Workers   int
	TopK      int
	MaxPages  int
	MaxDepth  int
	Passive   bool
	LLM       LLMOpts

	// StaticPaths 静态敏感面阶段的候选条数上限（模板/备份/.env 等）。
	// 0 表示用默认值（16）。
	StaticPaths int

	// AgentWorkers 并行 worker 数（agent 模式下生效）。0 表示用默认值。
	AgentWorkers int

	// 自主循环参数
	MaxRounds   int
	PerRound    int
	MaxRequests int
	MaxSeconds  time.Duration
	IdleRounds  int
}

// Credential 操作员提供的一组登录凭据。
//
// 为什么需要它：自动登录只会试 demo/admin 这类出厂口令，
// 而真实项目的测试账号必须由操作员提供。没有这条通道，
// 有账号也用不上，数据库/订单类接口只能靠模型猜参数名（实测代价两轮上下文）。
//
// 凭据只进内存与 Workspace，不通过 API 回传前端（见 engine.LLMConfig 的脱敏做法）。
type Credential struct {
	// URL 登录请求地址（相对路径会拼到目标根上）
	URL string `json:"url"`
	// Method 默认 POST
	Method string `json:"method,omitempty"`
	// UserKey / PassKey 字段名，留空由 login 工具按表单/JS 推断
	UserKey  string `json:"user_key,omitempty"`
	PassKey  string `json:"pass_key,omitempty"`
	Username string `json:"username"`
	Password string `json:"password"`
	// Role 身份名，留空用 operator1
	Role string `json:"role,omitempty"`
	// Note 给模型看的说明，例如「只读测试账号，不要改密码」
	Note string `json:"note,omitempty"`
}

// StartOpts 单次启动的覆盖项。
type StartOpts struct {
	Target     string        `json:"target"`
	Collect    time.Duration `json:"-"`
	CollectSec int           `json:"collect_seconds"`
	Crawl      bool          `json:"crawl"`
	// Quick 快速模式：少爬、浅爬，尽快进入测试。
	// 深度渗透才需要全量爬取，多数时候操作员要的是"现在就开打"。
	Quick bool `json:"quick"`
	// Agentic 用模型主导的 ReAct 循环（可调工具）代替"从候选里选假设"。
	// 默认开启：模型需要能看、能试、能顺着响应往下挖。
	Agentic bool `json:"agentic"`
	// AgentWorkers 并行 worker 数。0 或 1 表示串行。
	AgentWorkers int `json:"agent_workers,omitempty"`
	// AutoLogin 对发现的登录表单自动尝试默认凭据（默认开）。
	// 有身份才谈得上越权测试；靠模型自觉不可靠。
	AutoLogin *bool `json:"auto_login,omitempty"`
	// Credentials 操作员提供的账号。优先于默认口令使用。
	Credentials []Credential `json:"credentials,omitempty"`
	// MaxSteps 单 agent 步数上限；0 表示按端点规模自动分配。
	MaxSteps int `json:"max_steps,omitempty"`
	// MaxPages 爬取页数上限；0 表示用引擎默认值（120）。
	// 页数上限直接决定"看一眼"和"全量"的差别，不该只写死在代码里。
	MaxPages int `json:"max_pages,omitempty"`
	// StaticLeak 静态敏感面（模板源码 / 配置备份 / .env / .git / 安装锁）。
	// 默认开启：这类暴露面不需要模型，也不占 agent 步数。
	StaticLeak *bool `json:"static_leak,omitempty"`
	// StaticPaths 静态面候选条数上限，0 表示引擎默认值。
	StaticPaths int    `json:"static_paths,omitempty"`
	Resume      bool   `json:"resume"`
	ProxyAddr   string `json:"proxy_addr"`
	LLMEndpoint string `json:"llm_endpoint"`
	LLMModel    string `json:"llm_model"`
	LLMKey      string `json:"llm_key"`
	ScopeJSON   string `json:"scope_json"`
}

// Target 一个已知目标（用于界面列表）。
type Target struct {
	Name      string    `json:"name"`
	Target    string    `json:"target"`
	Workspace string    `json:"workspace"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Active    bool      `json:"active"`
}

// runtime 一次扫描的运行时。
type runtime struct {
	target       string
	wsDir        string
	db           *store.DB
	guard        *scope.Guard
	pe           *policy.Engine
	rq           *requester.Requester
	ap           *autopilot.Autopilot
	px           *proxy.Proxy
	crawl        bool
	quick        bool
	resume       bool
	collect      time.Duration
	llm          *llm.Planner
	llmModel     string
	agentic      bool
	autoLogin    bool
	agentWorkers int
	// staticLeak 静态敏感面开关；staticPaths 候选条数上限；maxPages 爬取上限。
	staticLeak  bool
	staticPaths int
	maxPages    int
	// creds 操作员提供的账号；runtimeCfg / contracts 是首轮从 HTML/JS 还原出来的
	// 后端地址与接口契约，供 facts 与卡片使用。
	creds      []Credential
	runtimeCfg surface.RuntimeConfig
	contracts  []form.Contract
	maxSteps   int

	mu      sync.Mutex
	phase   orchestrator.Phase
	recon   recon.Stats
	report  *RunReport
	started time.Time
	cancel  context.CancelFunc
	done    chan struct{}
	lastMsg string
}

// Engine 引擎。
type Engine struct {
	opt     Options
	ca      *proxy.CA
	oob     *oob.Server
	chat    *chat.Service
	started time.Time

	mu    sync.Mutex
	rt    *runtime
	evs   []orchestrator.Event
	evSeq int64 // 单调递增的事件序号，防止环形缓冲满 500 条后 SSE 断流
}

// New 初始化引擎（只做一次性的 CA 准备）。
func New(opt Options) (*Engine, error) {
	if opt.Root == "" {
		opt.Root = ".nutex"
	}
	if err := os.MkdirAll(opt.Root, 0o700); err != nil {
		return nil, err
	}
	ca, err := proxy.LoadOrCreateCA(opt.Root)
	if err != nil {
		return nil, fmt.Errorf("CA 初始化失败: %w", err)
	}
	if opt.RPS <= 0 {
		opt.RPS = 8
	}
	if opt.Workers <= 0 {
		opt.Workers = 4
	}
	if opt.TopK <= 0 {
		opt.TopK = 80
	}
	if opt.AgentWorkers <= 0 {
		opt.AgentWorkers = defaultAgentWorkers
	}
	if opt.AgentWorkers > 8 {
		opt.AgentWorkers = 8 // 防止配置误填造成 LLM 并发洪峰
	}
	if opt.StaticPaths <= 0 {
		opt.StaticPaths = defaultStaticBudget
	}
	if opt.StaticPaths > 40 {
		opt.StaticPaths = 40 // 静态面是清单式探测，上限要压死，否则等同目录爆破
	}
	// 带外回调服务器：端口由内核分配，只监听回环。
	// 起不来不是致命错误 —— SSRF 类会退化成 INCONCLUSIVE，其余功能不受影响。
	oobSrv := oob.New()
	if addr, err := oobSrv.Start("127.0.0.1:0"); err == nil {
		_ = addr
	} else {
		oobSrv = nil
	}

	// 对话层：配置了模型就用模型，否则走本地规则回答（界面永远有回应）
	var cs *chat.Service
	if opt.LLM.Configured() {
		cs = chat.New(llm.New(llm.Config{
			Endpoint: opt.LLM.Endpoint, Model: opt.LLM.Model, APIKey: opt.LLM.Key,
			JSONSchema: false, Temperature: 0.3, MaxTokens: opt.LLM.Tokens,
		}), opt.LLM.Model)
	}
	if cs == nil {
		cs = chat.New(nil, "")
	}

	return &Engine{opt: opt, ca: ca, oob: oobSrv, chat: cs, started: time.Now()}, nil
}

// Uptime 返回引擎启动至今的运行时长。
func (e *Engine) Uptime() time.Duration {
	if e.started.IsZero() {
		return 0
	}
	return time.Since(e.started)
}

// OOBAddr 带外回调地址（界面提示用）。
func (e *Engine) OOBAddr() string {
	if e.oob == nil {
		return ""
	}
	return e.oob.Addr()
}

// CAPath 根证书路径（界面提示用）。
func (e *Engine) CAPath() string { return e.ca.CAPath() }

// Root 工作区根目录。
func (e *Engine) Root() string { return e.opt.Root }

// Targets 列出已存在的目标（扫 workspace 目录）。
func (e *Engine) Targets() []Target {
	e.mu.Lock()
	active := ""
	if e.rt != nil {
		active = e.rt.wsDir
	}
	e.mu.Unlock()

	entries, err := os.ReadDir(e.opt.Root)
	if err != nil {
		return []Target{}
	}
	out := []Target{}
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		dir := filepath.Join(e.opt.Root, ent.Name())
		b, err := os.ReadFile(filepath.Join(dir, "workspace.json"))
		if err != nil {
			continue
		}
		var meta store.Meta
		if json.Unmarshal(b, &meta) != nil || meta.Target == "" {
			continue
		}
		out = append(out, Target{
			Name: ent.Name(), Target: meta.Target, Workspace: dir,
			CreatedAt: meta.CreatedAt, UpdatedAt: meta.UpdatedAt,
			Active: samePath(dir, active),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	return out
}

// DeleteTarget 删除一个历史目标及其 Workspace 数据。
// 只允许删除 e.opt.Root 下、且包含 workspace.json 的目录，避免误删其他路径。
func (e *Engine) DeleteTarget(nameOrWorkspace string) error {
	input := strings.TrimSpace(nameOrWorkspace)
	if input == "" {
		return fmt.Errorf("缺少目标工作区")
	}
	root, err := filepath.Abs(e.opt.Root)
	if err != nil {
		return err
	}
	candidate := input
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(root, candidate)
	}
	candidate, err = filepath.Abs(candidate)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, candidate)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("目标工作区不在 Workspace 根目录内")
	}
	if _, err := os.Stat(filepath.Join(candidate, "workspace.json")); err != nil {
		return fmt.Errorf("不是有效的历史目标工作区")
	}
	e.mu.Lock()
	active := e.rt != nil && samePath(candidate, e.rt.wsDir)
	e.mu.Unlock()
	if active {
		e.Stop()
	}
	if err := os.RemoveAll(candidate); err != nil {
		return fmt.Errorf("删除目标失败: %w", err)
	}
	return nil
}

// Start 启动一次扫描。会先停掉当前 runtime。
func (e *Engine) Start(so StartOpts) error {
	if strings.TrimSpace(so.Target) == "" && !so.Resume {
		return fmt.Errorf("缺少目标 URL")
	}
	e.Stop()

	rt, err := e.build(so)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	rt.cancel = cancel
	rt.done = make(chan struct{})

	e.mu.Lock()
	e.rt = rt
	e.evs = nil
	e.mu.Unlock()

	go e.loop(ctx, rt)
	return nil
}

// Stop 停止当前 runtime（关代理、取消采集、释放数据库）。
func (e *Engine) Stop() {
	e.mu.Lock()
	rt := e.rt
	e.rt = nil
	e.mu.Unlock()
	if rt == nil {
		return
	}
	if rt.cancel != nil {
		rt.cancel()
	}
	if rt.px != nil {
		_ = rt.px.Stop()
	}
	select {
	case <-rt.done:
	case <-time.After(3 * time.Second):
	}
	_ = rt.db.Close()
}

// Active 当前是否有运行中的扫描。
func (e *Engine) Active() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rt != nil
}

// ─────────────────────────────────────────── build

func (e *Engine) build(so StartOpts) (*runtime, error) {
	target := strings.TrimSpace(so.Target)

	// ── 确定 Workspace 目录：优先复用已有目标的目录
	wsDir := ""
	meta := store.Meta{ToolVersion: Version, Target: target}
	if so.Resume {
		for _, t := range e.Targets() {
			if so.ScopeJSON != "" && t.Workspace == so.ScopeJSON {
				wsDir = t.Workspace
				target = t.Target
			} else if wsDir == "" && t.Target == target {
				wsDir = t.Workspace
			}
		}
		if wsDir == "" && len(e.Targets()) > 0 {
			// 没指定就取最近更新的那个
			wsDir = e.Targets()[0].Workspace
			target = e.Targets()[0].Target
		}
		if wsDir == "" {
			return nil, fmt.Errorf("没有可恢复的 Workspace")
		}
	}
	if wsDir == "" {
		wsDir = filepath.Join(e.opt.Root, dirNameFor(target))
	}

	db, err := store.Open(wsDir, meta)
	if err != nil {
		return nil, fmt.Errorf("打开 Workspace 失败: %w", err)
	}
	if target == "" {
		target = db.Meta().Target
	}

	// ── 授权清单：优先用库里存的那份（保证续测的是当时授权的范围）
	manifest, err := e.resolveManifest(target, so, db)
	if err != nil {
		db.Close()
		return nil, err
	}
	if len(manifest.ScopeHosts) == 0 {
		db.Close()
		return nil, fmt.Errorf("没有 scope_hosts：拒绝启动（没有授权范围不允许扫描）")
	}
	if b, _ := json.MarshalIndent(manifest, "", "  "); len(b) > 0 {
		m := db.Meta()
		m.Scope = b
		m.Target = manifest.Target
		db.SetMeta(m)
	}

	// ── 策略
	pol := policy.Default()
	if e.opt.RPS > 0 {
		pol.MaxRPS = e.opt.RPS
	}
	if e.opt.Passive {
		pol.MaxRisk = "L0"
	}
	pe, err := policy.New(pol)
	if err != nil {
		db.Close()
		return nil, err
	}

	guard := scope.New(manifest)
	rq := requester.New(guard, pe, db)
	// 续测/重扫时把已注入的身份装回去，并设为默认身份：
	// 否则"注入过 Cookie"只在库里躺着，爬虫和 agent 的请求依然是游客视角。
	// 默认身份挑 operator* 优先 —— 那是操作员明确给的那个号。
	if rows, err := db.Sessions(); err == nil && len(rows) > 0 {
		defaultRole := ""
		seenID := map[string]bool{}
		for _, row := range rows {
			// 同一个用户可能有两条会话记录（只差 sid），只装一次
			if key := requester.IdentityKey(row.Headers); key != "" {
				if seenID[key] {
					continue
				}
				seenID[key] = true
			}
			rq.AddSession(requester.Session{Role: row.Role, Headers: row.Headers})
			if defaultRole == "" {
				defaultRole = row.Role
			}
			if strings.HasPrefix(strings.ToLower(row.Role), "operator") {
				defaultRole = row.Role
			}
		}
		rq.SetDefaultRole(defaultRole)
	}
	rq.OnExchange = func(ex model.Exchange) int64 {
		phase := store.PhaseProbe
		if ex.Req.HypothesisID == "proxy" || ex.Req.HypothesisID == "harvest" {
			phase = store.PhaseHarvest
		}
		seq, err := db.SaveExchangePhase(ex, phase)
		if err != nil {
			return 0
		}
		return seq
	}

	collect := so.Collect
	if collect <= 0 && so.CollectSec > 0 {
		collect = time.Duration(so.CollectSec) * time.Second
	}
	if collect == 0 {
		collect = e.opt.Collect
	}
	autoLoginVal := true
	if so.AutoLogin != nil {
		autoLoginVal = *so.AutoLogin
	}
	staticLeakVal := true
	if so.StaticLeak != nil {
		staticLeakVal = *so.StaticLeak
	}
	staticPaths := e.opt.StaticPaths
	if so.StaticPaths > 0 {
		staticPaths = so.StaticPaths
		if staticPaths > 40 {
			staticPaths = 40
		}
	}
	rt := &runtime{
		target: target, wsDir: wsDir, db: db, guard: guard, pe: pe, rq: rq,
		crawl: so.Crawl, quick: so.Quick, agentic: so.Agentic, autoLogin: autoLoginVal, agentWorkers: e.opt.AgentWorkers, resume: so.Resume, collect: collect, phase: orchestrator.PhaseInit,
		creds: sanitizeCredentials(so.Credentials), maxSteps: so.MaxSteps,
		staticLeak: staticLeakVal, staticPaths: staticPaths, maxPages: so.MaxPages,
		started: time.Now(),
	}

	// ── 规划器
	var planner autopilot.Planner
	llmOpt := e.opt.LLM
	if so.LLMEndpoint != "" {
		llmOpt.Endpoint = so.LLMEndpoint
	}
	if so.LLMModel != "" {
		llmOpt.Model = so.LLMModel
	}
	if so.LLMKey != "" {
		llmOpt.Key = so.LLMKey
	}
	if llmOpt.Configured() {
		client := llm.New(llm.Config{
			Endpoint: llmOpt.Endpoint, Model: llmOpt.Model, APIKey: llmOpt.Key,
			JSONSchema: true, Temperature: 0.2, MaxTokens: llmOpt.Tokens,
		})
		rt.llm = llm.NewPlanner(client, llmOpt.Cards, llmOpt.MaxHyps)
		rt.llmModel = llmOpt.Model
		planner = rt.llm
	}

	// 自主循环：多轮决策 + 记忆 + 自终止
	ap := &autopilot.Autopilot{
		RQ: rq, Policy: pe, Planner: planner,
		Validator: verify.TripleValidator{Reproduce: 2, OOB: e.oobAsClient()},
		Recorder:  db,
		Store:     db, // 记忆落 Workspace，重启不失忆
		OOBBase:   e.oobBase(),
		Sink: func(ev autopilot.Event) {
			e.emit(orchestrator.Event{TS: ev.TS, Kind: ev.Kind,
				Cluster: ev.Cluster, Message: ev.Message, Data: ev.Data})
		},
		Opts: autopilot.Opts{
			MaxRounds: e.opt.MaxRounds, PerRound: e.opt.PerRound,
			Workers: e.opt.Workers, MaxRequests: e.opt.MaxRequests,
			MaxSeconds: e.opt.MaxSeconds, IdleRounds: e.opt.IdleRounds,
			RepeatLimit: 2, TopK: e.opt.TopK, PerHypothesisCap: 20,
		},
	}
	if ap.Opts.MaxRounds <= 0 {
		ap.Opts = autopilot.Defaults()
	}
	rt.ap = ap

	return rt, nil
}

func (e *Engine) resolveManifest(target string, so StartOpts, db *store.DB) (scope.Manifest, error) {
	if so.ScopeJSON != "" {
		var m scope.Manifest
		if json.Unmarshal([]byte(so.ScopeJSON), &m) == nil && len(m.ScopeHosts) > 0 {
			if m.MaxRPS <= 0 {
				m.MaxRPS = e.opt.RPS
			}
			return m, nil
		}
	}
	if so.Resume {
		if raw := db.Meta().Scope; len(raw) > 0 {
			var m scope.Manifest
			if json.Unmarshal(raw, &m) == nil && len(m.ScopeHosts) > 0 {
				return m, nil
			}
		}
	}
	return deriveManifest(target, e.opt.RPS)
}

// ─────────────────────────────────────────── loop

func (e *Engine) loop(ctx context.Context, rt *runtime) {
	defer func() {
		// 任务结束后必须清除 active 标志；否则前端会一直显示"正在作业"，
		// 即使爬取/自主循环早已返回。
		rt.mu.Lock()
		if rt.phase != orchestrator.PhaseReported {
			rt.phase = orchestrator.PhaseStopped
		}
		rt.cancel = nil
		rt.mu.Unlock()
		close(rt.done)
	}()

	skip := map[string]bool{}
	var traffic []model.Exchange

	rt.setPhase(orchestrator.PhaseInit)

	// ── 采集
	switch {
	case rt.resume:
		// 续测：流量、身份、已测组合全在 Workspace 里，不再碰目标
		exs, rerr := rt.db.Exchanges(0)
		if rerr != nil {
			e.emitEvent(orchestrator.Event{Kind: "error", Message: "恢复流量失败: " + rerr.Error()})
			return
		}
		traffic = exs
		e.emitEvent(orchestrator.Event{Kind: "phase", Message: fmt.Sprintf(
			"断点续测：从 Workspace 恢复 %d 条流量，跳过采集", len(traffic))})

	case rt.crawl:
		maxPages, maxDepth := e.opt.MaxPages, e.opt.MaxDepth
		if rt.maxPages > 0 {
			maxPages = rt.maxPages
		}
		if rt.quick {
			// 快速模式：只拿入口页和它的直接链接 + JS 接口，几十秒内进测试
			maxPages, maxDepth = 30, 1
		}
		e.emitEvent(orchestrator.Event{Kind: "phase", Message: func() string {
			if rt.quick {
				return fmt.Sprintf("快速模式：最多 %d 页、深度 %d（跳过全量爬取）", maxPages, maxDepth)
			}
			return fmt.Sprintf("起步爬取：最多 %d 页、深度 %d", maxPages, maxDepth)
		}()})
		var got []model.Exchange
		got, rt.recon = recon.Crawl(rt.rq, []string{rt.target}, recon.Options{
			MaxPages: maxPages, MaxDepth: maxDepth,
			SameHost: true, ConsecFailLimit: 3,
			OnProgress: func(done, total int, last string) {
				e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
					"爬取进度 %d/%d：%s", done, total, truncURL(last, 70))})
			},
		})
		traffic = append(traffic, got...)
		e.emitEvent(orchestrator.Event{Kind: "phase",
			Message: fmt.Sprintf("爬取到 %d 条流量（%s）", len(got), rt.recon.Summary())})
		if rt.recon.Blocked() {
			e.emitEvent(orchestrator.Event{Kind: "blocked",
				Message: "采集质量警告：目标疑似 WAF 拦截或降级返回，结论可信度下降"})
		}

	default:
		px := proxy.New(e.ca, rt.rq, e.proxyAddr())
		addr, err := px.Start()
		if err != nil {
			e.emitEvent(orchestrator.Event{Kind: "error", Message: "代理启动失败: " + err.Error()})
			return
		}
		rt.px = px
		e.emitEvent(orchestrator.Event{Kind: "phase",
			Message: "MITM 代理已启动 " + addr + " —— 请在浏览器里正常操作目标站点"})

		collect := rt.collectDuration()
		if collect > 0 {
			select {
			case <-time.After(collect):
			case <-ctx.Done():
			}
		} else {
			<-ctx.Done()
		}
		_ = px.Stop()
		rt.px = nil
		if ctx.Err() != nil {
			return
		}
		traffic = rt.rq.Exchanges()
		e.emitEvent(orchestrator.Event{Kind: "phase",
			Message: fmt.Sprintf("采集到 %d 条流量", len(traffic))})
	}

	if ctx.Err() != nil {
		return
	}

	// ── 静态敏感面（模板源码 / 配置备份 / .env / .git / 安装锁）
	//
	// 放在爬取之后、agent 之前：这些文件永远不会出现在渲染结果里，
	// agent 也没有工具去"猜文件名"。清单式探测交给确定性阶段，
	// 结论同样带证据（基线 404 对照 + 命中响应），和 agent 的结论并列落库。
	// 续测模式刻意跳过：那一轮承诺"不再碰目标"。
	if !rt.resume {
		e.runStaticLeak(ctx, rt, traffic)
	}

	// ── 身份发现
	idents := session.Discover(traffic, 2)
	// 同一个 Cookie 不能算两个身份：注入 operator1 之后，发现层会从流量里
	// 再聚出一个 role1（同一份 Cookie），于是 compare_sessions 拿"自己和自己"
	// 比出相似度 1.00，报成假越权。这里按 Cookie/Authorization 内容去重。
	idents = dedupeIdents(idents, rt.rq)
	if len(idents) == 0 {
		if rows, err := rt.db.Sessions(); err == nil {
			for _, r := range rows {
				idents = append(idents, session.Ident{Role: r.Role, Headers: r.Headers})
			}
			// 库里可能存着同一用户的旧会话（只差 sid），回填时同样要去重
			idents = dedupeIdents(idents, rt.rq)
		}
	}
	for _, id := range idents {
		rt.rq.AddSession(id.Session())
		_ = rt.db.SaveSession(id.Role, id.Headers)
	}
	if len(idents) > 0 {
		names := make([]string, 0, len(idents))
		for _, id := range idents {
			names = append(names, id.Role)
		}
		e.emitEvent(orchestrator.Event{Kind: "phase",
			Message: fmt.Sprintf("发现 %d 个认证身份：%s", len(idents), strings.Join(names, " / "))})
	} else {
		e.emitEvent(orchestrator.Event{Kind: "phase",
			Message: "未发现认证身份 —— 越权测试将跳过（用第二个账号登录后再采集一次）"})
	}

	rt.ap.Roles = idents
	if skip, _ = rt.db.TestedSignatures(); len(skip) > 0 {
		rt.ap.SeedTested(skip) // 续测：已测组合不再进候选
	}
	// 已确认的结论从库里恢复，避免重启后重打一遍
	if fs, err := rt.db.Findings(); err == nil && len(fs) > 0 {
		if n := rt.ap.RestoreConfirmedFrom(fs); n > 0 {
			e.emitEvent(orchestrator.Event{Kind: "phase", Message: fmt.Sprintf(
				"恢复 %d 条历史结论，相关组合不再重复测试", n)})
		}
	}

	// 采集阶段结束，重置熔断：爬虫碰到的死链不该影响探测阶段的判断
	rt.rq.Breaker.Reset()

	// ── 模型主导的 ReAct 循环（可调工具）
	if rt.agentic && rt.llm != nil {
		if e.runAgentic(ctx, rt, traffic) {
			return
		}
		// 没跑起来 → 继续走下面的确定性引擎
	}

	// ── 自主循环
	e.emitEvent(orchestrator.Event{Kind: "phase", Message: "进入 AI 推理：正在整理候选、生成攻击假设"})
	rt.setPhase(orchestrator.PhaseHypothesis)
	apRep, err := rt.ap.Run(ctx, traffic)
	if err != nil {
		e.emitEvent(orchestrator.Event{Kind: "error", Message: "自主循环失败: " + err.Error()})
		rt.setPhase(orchestrator.PhaseStopped)
		return
	}

	rep := &RunReport{
		Rounds: apRep.Rounds, StopReason: apRep.StopReason, Fold: apRep.Fold,
		Findings: apRep.Findings, Memory: apRep.Memory,
		Requests: apRep.Requests, Probes: apRep.Probes,
		Planner: apRep.Planner, ElapsedMs: apRep.ElapsedMs,
	}
	rep.Store = rt.db.Stats()
	rep.Audit = auditSummary(rt.db)
	if rt.recon.Requested > 0 {
		rep.Recon = rt.recon
	}
	if rt.llm != nil {
		rep.PlannerStats = rt.llm.Report()
	}
	// 合并历史结论：交付物是一份完整报告
	if persisted, err := rt.db.Findings(); err == nil {
		rep.Findings = mergeFindings(persisted, rep.Findings)
	}

	rt.mu.Lock()
	rt.report = rep
	rt.mu.Unlock()

	_ = writeReport(rt.wsDir, rep)
	rt.setPhase(orchestrator.PhaseReported)
	e.emitEvent(orchestrator.Event{Kind: "phase", Message: "完成：自主任务已结束，结果已保存"})
}

// truncURL 截断超长 URL，用于事件文案。
func truncURL(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func (e *Engine) proxyAddr() string {
	if e.opt.ProxyAddr != "" {
		return e.opt.ProxyAddr
	}
	return "127.0.0.1:8899"
}

func (rt *runtime) collectDuration() time.Duration { return rt.collect }

func (rt *runtime) setPhase(p orchestrator.Phase) {
	rt.mu.Lock()
	rt.phase = p
	rt.mu.Unlock()
}

// Phase 当前阶段。
func (rt *runtime) Phase() orchestrator.Phase {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.phase
}

// ─────────────────────────────────────────── 事件

func (e *Engine) emit(ev orchestrator.Event) {
	if ev.TS.IsZero() {
		ev.TS = time.Now()
	}
	e.mu.Lock()
	e.evs = append(e.evs, ev)
	e.evSeq++
	if len(e.evs) > 500 {
		// 拷贝到新切片，避免长跑时旧底层数组持续驻留内存
		trimmed := make([]orchestrator.Event, 500)
		copy(trimmed, e.evs[len(e.evs)-500:])
		e.evs = trimmed
	}
	rt := e.rt
	e.mu.Unlock()

	if rt != nil && ev.Kind == "phase" {
		switch {
		case strings.Contains(ev.Message, "折叠完成"):
			rt.setPhase(orchestrator.PhaseSurface)
		case strings.Contains(ev.Message, "执行假设"):
			rt.setPhase(orchestrator.PhaseTesting)
		case strings.Contains(ev.Message, "完成："):
			rt.setPhase(orchestrator.PhaseReported)
		}
	}
}

func (e *Engine) emitEvent(ev orchestrator.Event) {
	e.emit(ev)
	e.mu.Lock()
	rt := e.rt
	e.mu.Unlock()
	if rt != nil {
		switch {
		case strings.Contains(ev.Message, "MITM"):
			rt.setPhase(orchestrator.PhaseScopeLocked)
		}
	}
}

// Events 返回最近事件（历史补齐用）。
func (e *Engine) Events() []orchestrator.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]orchestrator.Event, len(e.evs))
	copy(out, e.evs)
	return out
}

// EventsSince 返回序号大于 cursor 的增量事件及最新游标（供 SSE 增量推送，不因满 500 条断流）。
func (e *Engine) EventsSince(cursor int64) ([]orchestrator.Event, int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cursor >= e.evSeq || len(e.evs) == 0 {
		return nil, e.evSeq
	}
	oldest := e.evSeq - int64(len(e.evs))
	start := 0
	if cursor > oldest {
		start = int(cursor - oldest)
	}
	out := make([]orchestrator.Event, len(e.evs)-start)
	copy(out, e.evs[start:])
	return out, e.evSeq
}

// ─────────────────────────────────────────── 查询

// Snapshot 给 /api/status 用的一份快照。
type Snapshot struct {
	Phase     orchestrator.Phase `json:"phase"`
	Target    string             `json:"target"`
	Workspace string             `json:"workspace"`
	Requests  int                `json:"requests"`
	Probes    int                `json:"probes"`
	Findings  int                `json:"findings"`
	Policy    map[string]any     `json:"policy,omitempty"`
	Scope     map[string]any     `json:"scope,omitempty"`
	Store     any                `json:"store,omitempty"`
	Recon     recon.Stats        `json:"recon,omitempty"`

	// 自主循环状态
	Active     bool   `json:"active"`
	LLMMode    string `json:"llm_mode"`
	LLMModel   string `json:"llm_model,omitempty"`
	Round      int    `json:"round"`
	MaxRounds  int    `json:"max_rounds"`
	StopReason string `json:"stop_reason,omitempty"`
	Confirmed  int    `json:"confirmed"`
	Excluded   int    `json:"excluded"`
	Unstable   int    `json:"unstable"`
	OOBAddr    string `json:"oob_addr,omitempty"`
	OOBHits    int    `json:"oob_hits"`
}

// Status 当前状态。
func (e *Engine) Status() Snapshot {
	e.mu.Lock()
	rt := e.rt
	e.mu.Unlock()
	if rt == nil {
		// 还没选目标也要如实报告模型状态，界面顶栏靠它显示"AI 规则引擎 / 大模型"
		s := Snapshot{Phase: orchestrator.PhaseStopped, Active: false}
		if e.opt.LLM.Configured() {
			s.LLMMode, s.LLMModel = "llm", e.opt.LLM.Model
		} else {
			s.LLMMode = "rule"
		}
		s.OOBAddr = e.OOBAddr()
		if e.oob != nil {
			s.OOBHits = e.oob.HitCount()
		}
		return s
	}
	checks, denials, _ := rt.guard.Stats()
	s := Snapshot{
		Phase:     rt.Phase(),
		Target:    rt.target,
		Workspace: rt.wsDir,
		Active:    rt.cancel != nil,
		LLMModel:  rt.llmModel,
		LLMMode: func() string {
			if rt.llm != nil {
				return "llm"
			}
			return "rules"
		}(),
		Requests: rt.ap.Requests(),
		Probes:   rt.ap.Probes(),
		Findings: len(rt.ap.Findings()),
		Policy:   rt.pe.Stats(),
		Scope:    map[string]any{"checks": checks, "denials": denials},
		Recon:    rt.recon,
	}
	s.Active = rt.cancel != nil
	if rt.llm != nil {
		s.LLMMode, s.LLMModel = "llm", rt.llm.Model()
	} else {
		s.LLMMode = "rule"
	}
	s.OOBAddr = e.OOBAddr()
	if e.oob != nil {
		s.OOBHits = e.oob.HitCount()
	}
	if mem := rt.ap.Memory(); mem != nil {
		snap := mem.Snapshot()
		s.Round = len(snap.Rounds)
		s.Confirmed = snap.ConfirmedCount
		s.Excluded = snap.ExcludedCount
		s.Unstable = snap.UnstableCount
		s.MaxRounds = rt.ap.Opts.MaxRounds
		s.StopReason = rt.ap.StopReason()
	}
	if rs := rt.db.Stats(); rs.Findings >= s.Findings {
		s.Findings = rs.Findings
		s.Store = rs
	} else {
		s.Store = rt.db.Stats()
	}
	return s
}

// Surface 攻击面卡片。
func (e *Engine) Surface() []model.ClusterCard {
	e.mu.Lock()
	rt := e.rt
	e.mu.Unlock()
	if rt == nil {
		return nil
	}
	return rt.ap.Surface()
}

// Findings 本轮 + 库里的结论（去重）。
func (e *Engine) Findings() []model.Finding {
	e.mu.Lock()
	rt := e.rt
	e.mu.Unlock()
	if rt == nil {
		return nil
	}
	cur := rt.ap.Findings()
	if persisted, err := rt.db.Findings(); err == nil {
		return mergeFindings(persisted, cur)
	}
	return cur
}

// DB 当前 Workspace 的存储句柄（可能为 nil）。
func (e *Engine) DB() *store.DB {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rt == nil {
		return nil
	}
	return e.rt.db
}

// Replay 通过当前活跃 runtime 的 Requester 重放一条手动请求。
// 严格经过 ScopeGuard → Policy → RateLimiter → Audit，绝不绕过安全护栏。
func (e *Engine) Replay(req model.Request) (model.Exchange, error) {
	e.mu.Lock()
	rt := e.rt
	e.mu.Unlock()
	if rt == nil || rt.rq == nil {
		return model.Exchange{}, fmt.Errorf("当前没有活动的目标，请先选择或启动一个目标")
	}
	if strings.TrimSpace(req.URL) == "" {
		return model.Exchange{}, fmt.Errorf("缺少请求 URL")
	}
	if req.Method == "" {
		req.Method = "GET"
	}
	req.Method = strings.ToUpper(strings.TrimSpace(req.Method))
	req.Risk = model.RiskL1
	req.Via = "repeater"
	return rt.rq.Send(req)
}

// RunReport 一次自主运行的完整产出。
//
// 比 orchestrator.Report 多了两样东西：每轮决策日志（rounds）和跨轮记忆（memory）。
// 这两样是"自主"的审计 —— 出了问题要知道是哪一轮的判断跑偏了。
type RunReport struct {
	Rounds     []autopilot.RoundLog `json:"rounds"`
	StopReason string               `json:"stop_reason"`
	Fold       surface.FoldStats    `json:"fold"`
	Findings   []model.Finding      `json:"findings"`
	Memory     autopilot.Snapshot   `json:"memory"`
	Requests   int                  `json:"requests"`
	Probes     int                  `json:"probes"`
	Planner    string               `json:"planner"`
	// AgentSteps 模型主导模式下每一步的思考/工具/观察。确定性模式为空。
	AgentSteps   []agent.Step   `json:"agent_steps,omitempty"`
	Graph        map[string]any `json:"graph,omitempty"`
	ElapsedMs    int64          `json:"elapsed_ms"`
	Store        any            `json:"store,omitempty"`
	Audit        any            `json:"audit,omitempty"`
	Recon        any            `json:"recon,omitempty"`
	PlannerStats any            `json:"planner_stats,omitempty"`
}

// LLMConfig 当前模型配置（Key 已脱敏，可安全回传前端）。
func (e *Engine) LLMConfig() map[string]any {
	e.mu.Lock()
	o := e.opt.LLM
	e.mu.Unlock()
	return map[string]any{
		"endpoint": o.Endpoint, "model": o.Model,
		"key": config.KeyMask(o.Key), "has_key": o.Key != "",
		"configured": o.Configured(), "max_tokens": o.Tokens,
		"cards": o.Cards, "max_hyps": o.MaxHyps,
	}
}

// SetLLM 更新模型配置并重建对话/规划器所用的客户端。
//
// 只改内存里的配置；落盘由调用方做（API 层写 config.json）。
// 对话服务必须跟着重建，否则界面上改了模型、提问还在用旧客户端。
func (e *Engine) SetLLM(o LLMOpts) {
	e.mu.Lock()
	e.opt.LLM = o
	e.mu.Unlock()

	var cs *chat.Service
	if o.Configured() {
		cs = chat.New(llm.New(llm.Config{
			Endpoint: o.Endpoint, Model: o.Model, APIKey: o.Key,
			JSONSchema: false, Temperature: 0.3, MaxTokens: o.Tokens,
		}), o.Model)
	}
	if cs == nil {
		cs = chat.New(nil, "")
	}
	e.mu.Lock()
	e.chat = cs
	e.mu.Unlock()
}

// InjectSession 注入一份登录态。返回结构化结果供接口层使用。
func (e *Engine) InjectSession(args map[string]any) tool.Result {
	e.mu.Lock()
	rt := e.rt
	e.mu.Unlock()
	if rt == nil {
		return tool.Result{OK: false, Summary: "还没有活动目标，先启动一次扫描再注入会话"}
	}
	t := tool.SetSession{RQ: rt.rq, OnSession: func(role string, h map[string]string) {
		_ = rt.db.SaveSession(role, h)
	}}
	out := t.Run(context.Background(), args)
	if !out.OK {
		return out
	}
	role := fmt.Sprint(out.Data["role"])
	// 注入即生效：后续没有显式指定身份的请求（爬虫、agent、重放）都带上它
	rt.rq.SetDefaultRole(role)
	e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
		"操作员注入了身份 %s —— 后续请求会带着它（要测匿名面用 session:\"none\"）", role)})

	// 注入成功不等于会话有效：Cookies 可能是过期的、只读的、或者少了配套项。
	// 给个可选探针（check_url），用注入的身份请求一次并检查页面里的登录/登出标记。
	if check := strings.TrimSpace(fmt.Sprint(args["check_url"])); check != "" && check != "<nil>" {
		// 允许传相对路径，拼到目标根上（和 send_request 的行为一致）
		if strings.HasPrefix(check, "/") {
			if base, err := url.Parse(rt.target); err == nil && base.Host != "" {
				check = base.Scheme + "://" + base.Host + check
			}
		}
		if state, note := e.probeSession(rt, role, check); state != "" {
			out.Data["check"] = map[string]any{"url": check, "state": state, "note": note}
			e.emitEvent(orchestrator.Event{Kind: "reasoning", Message: fmt.Sprintf(
				"会话探针 %s → %s（%s）", check, state, note)})
		}
	}
	return out
}

// probeSession 用指定身份请求一个页面，判断会话是否真的生效。
//
// 判据只看页面里的登录态标记，不做业务判断：
//   - 出现 logout / 退出登录 → logged_in
//   - 只出现 登录 / sign in → logged_out
//   - 都没有 → unknown（例如 JSON 接口，调用方自己看）
func (e *Engine) probeSession(rt *runtime, role, url string) (string, string) {
	ex, err := rt.rq.Send(model.Request{
		Method: "GET", URL: url, SessionID: role, HypothesisID: "session-check",
		Risk: model.RiskL0, Via: "session-check",
	})
	if err != nil {
		return "error", err.Error()
	}
	body := ex.Resp.Text()
	lower := strings.ToLower(body)
	state := "unknown"
	switch {
	case strings.Contains(lower, "action=logout"), strings.Contains(body, "退出登录"),
		strings.Contains(lower, "sign out"), strings.Contains(lower, "logout"):
		state = "logged_in"
	case strings.Contains(lower, "sign in"), strings.Contains(body, "立即登录"):
		state = "logged_out"
	}
	note := fmt.Sprintf("HTTP %d，%d 字节", ex.Resp.Status, ex.Size())
	if state == "unknown" {
		note += "，未识别到登录标记（可能是接口页，请人工确认）"
	}
	return state, note
}

// Chat 对话服务。
func (e *Engine) Chat() *chat.Service {
	if e.chat == nil {
		e.chat = chat.New(nil, "")
	}
	return e.chat
}

// ChatContext 把当前扫描事实整理成对话层可引用的快照。
//
// 刻意只放"已经落盘/已经确认"的东西：模型据此回答，不能凭空扩展。
func (e *Engine) ChatContext() chat.Context {
	s := e.Status()
	cs := chat.Context{
		Target: s.Target, Phase: string(s.Phase), Round: s.Round, MaxRounds: s.MaxRounds,
		Requests: s.Requests, Probes: s.Probes, StopReason: s.StopReason,
		Clusters: len(e.Surface()), Sessions: len(e.Sessions()),
		Recon: s.Recon.Summary(),
	}
	for _, c := range e.Surface() {
		if len(c.Params) == 0 {
			continue
		}
		ep := chat.Endpoint{Method: c.Method, URL: c.URLTemplate, Score: c.Score, Params: c.Params}
		cs.Surface = append(cs.Surface, ep)
		if len(cs.Surface) >= 10 {
			break
		}
	}
	for _, f := range e.Findings() {
		cs.Findings = append(cs.Findings, chat.Fact{
			Class: f.VulnClass, Where: f.URL, Detail: f.Title, Severity: f.Severity,
		})
		if len(cs.Findings) >= 30 {
			break
		}
	}
	if rows, err := e.Hypotheses(15); err == nil {
		for _, h := range rows {
			cs.Hypotheses = append(cs.Hypotheses, chat.Fact{
				Class: h.VulnClass, Where: h.ClusterID,
				Detail: h.Claim + " → " + h.Verdict,
			})
		}
	}
	for _, ev := range e.Events() {
		if len(cs.Blocked) >= 8 {
			break
		}
		if ev.Kind == "blocked" {
			cs.Blocked = append(cs.Blocked, ev.Message)
		}
	}
	return cs
}

// oobBase 回调根地址。
func (e *Engine) oobBase() string {
	if e.oob == nil {
		return ""
	}
	return e.oob.BaseURL()
}

// oobAsClient 转成 verify.OOBClient 接口（oob.Server 已满足，空值时返回 nil）。
func (e *Engine) oobAsClient() verify.OOBClient {
	if e.oob == nil {
		return nil
	}
	return e.oob
}

// Sessions 已发现的认证身份。
//
// 以 Requester 里真正注册的身份为准，而不是库里全部历史记录：
// 库里的旧 role2 可能已经被身份去重掉，继续对外暴露会让模型拿它做
// 「越权对照」，实际发的却是匿名请求。
func (e *Engine) Sessions() []session.Ident {
	e.mu.Lock()
	rt := e.rt
	e.mu.Unlock()
	if rt == nil || rt.rq == nil {
		return []session.Ident{}
	}
	out := make([]session.Ident, 0, 4)
	for _, role := range rt.rq.SessionRoles() {
		out = append(out, session.Ident{Role: role, Headers: rt.rq.SessionHeaders(role)})
	}
	return out
}

// Hypotheses 假设列表（带判定）。
func (e *Engine) Hypotheses(limit int) ([]store.HypothesisRow, error) {
	e.mu.Lock()
	rt := e.rt
	e.mu.Unlock()
	if rt == nil {
		return []store.HypothesisRow{}, nil
	}
	return rt.db.Hypotheses(limit)
}

// UpdateTriage 更新结论复核状态。
func (e *Engine) UpdateTriage(id, triage string) error {
	e.mu.Lock()
	rt := e.rt
	e.mu.Unlock()
	if rt == nil {
		return fmt.Errorf("没有活动的 Workspace")
	}
	return rt.db.UpdateTriage(id, triage)
}

// Report 最近一次完成的报告。
func (e *Engine) Report() *RunReport {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rt == nil {
		return nil
	}
	rt := e.rt
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.report
}

// ─────────────────────────────────────────── 工具

// Version 写进 Workspace，便于结果可复现。
const Version = "0.3.0"

func mergeFindings(historical, current []model.Finding) []model.Finding {
	// 两级去重：
	//  1. 同 cluster|vuln 下，带 param 的条目优先（旧数据没有 param 字段）
	//  2. 同 cluster|vuln|param 只留一条，本轮覆盖历史
	groups := map[string][]model.Finding{}
	// 本轮先进组：去重是"先到先得"，本轮必须压过历史，
	// 否则改过的档位/标题永远显示上一次的旧值。
	for _, f := range current {
		k := findingGroupKey(f)
		groups[k] = append(groups[k], f)
	}
	for _, f := range historical {
		k := findingGroupKey(f)
		groups[k] = append(groups[k], f)
	}
	var out []model.Finding
	for _, fs := range groups {
		hasParam := false
		for _, f := range fs {
			if f.Param != "" {
				hasParam = true
			}
		}
		seen := map[string]bool{}
		for _, f := range fs {
			if f.Param == "" && hasParam {
				continue // 有带 param 的版本，丢弃无 param 的旧记录
			}
			k := f.Param
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CVSS > out[j].CVSS })
	return out
}

// findingGroupKey 决定"哪些结论算同一条"。
//
// 有簇的结论按 cluster|vuln 归并（同一接口不同参数值不该报成一堆）；
// 但静态敏感面的结论没有簇（URL 本身就是实体），若仍按 cluster|vuln 归并，
// 6 个模板泄露会被压成 1 条 —— 实测就是这么丢的。
func findingGroupKey(f model.Finding) string {
	k := f.ClusterID + "|" + f.VulnClass
	if f.ClusterID == "" {
		k += "|" + f.URL
	}
	return k
}

func auditSummary(db *store.DB) map[string]any {
	recs, err := db.Audit(100000)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	sent, denied, redirects := 0, 0, 0
	for _, r := range recs {
		switch {
		case r.Action == "http_send" && r.Verdict == "allow":
			sent++
		case r.Verdict == "deny":
			denied++
		case r.Action == "redirect_blocked":
			redirects++
		}
	}
	return map[string]any{"records": len(recs), "sent": sent,
		"denied": denied, "redirect_blocked": redirects}
}

func writeReport(dir string, rep *RunReport) error {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "report.json"), b, 0o600)
}

func samePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	aa, _ := filepath.Abs(a)
	bb, _ := filepath.Abs(b)
	return strings.EqualFold(aa, bb)
}

// dirNameFor 由目标 URL 派生一个稳定的目录名。
func dirNameFor(target string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	s = strings.TrimSuffix(s, "/")
	var b strings.Builder
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '-':
			b.WriteRune(c)
		case c >= 'A' && c <= 'Z':
			b.WriteRune(c + 32)
		case c == ':' || c == '/' || c == '_' || c == '?':
			b.WriteRune('_')
		}
	}
	name := strings.Trim(b.String(), "_")
	if name == "" {
		name = "target"
	}
	if len(name) > 60 {
		name = name[:60]
	}
	return name
}

// sanitizeCredentials 清洗操作员注入的账号。
//
// 只保留能真正发起登录的条目：URL 与口令缺一不可，数量上限 4 组
// （防止一次贴进来一整个社工库，把目标打出账号锁定）。
func sanitizeCredentials(in []Credential) []Credential {
	const maxCreds = 4
	out := make([]Credential, 0, len(in))
	for _, c := range in {
		c.URL = strings.TrimSpace(c.URL)
		c.Username = strings.TrimSpace(c.Username)
		c.Method = strings.ToUpper(strings.TrimSpace(c.Method))
		if c.Method == "" {
			c.Method = "POST"
		}
		if c.URL == "" || c.Username == "" || c.Password == "" {
			continue
		}
		if c.Role == "" {
			c.Role = fmt.Sprintf("operator%d", len(out)+1)
		}
		out = append(out, c)
		if len(out) >= maxCreds {
			break
		}
	}
	return out
}

// deriveManifest 从 URL 推导最小授权范围。
func deriveManifest(target string, rps float64) (scope.Manifest, error) {
	if strings.TrimSpace(target) == "" {
		return scope.Manifest{}, fmt.Errorf("必须提供目标 URL")
	}
	host := target
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	port := 443
	if strings.Contains(host, ":") {
		fmt.Sscanf(host[strings.LastIndex(host, ":"):], ":%d", &port)
		host = host[:strings.LastIndex(host, ":")]
	}
	m := scope.Manifest{
		Target: target, ScopeHosts: []string{host},
		AllowedPorts: []int{80, 443, port}, MaxRPS: rps,
	}
	if host == "localhost" || strings.HasPrefix(host, "127.") || strings.HasPrefix(host, "192.168.") {
		m.AllowPrivateIPs = true
	}
	return m, nil
}

// 保证 hypothesis 包被引用（规则 Planner 在 orchestrator 内部使用）
var _ = hypothesis.PlanRuleBased
var _ = surface.Fold
