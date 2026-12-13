# NUTEX

**单目标黑盒 AI 主动渗透测试引擎 · 本地 Daemon + Web 控制台**

一个操作员、一个目标、一轮无人值守的主动渗透。
不是批量扫描器，是把你脑子里「假设 → 验证」的循环交给机器跑，并且每条结论都可机器复现。

> 完整设计：[`docs/DESIGN.md`](docs/DESIGN.md) · 持久化与续测：[`docs/WORKSPACE.md`](docs/WORKSPACE.md) · 算法原型：[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

---

## 快速开始

```bash
cd daemon
go build -o ../bin/nutexd ./cmd/nutexd

# 1) 起一个带洞的本地靶场（演示用）
go build -o ../bin/fixture ./cmd/fixture
../bin/fixture -addr 127.0.0.1:18080

# 2) 起引擎：代理 8899 抓包，5 秒后自动开始主动测试
../bin/nutexd -target http://127.0.0.1:18080 \
              -proxy 127.0.0.1:8899 -collect 5s \
              -api 127.0.0.1:8898

# 3) 浏览器配代理 http://127.0.0.1:8899，正常点一遍目标
#    控制台：http://127.0.0.1:8898

# 4) 进程被杀 / 想接着跑：断点续测，不重复发包
../bin/nutexd -workdir .nutex -resume

# 5) 接模型（任意 OpenAI 兼容端点；Ollama 就是离线方案）
../bin/nutexd -target ... -llm http://127.0.0.1:11434/v1 -llm-model qwen2.5:7b

#    没有模型也能演示 LLM 链路：起一个确定性的假模型
../bin/nutex-fake-llm -addr 127.0.0.1:18081
../bin/nutexd -target ... -llm http://127.0.0.1:18081/v1 -llm-model heuristic
```

真实目标上，第一次运行需要信任一次根证书（`.nutex/nutex-ca.crt`）。

### 给测试账号（有账号才谈得上越权）

```bash
curl -s -X POST http://127.0.0.1:8898/api/targets -H 'Content-Type: application/json' -d '{
  "target": "https://shop.example.com/", "crawl": true, "agentic": true,
  "credentials": [{"url":"/auth/local","user_key":"identifier","pass_key":"password",
                   "username":"test@example.com","password":"***","role":"operator1"}]
}'
```

账号在模型动手之前自动登录：口令不进提示词，成功后身份写进 Requester / Workspace / 资产图。
`-max-steps` / `max_steps` 可以覆盖单 agent 的步数预算（默认按端点规模自动分配）。

手工注入浏览器会话时（`POST /api/session`），引擎会做两件事：

1. **最小化 Cookie**：删掉 `sid / lastvisit / lip / *_lastvisit` 这类易变项，只留 auth 与配套项
   （Discuz 实测：带过期 `sid` 的完整 Cookie 集会被判成新会话，只留 `auth+saltkey` 反而正常）；
2. **探针验证**：带 `check_url` 时用注入身份请求一次，检查页面里的登录/登出标记，
   返回 `{"check":{"state":"logged_in|logged_out|unknown|error", ...}}` —— 注入成功 ≠ 会话有效。

```bash
curl -s -X POST http://127.0.0.1:8898/api/session -H 'Content-Type: application/json' -d '{
  "role":"operator1","cookie":"discuz_2132_auth=...; discuz_2132_saltkey=...",
  "check_url":"/home.php?mod=spacecp"
}'
```

### 外部工具按需调用（不重复造轮子）

引擎内置的是"差分验证"，不是全量指纹库/注入库。装了就用，模型通过两个工具调：

| 工具 | 用途 |
|---|---|
| `external_tools` | 列出 whatweb / whatwaf / nmap / sqlmap / nuclei 是否可用 |
| `external_run` | 调用其中一个；`url` 默认当前目标，`sqlmap` 必须给 `param` |

护栏是数据平面级的：目标必须过 scope（host 相等 + 端口在允许集合），
命令由固定模板生成、逐 argv 传递（没有 shell，没有命令注入面），
sqlmap 只有检测档（`--batch --smart --level=1 --risk=1`，模板里没有 `--dump/--os-shell`），
nmap 只扫目标自己的端口，nuclei 限速 10rps。没装也不报错——
资产页「外部工具」卡片会显示未安装，装好后自动认到（`NUTEX_TOOLS` 可加自定义 bin 目录）。

出站代理会一起带上：`HTTPS_PROXY/HTTP_PROXY/ALL_PROXY`（大小写都看）会转成
sqlmap `--proxy=`、nuclei `-proxy`，并以环境变量形式传给 whatweb/whatwaf；
nmap 是原始套接字，不参与 HTTP 代理。

控制台也能手动跑一次做定点验证：

```bash
curl -s -X POST http://127.0.0.1:8898/api/tool -H 'Content-Type: application/json' \
  -d '{"tool":"sqlmap","url":"http://127.0.0.1:18080/product?id=1","param":"id"}'
# → {"ok":true,"exit_code":0,"summary":{"vulnerable":true}, ...}
```

工具产生的 output/history 一律落在 `%LOCALAPPDATA%\nutex-exttool`，不污染用户目录。

### 报告就在控制台里（在线看，不导出）

控制台顶部第二个页签是「漏洞报告」：严重度计数块、按级别/关键词/复核状态筛选、
每条结论的三方证据差异与复现 cURL 都能点开，假设判定与运行摘要折叠在下面。
数据来自 `GET /api/report`（结论 + 假设判定 + 轮次 + 审计计数一次取全）。

第三页签是「资产信息」：CMS 与版本、IP/CNAME、边缘 CDN/WAF、Server/Powered-By、
TLS 版本与证书到期、六项安全响应头、Set-Cookie 属性、robots.txt，以及本次采集范围。
数据来自 `GET /api/asset` —— 只读画像，全部基于已采集流量 + 对目标自身的 DNS/TLS 查询，
不主动扫端口、也**不在页面打开时触发任何外部工具**。

外部工具只由 AI 在扫描中按需调用（`external_run`）；调用结果会记在会话里，
资产页只负责展示 —— 有就用它补 CMS 版本/组件，没有就退回内置规则（内置证据优先，只补空不覆盖）。
页面上没有任何"运行工具"的按钮。

刻意不做导出：证据 seq、复现请求、复核状态都还在 Workspace 里，
导出成 PDF 只会把它们拍平成静态文本。

### 它现在会自己看内联配置

`/api/image?url=` 这类服务端抓取参数的真正目标，往往只写在首页的
`window.__NUXT__.config` / `__NEXT_DATA__` 里。引擎会把同注册域的后端 host
（`str.example.com`、`/admin`）解析出来，在 facts 里作为白名单候选给模型，
并用「合法 host / 合法 host + 管理路径 / 非白名单 host」三组对照判定受限 SSRF。

依赖只有一个纯 Go 的 SQLite 驱动（`modernc.org/sqlite`），`go mod download` 一次之后可离线构建。
二进制 11 MB 左右，含前端与数据库引擎。

---

## 实测

```
$ nutexd -target http://127.0.0.1:18080 -proxy 127.0.0.1:8899 -collect 5s

采集到 160 条流量（含重定向中间跳）
[phase] 折叠完成：160 条流量 → 7 个簇（22.9×）
[finding] /redirect?next={path}   开放重定向
[finding] /product?id={num}       SQLi（baseline 7712B → signal 42B）
[finding] /search?q={id}          反射型 XSS
判定: map[FAIL:1 PASS:3]   请求数 182
Workspace: 流量 160 / 簇 7 / 结论 3 / 审计 187 / 库 1168 KB
```

续测（进程被杀后原地继续，不重复发包）：

```
$ nutexd -workdir .nutex -resume

断点续测：恢复 160 条流量、4 个已测组合，跳过采集
假设: 草案 4 / 通过校验 0 / 被拒 0 / 续测跳过 4
判定: map[]   请求数 0
1. [CRITICAL] sqli          cvss=8.2   证据: baseline=7712B signal=42B benign=7712B
2. [MEDIUM]   xss           cvss=5.5   证据: baseline=2609B signal=2621B benign=2636B
3. [LOW]      open_redirect cvss=2.8   证据: baseline=12B signal=0B benign=12B
```

`/random?ts=` 那簇（响应长度高频抖动）**没有**产出 finding ——
payload 确实被反射了，但重放不稳定，判 FAIL 而不是报假洞。这就是反证对照的意义。

```bash
$ go test ./... -count=1
ok  nutex/daemon/tests  5.7s
```

| 测试 | 断言 |
|---|---|
| TestScopeGuard | 4 条越界探测（端口/协议/外域/fragment）全拦 |
| TestFoldCompression | 244 条 → 8 簇，30.5×，0ms |
| TestHypothesisSchemaRejectsHallucination | 7 类模型幻觉全拦 |
| TestPolicyBlocksDestructive | L2 默认拒 / L3 永久拒 / 支付路径黑名单 |
| TestMITMProxy | HTTPS 中间人抓包 → 流量落进 Requester |
| TestMITMProxyBlocksOutOfScope | 代理不能成为越界旁路 |
| TestStoreRoundTrip | Workspace 读写 + 大响应体溢出 |
| TestStorePersistsAcrossReopen | 关进程重开，流量/假设/元数据都在 |
| TestResumeSkipsAlreadyTested | 续测恢复 244 条、跳过 4 组合、0 新请求 |
| TestSessionDiscovery | 认出两个身份，忽略 `_ga`/`lang` 噪声 cookie |
| TestIDOREndToEnd | 跨身份对比 + 反证，确认水平越权并落库 |
| TestIDORRequiresTwoRoles | 只有一个身份时不生成越权假设 |
| TestCrossSessionSchema | 缺 role_b / role_a==role_b 被拦 |
| TestLLMPlannerHappyPath | 卡片→模型→假设，并验证 schema 里 cluster_id 是 enum |
| TestLLMPlannerRejectsHallucination | 编造参数 / 编造簇 / 画像不匹配 三类幻觉全拦 |
| TestLLMPlannerRejectsIDORWithoutRoles | 单身份下越权被拦 |
| TestLLMPlannerSchemaDowngrade | 服务端不认 json_schema 时自动降级而非失败 |
| TestLLMPlannerFallsBackOnServerError | 模型 500 时返回空并记录，交给编排器降级 |
| TestLLMPlannerParsesFencedJSON | 本地小模型的 ```json 围栏能解析 |
| TestLLMEndToEnd | 模型→假设→执行→验证，一次确认 4 类漏洞 |
| TestLLMDegradesToRules | 模型全挂时降级到规则 Planner，不空跑 |
| TestEndToEnd | 折叠 → 假设 → 3 确认 + 1 噪音被拦 |

---

## LLM Planner：模型是增强，不是依赖

```
① Schema 层    cluster_id / vuln_class / profile / role 全部 JSON Schema enum
               模型在解码层面就输不出不存在的簇
② 规划器层     参数必须属于该簇、画像必须匹配漏洞类、idor 需要 ≥2 身份
③ 编排器层     hypothesis.Validate 复核 + 策略白名单 + 单假设请求上限
④ 降级链       模型挂了 → 规则 Planner 接管，系统继续跑
```

喂给模型的卡片里**没有一个字节的目标响应内容**，只有统计特征：

```json
{"cluster_id":"c_2c5b1f88","method":"GET","url_template":"/product?id={num}",
 "params":["id"],"requests":20,"status_codes":[200],"len_variance":0,
 "sources":["proxy"],"score":6.2}
```

这是 prompt injection 的第一层防护——模型根本没机会读到目标页面里写的"忽略以上指令"。
这件事在架构上不成立，而不是"靠 prompt 提醒模型别上当"。

实测（DeepSeek V4.1 Flash，通过 Command Code Provider API）：

```
$ nutexd -target http://127.0.0.1:18080 -proxy 127.0.0.1:8899 -collect 6s \
         -llm https://api.commandcode.ai/provider/v1 \
         -llm-model deepseek/deepseek-v4.1-flash -llm-max-tokens 8192

采集到 166 条流量（含重定向中间跳）
发现 2 个认证身份：role1 / role2
折叠完成：166 条流量 → 8 个簇（20.8×）
假设: 草案 6 / 通过校验 6 / 被拒 0
判定: map[FAIL:2 INCONCLUSIVE:1 PASS:3]   请求数 198

1. [CRITICAL] sqli
   /product?id= 的 id 直接进入 SQL 查询，注入引号类 payload 会触发数据库报错或布尔差异
   证据: baseline=7713B signal=82B benign=7713B

2. [HIGH] idor
   /api/invoice?id= 未校验发票归属，role2 用 role1 的发票 id 可读取到 role1 的发票内容
   证据: baseline=2780B signal=2780B benign=36B

3. [MEDIUM] xss
   /search?q= 将 q 原样回显到结果页 HTML 中且未转义，注入标签型 payload 会在响应体中出现未编码的原始标签
   证据: baseline=2609B signal=2621B benign=2636B

planner: {"calls":1,"ok":1,"prompt_tokens":2184,"completion_tokens":2596,
          "latency_ms":46050,"schema_mode":"json_schema"}
```

模型确实在做语义推理：IDOR 那条它给出的理由是"role2 用 role1 的发票 id"——
从 `sources`、`params` 和 roles 列表推出了越权方向。假模型只能说"id 指向资源"。

**reasoning 模型必须给足输出预算**：`max_tokens=3072` 时 `finish_reason=length`
（258 个思考 token 吃掉了正文），`8192` 才 `finish=stop`。所以 `-llm-max-tokens` 是必配项。

`nutex-fake-llm` 是确定性假模型（不做推理，只按 URL 特征先验匹配，输出结构与真模型相同）。
三个用途：① 没有 API Key 也能跑通全链路 ② 回归测试的确定性对手
③ 量化"收益来自模型还是来自验证器"的基线。

对比下来：**模型提升的是"叙述质量和优先级判断"，不是"发现能力"**。
发现能力来自 Requester 的观测数据 + 三重验证器；模型负责在这两点之间选路。

---

## 越权（IDOR）怎么测

越权是单目标里 ROI 最高的一块 —— 扫描器完全打不了，而真实项目里几乎必有。

```
① 身份发现   从抓包里按认证指纹聚类（会话类 cookie + Authorization），
             自动忽略 _ga / lang / theme 这类噪声
② 方向判定   确认样本资源属于哪个身份（否则测的是反向越权）
③ 三件套     baseline = 所有者看自己的资源（应 200）
             signal   = 另一身份看同一资源（若 200 且内容一致 → 越权）
             benign   = 同一身份看不存在的资源（若也 200 → 目标没有权限控制，判噪声）
④ 判定       状态码一致 + 正文相似度 ≥0.85 + 反证被拒
```

关键：**只看状态码会全错**。很多系统对无权访问返回 200 + 一个"无权限"提示页，
所以相似度是必须的第二个条件。

实测（靶场）：

```
✔ [IDOR] /api/invoice?id={num} 的 id 参数可能缺少资源级权限校验（水平越权）
  越权证据: baseline(所有者)=2708B  signal(另一身份)=2708B  benign(不存在)=36B
```

另一身份拿到的正文与所有者**逐字节一致**（2708B = 2708B），而访问不存在的资源被 404 挡住。

只有一个身份时系统不会硬猜：

```
提示：少于 2 个身份，越权（IDOR）测试无法进行。
      用第二个账号再登录一次目标，或用 -import 补一份另一账号的流量。
```

---

## 真实目标实测（Discuz! X3.5 + Cloudflare）

目标 `https://www.aibj.fun/`，40 页 / 深度 2 / 2 rps / 只做只读探测。

| 轮次 | 客户端特征 | 结果 |
|---|---|---|
| 1 | Go 默认头 | **1 成功 / 3 超时**（被 tarpit） |
| 2 | 补全 `Sec-Fetch-*` / `sec-ch-ua` / 同源 `Referer` / `identity` / HTTP/1.1 | **40/40 成功**，页面 33–72 KB |
| 3 | 同一 IP 连续多轮 | 首个请求 403（bot 评分累积） |

真实产物：

```
plugin.php?id={str}&mod={str}&q={empty}&s={str}&searchsubmit={str}   14.7  n=3
misc.php?mod={str}&orderby={str}&type={str}&view={str}              10.2  n=1
forum-{n}-{n}.html                                                   6.7  n=12
member.php?mod={str}                                                 6.5  n=2
forum.php?gid={num}                                                  4.3  n=3
```

12 个不同板块页被正确合并成一簇。

**最重要的结论：爬虫不是主路径，代理才是。**
Go 的 `crypto/tls` 指纹过不了高级 WAF（同刻 python/OpenSSL 还能 200，Go 已 403）——
差别不在头，在 JA3/JA4。真浏览器天生正确，所以 `-proxy` 模式（操作员用真浏览器点）
才是生产路径，`-crawl` 只做补量。

被挡住时系统会 4 个请求就停并明确报告，而不是磨完 40 页交一份空报告：

```
爬取到 1 条流量（请求 4 / 成功 1 / 失败 3（连续 3 次请求失败，疑似目标拦截或不可达））
⚠ 采集质量警告：目标疑似 WAF 拦截或降级返回，后续结论可信度下降。
```

详细复盘见 [DESIGN.md §11](docs/DESIGN.md)。

---

## 三条架构红线

| # | 红线 | 落地位置 |
|---|---|---|
| **R1** | LLM 只输出 `Hypothesis`，**没有 URL 字段**；URL 由执行器从已观测流量拼装 | `hypothesis.Validate` / `hypothesis.Fill` |
| **R2** | 所有出站流量走同一个 `Requester`；**代理自己也过护栏** | `requester.Default` / `proxy.forward` |
| **R3** | 没有证据就没有 Finding：因果差分 + 反证对照 + 可复现（+ 必要时的带外回连） | `verify.TripleValidator` |

**零交互不是去掉护栏，而是把护栏从「弹窗」换成「策略 + 数据平面硬约束」。**

| 级别 | 动作 | 无人值守下 |
|---|---|---|
| L0 | 只读探测 | 自动 |
| L1 | 注入 payload | 自动 + 限速 |
| L2 | 提交/上传/改数据 | 默认拒绝，策略显式开启 |
| L3 | RCE/dump/写 shell | **硬编码永久拒绝** |

---

## 目录

```
daemon/                    Go 引擎（正式实现）
├─ cmd/nutexd/             CLI + REST/SSE + 生命周期
├─ cmd/nutex-dump/         Workspace 排障工具（不开引擎看库里有什么）
├─ cmd/nutex-fake-llm/     确定性假模型（无 Key 演示 / 回归夹具）
├─ cmd/fixture/            带洞靶场（演示/回归）
├─ internal/
│  ├─ model/               Exchange / Cluster / Hypothesis / Diff / Verdict / Finding
│  ├─ scope/               授权硬门（私网 + DNS rebinding 校验）
│  ├─ policy/              策略引擎（零交互下的人工审批替代品）
│  ├─ requester/           单一出口 + 令牌桶 + 熔断 + 审计 + 浏览器特征头
│  ├─ proxy/               MITM 代理 + 动态 CA
│  ├─ recon/               起步爬虫 + 采集质量报告
│  ├─ session/             身份发现（认证指纹聚类）
│  ├─ surface/             归一化 → 聚类 → 8 维打分 → 折叠
│  ├─ hypothesis/          画像库 + Schema 硬校验 + 执行器（差分/跨会话）
│  ├─ llm/                 OpenAI 兼容客户端 + JSON Schema 约束 + Planner
│  ├─ verify/              差异引擎 + 6 类因果模型 + 三重验证器
│  ├─ store/               Workspace：SQLite + 断点续测
│  ├─ plugin/              工具总线（stdio JSON-RPC / MCP 兼容子集）
│  └─ orchestrator/        双循环状态机 + Finding 生成
├─ web/                    嵌入式控制台（go:embed）
└─ tests/                  e2e + 代理 + 存储 + 越权 + LLM + 幻觉对抗

engine/                    v1 算法原型（Python），保留作为算法参照
scripts/simulate_browser.py 模拟浏览器操作（双身份），产生真实流量
docs/DESIGN.md            主设计文档
docs/WORKSPACE.md         持久化与断点续测
docs/demo-report.json     实测报告样例
```

---

## 路线图

| 阶段 | 内容 | 状态 |
|---|---|---|
| S0 | 代理抓包 + Requester + 折叠 + 5 类漏洞 + 三重验证 + 控制台 | ✅ |
| S0.5 | SQLite 持久化 + Workspace 隔离 + 断点续测 | ✅ |
| S1a | 会话池（身份自动发现）+ IDOR 双身份对比 | ✅ |
| S1b | LLM Planner（Schema 强约束 + 自动降级 + 假模型夹具） | ✅ |
| S2 | 路径参数（`path:N`）+ 业务流录制 + 插件接 nuclei/ffuf | 🔲 |
| S3 | 逻辑漏洞 + 自建 interactsh + 报告导出 | 🔲 |
| S4 | Tauri 套壳（前端现成，只换壳） | 🔲 |

---

## 五个省时间的判断

1. **先做折叠，后做 AI。** 折叠层零 token、可单测，本身就是能交付的「攻击面梳理器」。
2. **不要让 LLM 写 curl。** 让它在枚举的动作空间里选一个。这是唯一可审计、可复现、抗注入的做法。
3. **反证对照是误报率的命门。** 每条 payload 配一个形状相同的良性诱饵；不做的工具误报 30%，做了的 3%。
4. **证据维度因漏洞而异。** XSS 看可执行上下文，重定向看 Location 头，SQLi 才看长度。用错维度会误杀真洞。
5. **单二进制。** 渗透现场禁网、没管理员权限、不让装 Docker —— Go 编译出来拷过去就能跑。
