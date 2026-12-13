# Workspace 与断点续测

> 单目标长周期测试的第一性要求：**进程可以被杀，状态不能丢。**

---

## 1. 物理结构

一个目标 = 一个目录 = 一个数据库。

```
.nutex/                       ← —workdir
├─ workspace.json             人可读的自我描述（目标、授权清单快照、创建时间、工具版本）
├─ nutex.db                   SQLite（WAL），全部结构化数据
├─ evidence/                  超过 32KB 的响应体落这里（db 只留文件名）
├─ nutex-ca.crt / .key        MITM 根证书（每 Workspace 独立）
└─ report.json                最后一次运行的完整报告
```

`workspace.json` 里存了一份**授权清单原文**，不是为了省事，是为了交付时能回答
"当时测的范围到底是怎么写的" —— 授权书过期或客户质疑范围时，这是唯一的证据。

---

## 2. 表结构

```sql
exchange   -- 全量流量。phase 区分 harvest / probe（见 §3）
cluster    -- 折叠产出，含 8 维打分明细
hypothesis -- 每条假设，含 slot / test_plan / cost
verdict    -- 判定结果（PASS/FAIL/INCONCLUSIVE + 四项检查）
finding    -- 确认结论，证据只存摘要（原文在 exchange / evidence）
negative_sample -- 误报/已排除，喂回打分降权
audit      -- append-only，只有 INSERT，没有 UPDATE 路径
session    -- 多角色认证态
kv         -- 杂项
```

索引只建了四个：`exchange(url)`、`exchange(url_template)`、`exchange(phase)`、
`hypothesis(cluster_id)`。桌面单用户场景，索引多了写放大反而拖慢。

---

## 3. 关键设计：观测流量与探测流量必须分开

这是续测测试逼出来的一个修正。

一开始所有请求都进 `exchange` 表，续测时整表恢复 → 上一轮自己打的
`?id=1 AND 1=2` 被当成"业务接口"重新折叠，攻击面越跑越脏，还会连锁产生新假设。

修法是加 `phase` 列：

| phase | 来源 | 用途 |
|---|---|---|
| `harvest` | 代理抓包 / 文件导入 | **参与折叠**，构成攻击面 |
| `probe` | 主动测试发出的 baseline/signal/benign | 只作为证据与审计，**永不参与折叠** |

`Exchanges()` 默认只返回 `harvest`。`ProbeExchanges()` 单独取探测流量做复核。

一句话：**攻击面只能来自观测，不能来自自己打的 payload。**

---

## 4. 断点续测的语义

```bash
nutexd -workdir .nutex -resume
```

执行顺序：

1. 从 `workspace.json` 取回授权清单（**优先于命令行**，保证测的范围没变过）
2. `Exchanges()` 恢复观测流量
3. `TestedSignatures()` 取回已测的 `(cluster_id, vuln_class)` 集合
4. 重新折叠（同一批流量必然得到同样的簇 ID，因为簇 ID 是 SHA1 派生的稳定值）
5. 生成假设时，命中 `Skip` 集合的直接跳过，**不发包**
6. 报告 = 本轮结论 ∪ 库里历史结论（按 `cluster_id|vuln_class` 去重，优先保留证据更完整的那条）

实测：

```
第一轮: 流量 160 → 7 簇 → 结论 3，探测 22 条，库 1168 KB
续测轮: 恢复 160 条流量、4 个已测组合 → 跳过 4 → 0 新请求 → 报告仍列出 3 条结论
```

"0 新请求"是硬指标。续测如果又发一遍包，那就不是续测，是重复打靶。

---

## 5. 证据的可追溯性

Finding 表里不存报文正文，只存三个摘要：

```json
{"url":"http://t/product?id=1","status":200,"size":7712,"hash":"a3f9c1d2e8b7f6a5"}
```

需要原文时：

1. 用 `hash` 去 `evidence/` 找（大响应体）
2. 或直接用 `(url, ts)` 去 `exchange` 表按 `phase='probe'` 查
3. 或拿 `replay` 字段里的请求序列重放一遍

为什么不在 Finding 里冗余存正文：一条 8KB 的响应 × 三个角色 × 上百条 finding，
库会膨胀到几个 G，而其中 99% 的内容永远不会被再看一眼。

---

## 6. 并发与可靠性

- `SetMaxOpenConns(1)`：SQLite 单写连接。桌面场景吞吐足够，彻底避开 `SQLITE_BUSY` 重试逻辑。
- `journal_mode=WAL` + `synchronous=NORMAL`：崩溃最多丢最后一个事务，不会损坏库。
- `OnExchange` 回调在 `Requester` 的锁**外**执行：落盘不会阻塞发包协程。
- 采集阶段就落盘（不是等结束才写）：采集跑两小时被 Ctrl+C，流量一条不丢。

---

## 7. 还没做的

| 项 | 优先级 | 说明 |
|---|---|---|
| 证据正文 zstd 压缩 | 中 | 现在是大 body 直接落文件，压缩能省 60–70% |
| Workspace 加密（Argon2id 派生密钥） | 高 | 客户数据不能明文躺在 Downloads |
| 流量表分页查询 API | 中 | 前端现在只拿 surface/findings，还没做流量浏览器 |
| `negative_sample` 反馈到打分 | 中 | 表已建好，打分函数还没读它 |
