// Package store 实现单目标 Workspace 持久化。
//
// 设计要点：
//
//  1. **一个目标 = 一个目录 = 一个数据库**。Workspace 隔离是"长周期单目标"的前提：
//     换目标不会串数据，也不会因为一个库太大而拖垮另一个目标。
//  2. 大响应体溢出到文件。db 里只留 body_path —— 否则几十万条 8KB 响应能把库撑到几个 G。
//  3. WAL + 单写连接。桌面单用户场景下这是最省心的组合，避免 SQLITE_BUSY 重试逻辑。
//  4. 断点续测：所有中间状态（exchange / cluster / hypothesis / verdict）都落盘，
//     进程被杀之后能原地接着跑，不用重新抓一遍包。
package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // 纯 Go 驱动，无 CGO

	"nutex/daemon/internal/model"
)

// inlineLimit 超过这个大小的响应体落文件。
const inlineLimit = 32 * 1024

// Meta Workspace 的自我描述，落在 workspace.json（人可读）。
type Meta struct {
	Name      string    `json:"name"`
	Target    string    `json:"target"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// Scope 是授权清单的原文副本 —— 交付时能证明"当时测的范围就是这么写的"
	Scope json.RawMessage `json:"scope"`
	// ToolVersion 写进报告，用于结果可复现
	ToolVersion string `json:"tool_version"`
}

// DB 一个 Workspace 的存储句柄。
type DB struct {
	dir     string
	db      *sql.DB
	meta    Meta
	mu      sync.Mutex
	writes  int
	evidDir string
}

// Open 打开（或创建）一个 Workspace。
func Open(dir string, meta Meta) (*DB, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	evid := filepath.Join(dir, "evidence")
	if err := os.MkdirAll(evid, 0o700); err != nil {
		return nil, err
	}

	dsn := "file:" + filepath.Join(dir, "nutex.db") +
		"?_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=synchronous(NORMAL)" +
		"&_pragma=foreign_keys(ON)"

	sqldb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// 单写连接：桌面场景吞吐足够，彻底避开 BUSY
	sqldb.SetMaxOpenConns(1)
	sqldb.SetMaxIdleConns(1)
	sqldb.SetConnMaxLifetime(0)

	if err := sqldb.Ping(); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("sqlite ping: %w", err)
	}

	d := &DB{dir: dir, db: sqldb, meta: meta, evidDir: evid}
	if err := d.initSchema(); err != nil {
		sqldb.Close()
		return nil, err
	}
	if err := d.loadOrInitMeta(); err != nil {
		sqldb.Close()
		return nil, err
	}
	return d, nil
}

// Dir 返回 Workspace 根目录。
func (d *DB) Dir() string { return d.dir }

// Meta 返回元数据。
func (d *DB) Meta() Meta { return d.meta }

// SetMeta 更新元数据并立刻落盘（授权清单、目标等要能追溯）。
func (d *DB) SetMeta(m Meta) {
	if m.CreatedAt.IsZero() {
		m.CreatedAt = d.meta.CreatedAt
	}
	m.UpdatedAt = time.Now()
	d.meta = m
	_ = d.writeMetaFile()
}

// Close 关闭数据库并刷新元数据时间戳。
func (d *DB) Close() error {
	d.meta.UpdatedAt = time.Now()
	_ = d.writeMetaFile()
	return d.db.Close()
}

func (d *DB) initSchema() error {
	schema := []string{
		`CREATE TABLE IF NOT EXISTS exchange(
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			xid TEXT, method TEXT, url TEXT, url_template TEXT,
			status INTEGER, size INTEGER, latency_ms INTEGER,
			req_headers TEXT, req_body BLOB, session TEXT,
			resp_headers TEXT, body BLOB, body_path TEXT, body_hash TEXT,
			via TEXT, phase TEXT, ts INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ex_url ON exchange(url)`,
		`CREATE INDEX IF NOT EXISTS idx_ex_tmpl ON exchange(url_template)`,
		`CREATE INDEX IF NOT EXISTS idx_ex_phase ON exchange(phase)`,

		`CREATE TABLE IF NOT EXISTS cluster(
			id TEXT PRIMARY KEY, method TEXT, url_template TEXT, params TEXT,
			score REAL, breakdown TEXT, status TEXT, status_codes TEXT,
			len_min INTEGER, len_max INTEGER, len_variance REAL,
			request_count INTEGER, sources TEXT, updated_at INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_cluster_score ON cluster(score DESC)`,

		`CREATE TABLE IF NOT EXISTS hypothesis(
			id TEXT PRIMARY KEY, cluster_id TEXT, vuln_class TEXT, slot TEXT,
			claim TEXT, rationale TEXT, test_plan TEXT, expected TEXT,
			confidence REAL, cost TEXT, source TEXT, ts INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_hyp_cluster ON hypothesis(cluster_id)`,
		`CREATE INDEX IF NOT EXISTS idx_hyp_class ON hypothesis(vuln_class)`,
		`CREATE INDEX IF NOT EXISTS idx_hyp_ts ON hypothesis(ts DESC)`,

		`CREATE TABLE IF NOT EXISTS verdict(
			hypothesis_id TEXT PRIMARY KEY, kind TEXT, reason TEXT,
			checks TEXT, ts INTEGER
		)`,

		`CREATE TABLE IF NOT EXISTS finding(
			id TEXT PRIMARY KEY, hypothesis_id TEXT, cluster_id TEXT, title TEXT,
			evidence_summary TEXT,
			vuln_class TEXT, severity TEXT, cvss REAL, confidence REAL, url TEXT,
			baseline TEXT, signal TEXT, benign TEXT, replay TEXT, evidence_seq TEXT,
			param TEXT, triage TEXT, ts INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_finding_class ON finding(vuln_class)`,
		`CREATE INDEX IF NOT EXISTS idx_finding_cvss ON finding(cvss DESC)`,

		`CREATE TABLE IF NOT EXISTS negative_sample(
			id INTEGER PRIMARY KEY AUTOINCREMENT, cluster_id TEXT, vuln_class TEXT,
			reason TEXT, created_by TEXT, ts INTEGER
		)`,

		`CREATE TABLE IF NOT EXISTS audit(
			id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, actor TEXT, action TEXT,
			url TEXT, method TEXT, hypothesis TEXT, risk TEXT, verdict TEXT,
			rule TEXT, detail TEXT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_action ON audit(action)`,

		`CREATE TABLE IF NOT EXISTS session(
			role TEXT PRIMARY KEY, headers TEXT, created_at INTEGER
		)`,

		`CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT)`,
	}
	for _, q := range schema {
		if _, err := d.db.Exec(q); err != nil {
			return fmt.Errorf("schema: %w\n%s", err, q[:min(60, len(q))])
		}
	}
	// 旧库升级：CREATE TABLE IF NOT EXISTS 不会补列，这里显式加一次。
	if err := d.ensureColumn("finding", "evidence_seq", "TEXT"); err != nil {
		return err
	}
	if err := d.ensureColumn("finding", "param", "TEXT"); err != nil {
		return err
	}
	if err := d.ensureColumn("finding", "evidence_summary", "TEXT"); err != nil {
		return err
	}
	if err := d.ensureColumn("exchange", "phase", "TEXT"); err != nil {
		return err
	}
	return nil
}

// ensureColumn 幂等地给表补一列（SQLite 没有 ADD COLUMN IF NOT EXISTS）。
func (d *DB) ensureColumn(table, column, decl string) error {
	rows, err := d.db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if strings.EqualFold(name, column) {
			found = true
		}
	}
	if found {
		return nil
	}
	_, err = d.db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + column + ` ` + decl)
	return err
}

func (d *DB) loadOrInitMeta() error {
	p := filepath.Join(d.dir, "workspace.json")
	if b, err := os.ReadFile(p); err == nil {
		var m Meta
		if json.Unmarshal(b, &m) == nil {
			// 保留调用方显式传入的新值（例如换了 target）
			if m.Name != "" && d.meta.Target == "" {
				d.meta.Target = m.Target
			}
			if m.CreatedAt.IsZero() {
				m.CreatedAt = time.Now()
			}
			d.meta.CreatedAt = m.CreatedAt
			_ = d.setKV("created_at", m.CreatedAt.Format(time.RFC3339))
		}
	}
	if d.meta.CreatedAt.IsZero() {
		d.meta.CreatedAt = time.Now()
	}
	d.meta.UpdatedAt = time.Now()
	return d.writeMetaFile()
}

func (d *DB) writeMetaFile() error {
	b, err := json.MarshalIndent(d.meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(d.dir, "workspace.json"), b, 0o600)
}

func (d *DB) setKV(k, v string) error {
	_, err := d.db.Exec(`INSERT INTO kv(key,value) VALUES(?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v)
	return err
}

// SaveJSON 把一个结构序列化进 kv 表。记忆、统计这类"整块状态"用它。
func (d *DB) SaveJSON(key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return d.setKV(key, string(b))
}

// LoadJSON 从 kv 表读回一个结构。不存在或解析失败返回 false。
func (d *DB) LoadJSON(key string, v any) bool {
	raw, ok := d.GetKV(key)
	if !ok || raw == "" {
		return false
	}
	return json.Unmarshal([]byte(raw), v) == nil
}

// GetKV 读取一个键。
func (d *DB) GetKV(k string) (string, bool) {
	var v string
	err := d.db.QueryRow(`SELECT value FROM kv WHERE key=?`, k).Scan(&v)
	return v, err == nil
}

// ─────────────────────────────────────────── 写入

// Phase 区分流量用途。攻击面只能来自观测，不能来自自己打的探测包 ——
// 否则续测时会把上次的 payload 当成"业务接口"重新折叠，攻击面越跑越脏。
const (
	PhaseHarvest = "harvest" // 代理/导入的观测流量
	PhaseProbe   = "probe"   // 主动测试发出的探测流量（证据，不参与折叠）
)

// SaveExchange 落一条观测流量。
func (d *DB) SaveExchange(ex model.Exchange) error {
	_, err := d.SaveExchangePhase(ex, PhaseHarvest)
	return err
}

// SaveExchangePhase 落一条流量并标注用途，返回它在库里的行号。
// 行号要回填到内存里的 Exchange，界面才能"点结论跳到报文"。
func (d *DB) SaveExchangePhase(ex model.Exchange, phase string) (int64, error) {
	var body []byte
	var bodyPath string
	if len(ex.Resp.Body) <= inlineLimit {
		body = ex.Resp.Body
	} else {
		name := ex.Digest() + ".bin"
		bodyPath = name
		full := filepath.Join(d.evidDir, name)
		if err := os.WriteFile(full, ex.Resp.Body, 0o600); err != nil {
			return 0, err
		}
	}
	reqH, _ := json.Marshal(ex.Req.Headers)
	respH, _ := json.Marshal(ex.Resp.Headers)
	// RETURNING id 一步拿到行号，避免 last_insert_rowid() 在多连接下的竞态
	var seq int64
	err := d.db.QueryRow(`INSERT INTO exchange(
		xid, method, url, url_template, status, size, latency_ms,
		req_headers, req_body, session, resp_headers, body, body_path, body_hash, via, phase, ts)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		RETURNING id`,
		ex.ID, ex.Req.Method, ex.Req.URL, "", ex.Resp.Status, ex.Size(),
		ex.Resp.LatencyMs, string(reqH), ex.Req.Body, ex.Req.SessionID,
		string(respH), body, bodyPath, ex.Digest(), ex.Via, phase, ex.TS.Unix()).Scan(&seq)
	if err != nil {
		return 0, err
	}
	d.mu.Lock()
	d.writes++
	d.mu.Unlock()
	return seq, nil
}

// SaveCluster 落一个攻击面簇（不含成员报文，成员在 exchange 表里）。
func (d *DB) SaveCluster(c *model.Cluster) error {
	params, _ := json.Marshal(c.Params)
	breakdown, _ := json.Marshal(c.Breakdown)
	codes, _ := json.Marshal(c.StatusCodes)
	sources, _ := json.Marshal(c.SourceHints)
	_, err := d.db.Exec(`INSERT INTO cluster(
		id, method, url_template, params, score, breakdown, status, status_codes,
		len_min, len_max, len_variance, request_count, sources, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			score=excluded.score, breakdown=excluded.breakdown, status=excluded.status,
			status_codes=excluded.status_codes, len_min=excluded.len_min,
			len_max=excluded.len_max, len_variance=excluded.len_variance,
			request_count=excluded.request_count, sources=excluded.sources,
			updated_at=excluded.updated_at`,
		c.ID, c.Method, c.URLTemplate, string(params), c.Score, string(breakdown),
		c.Status, string(codes), c.LenMin, c.LenMax, c.LenVariance,
		c.RequestCount, string(sources), time.Now().Unix())
	return err
}

// SaveHypothesis 落一条假设。
func (d *DB) SaveHypothesis(h model.Hypothesis) error {
	slot, _ := json.Marshal(h.Slot)
	plan, _ := json.Marshal(h.TestPlan)
	cost, _ := json.Marshal(h.CostEstimate)
	_, err := d.db.Exec(`INSERT INTO hypothesis(
		id, cluster_id, vuln_class, slot, claim, rationale, test_plan,
		expected, confidence, cost, source, ts)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			claim=excluded.claim, test_plan=excluded.test_plan, confidence=excluded.confidence`,
		h.ID, h.ClusterID, h.VulnClass, string(slot), h.Claim, h.Rationale,
		string(plan), h.ExpectedEvidence, h.Confidence, string(cost), h.Source,
		time.Now().Unix())
	return err
}

// SaveVerdict 落判定结果。
func (d *DB) SaveVerdict(hypID string, v model.Verdict) error {
	checks, _ := json.Marshal(v.Checks)
	_, err := d.db.Exec(`INSERT INTO verdict(hypothesis_id, kind, reason, checks, ts)
		VALUES(?,?,?,?,?)
		ON CONFLICT(hypothesis_id) DO UPDATE SET
			kind=excluded.kind, reason=excluded.reason, checks=excluded.checks, ts=excluded.ts`,
		hypID, string(v.Kind), v.Reason, string(checks), time.Now().Unix())
	return err
}

// SaveFinding 落一条结论（含证据摘要，报文本身已在 exchange / evidence 里）。
func (d *DB) SaveFinding(f model.Finding) error {
	bl, _ := json.Marshal(exSummaryOf(f.Evidence.Baseline))
	sg, _ := json.Marshal(exSummaryOf(f.Evidence.Signal))
	var bn []byte
	if f.Evidence.Benign != nil {
		bn, _ = json.Marshal(exSummaryOf(*f.Evidence.Benign))
	}
	rp, _ := json.Marshal(f.ReplayRequest)
	seq, _ := json.Marshal(f.EvidenceSeq)
	_, err := d.db.Exec(`INSERT INTO finding(
		id, hypothesis_id, cluster_id, title, evidence_summary, vuln_class, severity, cvss,
		confidence, url, baseline, signal, benign, replay, evidence_seq, param, triage, ts)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET triage=excluded.triage, cvss=excluded.cvss,
			evidence_seq=excluded.evidence_seq`,
		f.ID, f.HypothesisID, f.ClusterID, f.Title, f.EvidenceSummary, f.VulnClass, f.Severity,
		f.CVSS, f.Confidence, f.URL, string(bl), string(sg), string(bn),
		string(rp), string(seq), f.Param, f.Triage, f.TS.Unix())
	return err
}

// AddNegative 记录一条负样本（误报/已排除），供后续打分降权。
func (d *DB) AddNegative(clusterID, vulnClass, reason, by string) error {
	_, err := d.db.Exec(`INSERT INTO negative_sample(cluster_id, vuln_class, reason, created_by, ts)
		VALUES(?,?,?,?,?)`, clusterID, vulnClass, reason, by, time.Now().Unix())
	return err
}

// AppendAudit 追加审计。append-only：只 INSERT，没有 UPDATE 路径。
func (d *DB) AppendAudit(r model.AuditRecord) error {
	detail, _ := json.Marshal(r.Detail)
	_, err := d.db.Exec(`INSERT INTO audit(
		ts, actor, action, url, method, hypothesis, risk, verdict, rule, detail)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		r.TS.Unix(), r.Actor, r.Action, r.URL, r.Method, r.Hypothesis,
		string(r.Risk), r.Verdict, r.Rule, string(detail))
	return err
}

// Write 让 DB 直接满足 requester.AuditSink 接口。
// 审计失败不能阻断扫描，所以这里吞掉错误（失败会在 Stats 里体现为条数不增长）。
func (d *DB) Write(r model.AuditRecord) { _ = d.AppendAudit(r) }

// SaveSession 保存一个角色的认证态。
func (d *DB) SaveSession(role string, headers map[string]string) error {
	h, _ := json.Marshal(headers)
	_, err := d.db.Exec(`INSERT INTO session(role, headers, created_at) VALUES(?,?,?)
		ON CONFLICT(role) DO UPDATE SET headers=excluded.headers`,
		role, string(h), time.Now().Unix())
	return err
}

// ─────────────────────────────────────────── 读取

// SessionRow 认证态行。
type SessionRow struct {
	Role    string
	Headers map[string]string
}

// Sessions 读全部认证态。
func (d *DB) Sessions() ([]SessionRow, error) {
	rows, err := d.db.Query(`SELECT role, headers FROM session`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionRow
	for rows.Next() {
		var r SessionRow
		var h string
		if err := rows.Scan(&r.Role, &h); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(h), &r.Headers)
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountExchanges 观测流量条数。
func (d *DB) CountExchanges() (int, error) {
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM exchange WHERE phase=?`, PhaseHarvest).Scan(&n)
	return n, err
}

// Exchanges 按时间正序读取**观测**流量（断点续测 / 折叠用）。
// 探测流量不会出现在这里 —— 它属于证据，不属于攻击面。
func (d *DB) Exchanges(limit int) ([]model.Exchange, error) {
	return d.exchangesByPhase(PhaseHarvest, limit)
}

// LastSeq 返回最近写入的流量行号（不分 phase）。
//
// 静态敏感面这类"单条请求即证据"的阶段需要它：Exchanges() 只返回 harvest，
// 而且按正序取，直接拿它当"刚发出的那条"会把证据指到爬取的第一页上。
func (d *DB) LastSeq() (int64, error) {
	var seq int64
	err := d.db.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM exchange`).Scan(&seq)
	return seq, err
}

// ProbeExchanges 读取主动测试发出的探测流量（审计 / 证据复核用）。
func (d *DB) ProbeExchanges(limit int) ([]model.Exchange, error) {
	return d.exchangesByPhase(PhaseProbe, limit)
}

func (d *DB) exchangesByPhase(phase string, limit int) ([]model.Exchange, error) {
	if limit <= 0 {
		limit = 1_000_000
	}
	rows, err := d.db.Query(`SELECT id, xid, method, url, status, latency_ms,
		req_headers, req_body, session, resp_headers, body, body_path, via, ts
		FROM exchange WHERE phase=? ORDER BY id ASC LIMIT ?`, phase, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.Exchange
	for rows.Next() {
		var (
			seq                                              int64
			xid, method, u, reqH, sess, respH, bodyPath, via string
			status, latency                                  int
			reqBody, body                                    []byte
			ts                                               int64
		)
		if err := rows.Scan(&seq, &xid, &method, &u, &status, &latency,
			&reqH, &reqBody, &sess, &respH, &body, &bodyPath, &via, &ts); err != nil {
			return nil, err
		}
		if bodyPath != "" {
			if b, err := os.ReadFile(filepath.Join(d.evidDir, bodyPath)); err == nil {
				body = b
			}
		}
		ex := model.Exchange{
			ID:  xid,
			Seq: seq,
			Req: model.Request{
				Method: method, URL: u, Body: reqBody, SessionID: sess,
				Via: via, Risk: model.RiskL0,
			},
			Resp: model.Response{},
			Via:  via,
			TS:   time.Unix(ts, 0),
		}
		ex.Resp.Status = status
		ex.Resp.LatencyMs = int64(latency)
		ex.Resp.Body = body
		ex.Resp.Bytes = len(body)
		ex.Resp.URL = u
		ex.Resp.Headers = map[string]string{}
		if reqH != "" {
			ex.Req.Headers = map[string]string{}
			_ = json.Unmarshal([]byte(reqH), &ex.Req.Headers)
		}
		if respH != "" {
			_ = json.Unmarshal([]byte(respH), &ex.Resp.Headers)
		}
		out = append(out, ex)
	}
	return out, rows.Err()
}

// ExchangeBySeq 取单条流量（含完整正文）。报文查看器用这个。
func (d *DB) ExchangeBySeq(seq int64) (model.Exchange, bool, error) {
	row := d.db.QueryRow(`SELECT id, xid, method, url, status, latency_ms,
		req_headers, req_body, session, resp_headers, body, body_path, via, ts
		FROM exchange WHERE id=?`, seq)
	var (
		id                                               int64
		xid, method, u, reqH, sess, respH, bodyPath, via string
		status, latency                                  int
		reqBody, body                                    []byte
		ts                                               int64
	)
	if err := row.Scan(&id, &xid, &method, &u, &status, &latency,
		&reqH, &reqBody, &sess, &respH, &body, &bodyPath, &via, &ts); err != nil {
		if err == sql.ErrNoRows {
			return model.Exchange{}, false, nil
		}
		return model.Exchange{}, false, err
	}
	if bodyPath != "" {
		if b, err := os.ReadFile(filepath.Join(d.evidDir, bodyPath)); err == nil {
			body = b
		}
	}
	ex := model.Exchange{
		ID: xid, Seq: id, Via: via, TS: time.Unix(ts, 0),
		Req: model.Request{Method: method, URL: u, Body: reqBody,
			SessionID: sess, Via: via, Risk: model.RiskL0},
		Resp: model.Response{Status: status, LatencyMs: int64(latency),
			Body: body, Bytes: len(body), URL: u, Headers: map[string]string{}},
	}
	if reqH != "" {
		ex.Req.Headers = map[string]string{}
		_ = json.Unmarshal([]byte(reqH), &ex.Req.Headers)
	}
	if respH != "" {
		_ = json.Unmarshal([]byte(respH), &ex.Resp.Headers)
	}
	return ex, true, nil
}

// Clusters 读全部簇（断点续测时用于跳过已测项）。
func (d *DB) Clusters() ([]*model.Cluster, error) {
	rows, err := d.db.Query(`SELECT id, method, url_template, params, score, breakdown,
		status, status_codes, len_min, len_max, len_variance, request_count, sources
		FROM cluster ORDER BY score DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Cluster
	for rows.Next() {
		c := &model.Cluster{}
		var params, breakdown, codes, sources string
		if err := rows.Scan(&c.ID, &c.Method, &c.URLTemplate, &params, &c.Score,
			&breakdown, &c.Status, &codes, &c.LenMin, &c.LenMax,
			&c.LenVariance, &c.RequestCount, &sources); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(params), &c.Params)
		_ = json.Unmarshal([]byte(breakdown), &c.Breakdown)
		_ = json.Unmarshal([]byte(codes), &c.StatusCodes)
		_ = json.Unmarshal([]byte(sources), &c.SourceHints)
		out = append(out, c)
	}
	return out, rows.Err()
}

// HypothesisView 供前端展示的 AI 假设 + 验证判定视图。
type HypothesisView struct {
	ID         string            `json:"id"`
	ClusterID  string            `json:"cluster_id"`
	VulnClass  string            `json:"vuln_class"`
	Slot       map[string]string `json:"slot,omitempty"`
	Claim      string            `json:"claim"`
	Rationale  string            `json:"rationale"`
	Confidence float64           `json:"confidence"`
	Source     string            `json:"source"`
	Verdict    string            `json:"verdict"`
	Reason     string            `json:"reason,omitempty"`
	Checks     map[string]bool   `json:"checks,omitempty"`
	TS         time.Time         `json:"ts"`
}

// HypothesesWithVerdict 读取全部 AI 假设及其验证结果（按时间倒序）。
func (d *DB) HypothesesWithVerdict() ([]HypothesisView, error) {
	rows, err := d.db.Query(`
		SELECT h.id, h.cluster_id, h.vuln_class, COALESCE(h.slot,''), COALESCE(h.claim,''),
		       COALESCE(h.rationale,''), COALESCE(h.confidence,0), COALESCE(h.source,''),
		       COALESCE(v.kind,'PENDING'), COALESCE(v.reason,''), COALESCE(v.checks,''), h.ts
		FROM hypothesis h
		LEFT JOIN verdict v ON v.hypothesis_id = h.id
		ORDER BY h.ts DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HypothesisView{}
	for rows.Next() {
		var hv HypothesisView
		var slotStr, checksStr string
		var ts int64
		if err := rows.Scan(&hv.ID, &hv.ClusterID, &hv.VulnClass, &slotStr, &hv.Claim,
			&hv.Rationale, &hv.Confidence, &hv.Source, &hv.Verdict, &hv.Reason, &checksStr, &ts); err != nil {
			return nil, err
		}
		if slotStr != "" {
			_ = json.Unmarshal([]byte(slotStr), &hv.Slot)
		}
		if checksStr != "" {
			_ = json.Unmarshal([]byte(checksStr), &hv.Checks)
		}
		hv.TS = time.Unix(ts, 0)
		out = append(out, hv)
	}
	return out, rows.Err()
}

// HypothesisRow 假设 + 它的判定结果（联表）。
type HypothesisRow struct {
	ID         string    `json:"id"`
	ClusterID  string    `json:"cluster_id"`
	VulnClass  string    `json:"vuln_class"`
	Param      string    `json:"param"`
	Claim      string    `json:"claim"`
	Rationale  string    `json:"rationale"`
	Expected   string    `json:"expected"`
	Profile    string    `json:"profile"`
	Action     string    `json:"action"`
	Source     string    `json:"source"`
	Confidence float64   `json:"confidence"`
	TS         time.Time `json:"ts"`
	Verdict    string    `json:"verdict,omitempty"`
	Reason     string    `json:"reason,omitempty"`
}

// Hypotheses 读假设列表（带判定），界面"假设与验证流"用。
func (d *DB) Hypotheses(limit int) ([]HypothesisRow, error) {
	if limit <= 0 {
		limit = 300
	}
	rows, err := d.db.Query(`SELECT h.id, h.cluster_id, h.vuln_class, h.slot,
		h.claim, h.rationale, h.expected, h.test_plan, h.confidence, h.source, h.ts,
		COALESCE(v.kind,''), COALESCE(v.reason,'')
		FROM hypothesis h LEFT JOIN verdict v ON v.hypothesis_id = h.id
		ORDER BY h.ts DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HypothesisRow{}
	for rows.Next() {
		var r HypothesisRow
		var slot, plan string
		var ts int64
		if err := rows.Scan(&r.ID, &r.ClusterID, &r.VulnClass, &slot, &r.Claim,
			&r.Rationale, &r.Expected, &plan, &r.Confidence, &r.Source, &ts,
			&r.Verdict, &r.Reason); err != nil {
			return nil, err
		}
		var slotMap map[string]string
		_ = json.Unmarshal([]byte(slot), &slotMap)
		r.Param = slotMap["param"]
		var planMap struct {
			Action  string `json:"action"`
			Profile string `json:"profile"`
		}
		_ = json.Unmarshal([]byte(plan), &planMap)
		r.Action, r.Profile = planMap.Action, planMap.Profile
		r.TS = time.Unix(ts, 0)
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpdateTriage 更新结论的复核状态（untriaged|confirmed|false_positive）。
func (d *DB) UpdateTriage(id, triage string) error {
	switch triage {
	case "untriaged", "confirmed", "false_positive":
	default:
		return fmt.Errorf("非法复核状态: %s", triage)
	}
	_, err := d.db.Exec(`UPDATE finding SET triage=? WHERE id=?`, triage, id)
	return err
}

// TestedSignatures 返回已测过的 (cluster_id, vuln_class) 集合，用于续测去重。
func (d *DB) TestedSignatures() (map[string]bool, error) {
	rows, err := d.db.Query(`SELECT cluster_id, vuln_class FROM hypothesis`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var c, v string
		if err := rows.Scan(&c, &v); err != nil {
			return nil, err
		}
		out[c+"|"+v] = true
	}
	return out, rows.Err()
}

// SetFindingTriage 更新结论的人工复核状态（untriaged|confirmed|false_positive）。
func (d *DB) SetFindingTriage(id, triage string) error {
	switch triage {
	case "untriaged", "confirmed", "false_positive":
	default:
		return fmt.Errorf("无效的 triage 状态: %s", triage)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.db.Exec(`UPDATE finding SET triage=? WHERE id=?`, triage, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("未找到结论: %s", id)
	}
	return nil
}

// Findings 读全部结论。证据正文不在这里（已在 exchange 表 / evidence 目录），
// 只重建能定位到原文的摘要，报告里照样能显示 URL / 状态码 / 原始大小。
func (d *DB) Findings() ([]model.Finding, error) {
	rows, err := d.db.Query(`SELECT id, hypothesis_id, cluster_id, title, COALESCE(evidence_summary,''), vuln_class,
		severity, cvss, confidence, url, baseline, signal, benign, replay,
		COALESCE(evidence_seq,''), COALESCE(param,''), triage, ts
		FROM finding ORDER BY cvss DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Finding
	for rows.Next() {
		var f model.Finding
		var replay, bl, sg, bn, seq string
		var ts int64
		if err := rows.Scan(&f.ID, &f.HypothesisID, &f.ClusterID, &f.Title, &f.EvidenceSummary, &f.VulnClass,
			&f.Severity, &f.CVSS, &f.Confidence, &f.URL, &bl, &sg, &bn,
			&replay, &seq, &f.Param, &f.Triage, &ts); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(replay), &f.ReplayRequest)
		if seq != "" {
			_ = json.Unmarshal([]byte(seq), &f.EvidenceSeq)
		}
		f.TS = time.Unix(ts, 0)
		f.Evidence.Baseline = exFromSummary(bl)
		f.Evidence.Signal = exFromSummary(sg)
		if bn != "" {
			b := exFromSummary(bn)
			f.Evidence.Benign = &b
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// exFromSummary 用摘要重建一个"可展示"的 Exchange（正文用 DeclaredSize 占位）。
func exFromSummary(s string) model.Exchange {
	if s == "" {
		return model.Exchange{}
	}
	var d exSummary
	_ = json.Unmarshal([]byte(s), &d)
	return model.Exchange{
		Req:  model.Request{URL: d.URL},
		Resp: model.Response{Status: d.Status, URL: d.URL, Bytes: d.Size},
	}
}

// Audit 读审计记录。
func (d *DB) Audit(limit int) ([]model.AuditRecord, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := d.db.Query(`SELECT ts, actor, action, url, method, hypothesis,
		risk, verdict, rule, detail FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AuditRecord
	for rows.Next() {
		var r model.AuditRecord
		var risk, detail string
		var ts int64
		if err := rows.Scan(&ts, &r.Actor, &r.Action, &r.URL, &r.Method,
			&r.Hypothesis, &risk, &r.Verdict, &r.Rule, &detail); err != nil {
			return nil, err
		}
		r.TS = time.Unix(ts, 0)
		r.Risk = model.RiskLevel(risk)
		_ = json.Unmarshal([]byte(detail), &r.Detail)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Negatives 返回聚类加权用的负样本计数。
func (d *DB) Negatives() (map[string]int, error) {
	rows, err := d.db.Query(`SELECT cluster_id || '|' || vuln_class, COUNT(*)
		FROM negative_sample GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// Stats 存储统计，进报告。
type Stats struct {
	Workspace  string `json:"workspace"`
	Exchanges  int    `json:"exchanges"`
	Probes     int    `json:"probes"`
	Clusters   int    `json:"clusters"`
	Hypotheses int    `json:"hypotheses"`
	Verdicts   int    `json:"verdicts"`
	Findings   int    `json:"findings"`
	Audit      int    `json:"audit"`
	Sessions   int    `json:"sessions"`
	Writes     int    `json:"writes"`
	DBBytes    int64  `json:"db_bytes"`
}

// Stats 采集统计。
func (d *DB) Stats() Stats {
	q := func(sqlText string, args ...any) int {
		var n int
		_ = d.db.QueryRow(sqlText, args...).Scan(&n)
		return n
	}
	var size int64
	if fi, err := os.Stat(filepath.Join(d.dir, "nutex.db")); err == nil {
		size = fi.Size()
	}
	d.mu.Lock()
	w := d.writes
	d.mu.Unlock()
	return Stats{
		Workspace:  d.dir,
		Exchanges:  q(`SELECT COUNT(*) FROM exchange WHERE phase=?`, PhaseHarvest),
		Probes:     q(`SELECT COUNT(*) FROM exchange WHERE phase=?`, PhaseProbe),
		Clusters:   q(`SELECT COUNT(*) FROM cluster`),
		Hypotheses: q(`SELECT COUNT(*) FROM hypothesis`),
		Verdicts:   q(`SELECT COUNT(*) FROM verdict`),
		Findings:   q(`SELECT COUNT(*) FROM finding`),
		Audit:      q(`SELECT COUNT(*) FROM audit`),
		Sessions:   q(`SELECT COUNT(*) FROM session`),
		Writes:     w,
		DBBytes:    size,
	}
}

// exSummary 证据摘要（完整报文已在 exchange 表，这里只留可定位的索引）。
type exSummary struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Size   int    `json:"size"`
	Hash   string `json:"hash"`
}

func exSummaryOf(ex model.Exchange) exSummary {
	return exSummary{URL: ex.Req.URL, Status: ex.Resp.Status, Size: ex.Size(), Hash: ex.Digest()}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
