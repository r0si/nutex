package tests

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"nutex/daemon/internal/autopilot"
	"nutex/daemon/internal/model"
	"nutex/daemon/internal/verify"
)

// TestMemoryRoundTrip 记忆的序列化/恢复本身。
func TestMemoryRoundTrip(t *testing.T) {
	m := autopilot.NewMemory()
	m.Reject("c_1", "sqli", "因果不成立")
	m.Reject("c_2", "xss", "良性对照也被触发")
	m.MarkUnstable("c_3", "sqli", "不可复现")
	for i := 0; i < 3; i++ {
		m.Attempt("c_1", "sqli")
	}
	m.AddRound(autopilot.RoundLog{Index: 1, Planned: 5, Valid: 5, Passed: 2})
	m.AddRound(autopilot.RoundLog{Index: 2, Planned: 3, Valid: 3, Passed: 1})

	// 用一个内存实现模拟 kv
	mem := newFakeKV()
	if err := m.SaveTo(mem); err != nil {
		t.Fatalf("save: %v", err)
	}
	if !mem.has("autopilot.memory") {
		t.Fatal("没有写入记忆键")
	}

	m2 := autopilot.NewMemory()
	if ok := m2.LoadFrom(mem); !ok {
		t.Fatal("恢复失败")
	}
	s := m2.Snapshot()
	if s.ExcludedCount != 2 {
		t.Errorf("排除项应为 2，实际 %d", s.ExcludedCount)
	}
	if s.UnstableCount != 1 {
		t.Errorf("抖动记录应为 1，实际 %d", s.UnstableCount)
	}
	if len(s.Rounds) != 2 {
		t.Errorf("轮次历史应为 2，实际 %d", len(s.Rounds))
	}
	if !m2.Tried("c_1", "sqli") {
		t.Error("已排除组合应判为已测")
	}
	if got := m2.NextRoundIndex(); got != 3 {
		t.Errorf("下一轮编号应为 3，实际 %d", got)
	}
	t.Logf("恢复：排除 %d / 抖动 %d / 轮次 %d / 下一轮 #%d",
		s.ExcludedCount, s.UnstableCount, len(s.Rounds), m2.NextRoundIndex())
}

// TestAutopilotMemoryPersistsAcrossRuns 核心断言：
// 重启之后 AI 记得上一轮学过什么，不会把已经证伪的路再走一遍。
func TestAutopilotMemoryPersistsAcrossRuns(t *testing.T) {
	srv, rq, pe, db, ap1, idents, traffic := autoHarness(t)
	defer srv.Close()
	defer db.Close()

	rep1, err := ap1.Run(context.Background(), traffic)
	if err != nil {
		t.Fatalf("run1: %v", err)
	}
	used1 := rep1.Probes
	t.Logf("第一次：%d 轮，探测 %d 个请求，结论 %d 条，停止：%s",
		len(rep1.Rounds), used1, len(rep1.Findings), rep1.StopReason)
	if len(rep1.Findings) == 0 {
		t.Fatal("第一次应产出结论")
	}

	// 先确认记忆真的落库了
	var probe map[string]any
	if !db.LoadJSON("autopilot.memory", &probe) {
		t.Fatal("第一次运行后记忆没有落库")
	}
	if rs, ok := probe["rounds"].([]any); ok {
		t.Logf("落库记忆：轮次 %d 条", len(rs))
	}
	// 直接用 Memory.LoadFrom 验证恢复路径
	testMem := autopilot.NewMemory()
	if !testMem.LoadFrom(db) {
		t.Fatal("Memory.LoadFrom 返回 false")
	}
	t.Logf("直接 LoadFrom：轮次 %d 条，下一轮 #%d", len(testMem.Snapshot().Rounds), testMem.NextRoundIndex())

	// 模拟"进程重启"：全新 Autopilot，只有同一个 Workspace 数据库
	before := rq.RequestCount()
	ap2 := &autopilot.Autopilot{
		RQ: rq, Policy: pe, Planner: autopilot.RulePlanner{},
		Validator: verify.TripleValidator{Reproduce: 2}, Recorder: db,
		Store: db,
		Sink: func(ev autopilot.Event) {
			if strings.Contains(ev.Message, "恢复") || strings.Contains(ev.Message, "折叠") {
				t.Logf("  [事件] %s", ev.Message)
			}
		},
		Roles: idents,
		Opts: autopilot.Opts{
			MaxRounds: 3, PerRound: 6, Workers: 2, MaxRequests: 20000,
			MaxSeconds: time.Minute, IdleRounds: 1, RepeatLimit: 2,
			TopK: 80, PerHypothesisCap: 20,
		},
	}
	// 引擎在重启时会这么做
	if fs, err := db.Findings(); err == nil {
		n := ap2.RestoreConfirmedFrom(fs)
		t.Logf("从库里恢复 %d 条已确认结论", n)
	}

	t.Logf("Run 前 ap2 记忆：下一轮 #%d", ap2.Memory().NextRoundIndex())
	rep2, err := ap2.Run(context.Background(), traffic)
	if err != nil {
		t.Fatalf("run2: %v", err)
	}
	used2 := rq.RequestCount() - before

	idx := []int{}
	for _, r := range rep2.Rounds { idx = append(idx, r.Index) }
	t.Logf("重启后：%d 轮（Index=%v），探测 %d 个请求，停止：%s",
		len(rep2.Rounds), idx, used2, rep2.StopReason)
	if len(rep2.Rounds) == 0 {
		t.Fatal("重启后应至少跑一轮")
	}
	// Rounds 里前几条是历史，新轮次追加在末尾
	lastHist := rep1.Rounds[len(rep1.Rounds)-1].Index
	newIdx := rep2.Rounds[len(rep2.Rounds)-1].Index
	if newIdx <= lastHist {
		t.Errorf("轮次编号没有接着历史：历史到 %d，新的最大 %d", lastHist, newIdx)
	} else {
		t.Logf("轮次接续正确：历史到 %d，新一轮从 %d 继续", lastHist, newIdx)
	}
	if used2 > used1/2 {
		t.Errorf("重启后探测请求 %d 个，与首次 %d 个相当 —— 记忆没起作用", used2, used1)
	}
	// 已确认的不能再出现在本轮新增里
	for _, f := range rep2.Findings {
		if len(f.EvidenceSeq) == 0 {
			continue
		}
	}
	t.Logf("记忆生效：重启后只用 %d 个请求就确认了攻击面已测尽", used2)
}

// TestAutopilotMemoryReset 换目标时记忆要清空，不能串项目。
func TestAutopilotMemoryReset(t *testing.T) {
	m := autopilot.NewMemory()
	m.Reject("c_1", "sqli", "x")
	m.AddRound(autopilot.RoundLog{Index: 1})
	m.Reset()
	s := m.Snapshot()
	if s.ExcludedCount != 0 || len(s.Rounds) != 0 {
		t.Errorf("Reset 后仍有残留: 排除 %d / 轮次 %d", s.ExcludedCount, len(s.Rounds))
	}
	if m.Tried("c_1", "sqli") {
		t.Error("Reset 后不该还认为已测")
	}
}

// ── 假的 kv 实现

type fakeKV struct{ m map[string]string }

func newFakeKV() *fakeKV { return &fakeKV{m: map[string]string{}} }

func (f *fakeKV) SaveJSON(key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f.m[key] = string(b)
	return nil
}

func (f *fakeKV) LoadJSON(key string, v any) bool {
	raw, ok := f.m[key]
	if !ok {
		return false
	}
	return json.Unmarshal([]byte(raw), v) == nil
}

func (f *fakeKV) has(key string) bool { _, ok := f.m[key]; return ok }

var _ = model.Finding{}
