package autopilot

import (
	"time"

	"nutex/daemon/internal/model"
)

// memoryKey Workspace 里存放记忆的键。
const memoryKey = "autopilot.memory"

// KVSink 持久化目标。用接口而不是直接依赖 store，
// 这样 autopilot 可以脱离数据库单测。
type KVSink interface {
	SaveJSON(key string, v any) error
	LoadJSON(key string, v any) bool
}

// memoryData 落盘形态。
//
// 只存"推不出来"的部分：
//   - Excluded / Unstable —— 失败原因和抖动记录，库里只有 verdict 文本
//   - Attempts            —— 尝试次数
//   - Rounds              —— 轮次决策日志（谁在哪一轮为什么放弃）
//
// Confirmed 不存 —— finding 表就是它的权威来源，存两份必然对不上。
type memoryData struct {
	Excluded map[string]Exclusion `json:"excluded"`
	Attempts map[string]int       `json:"attempts"`
	Unstable map[string]int       `json:"unstable"`
	Rounds   []RoundLog           `json:"rounds"`
	SavedAt  time.Time            `json:"saved_at"`
}

// SaveTo 写入持久化目标。
func (m *Memory) SaveTo(kv KVSink) error {
	if kv == nil {
		return nil
	}
	m.mu.Lock()
	data := memoryData{
		Excluded: make(map[string]Exclusion, len(m.Excluded)),
		Attempts: make(map[string]int, len(m.Attempts)),
		Unstable: make(map[string]int, len(m.Unstable)),
		Rounds:   append([]RoundLog(nil), m.Rounds...),
		SavedAt:  time.Now(),
	}
	for k, v := range m.Excluded {
		data.Excluded[k] = v
	}
	for k, v := range m.Attempts {
		data.Attempts[k] = v
	}
	for k, v := range m.Unstable {
		data.Unstable[k] = v
	}
	m.mu.Unlock()
	return kv.SaveJSON(memoryKey, data)
}

// LoadFrom 从持久化目标恢复。
//
// 合并策略取"更保守的一方"：已有的内存状态不被覆盖，
// 计数取较大值 —— 宁可少试一次，也不要因为状态回退而重打一遍。
func (m *Memory) LoadFrom(kv KVSink) bool {
	if kv == nil {
		return false
	}
	var data memoryData
	if !kv.LoadJSON(memoryKey, &data) {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range data.Excluded {
		if _, exists := m.Excluded[k]; !exists {
			m.Excluded[k] = v
		}
	}
	for k, v := range data.Attempts {
		if m.Attempts[k] < v {
			m.Attempts[k] = v
		}
	}
	for k, v := range data.Unstable {
		if m.Unstable[k] < v {
			m.Unstable[k] = v
		}
	}
	if len(m.Rounds) == 0 {
		m.Rounds = append([]RoundLog(nil), data.Rounds...)
	}
	return true
}

// RestoreConfirmed 从历史结论恢复"已确认"集合。
//
// 不这么做的话，重启后已确认的簇会被当成"没测过"重新打一遍 ——
// 结论是对的，但白花预算，而且界面上会重复出现同一条。
func (m *Memory) RestoreConfirmed(findings []model.Finding) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, f := range findings {
		k := key(f.ClusterID, f.VulnClass)
		if _, ok := m.Confirmed[k]; !ok {
			m.Confirmed[k] = f
			n++
		}
	}
	return n
}

// NextRoundIndex 跨 session 连续编号：接着历史往下数。
func (m *Memory) NextRoundIndex() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.Rounds) + 1
}

// Reset 清空记忆（换目标时用）。
func (m *Memory) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Confirmed = map[string]model.Finding{}
	m.Excluded = map[string]Exclusion{}
	m.Attempts = map[string]int{}
	m.Unstable = map[string]int{}
	m.Rounds = nil
}
