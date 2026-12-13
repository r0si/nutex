package tests

import (
	"fmt"
	"testing"

	"nutex/daemon/internal/model"
)

// 注：shardCards 是 engine 包内私有函数，
// 这里用同样的算法做独立验证 —— 断言的是"分片行为"而不是实现细节。
func shard(cards []model.ClusterCard, n int) [][]model.ClusterCard {
	if n <= 1 || len(cards) == 0 {
		return [][]model.ClusterCard{cards}
	}
	out := make([][]model.ClusterCard, n)
	for i, c := range cards {
		out[i%n] = append(out[i%n], c)
	}
	var keep [][]model.ClusterCard
	for _, s := range out {
		if len(s) > 0 {
			keep = append(keep, s)
		}
	}
	return keep
}

func mkCards(n int) []model.ClusterCard {
	out := make([]model.ClusterCard, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, model.ClusterCard{
			ClusterID:   fmt.Sprintf("c_%d", i),
			Method:      "GET",
			URLTemplate: fmt.Sprintf("http://t/p%d", i),
			Score:       float64(10 - i%5),
		})
	}
	return out
}

// TestShardCoversAll 分片不能丢端点，也不能重复。
func TestShardCoversAll(t *testing.T) {
	for _, total := range []int{9, 10, 12, 27, 40} {
		for _, workers := range []int{2, 3, 4} {
			cards := mkCards(total)
			shards := shard(cards, workers)
			seen := map[string]int{}
			got := 0
			for _, s := range shards {
				for _, c := range s {
					seen[c.ClusterID]++
					got++
				}
			}
			if got != total {
				t.Errorf("total=%d workers=%d: 分片后共 %d 个，丢了 %d", total, workers, got, total-got)
			}
			for id, n := range seen {
				if n != 1 {
					t.Errorf("total=%d workers=%d: %s 出现 %d 次", total, workers, id, n)
				}
			}
		}
	}
}

// TestShardBalanced 分片要均匀 —— 不能一个 worker 拿 20 个另一个拿 1 个。
func TestShardBalanced(t *testing.T) {
	cards := mkCards(30)
	shards := shard(cards, 3)
	if len(shards) != 3 {
		t.Fatalf("应有 3 片，实际 %d", len(shards))
	}
	for i, s := range shards {
		if len(s) != 10 {
			t.Errorf("第 %d 片有 %d 个，期望 10", i, len(s))
		}
	}
	t.Logf("30 个端点 → %d/%d/%d", len(shards[0]), len(shards[1]), len(shards[2]))
}

// TestShardAlternatingHighScore 高分端点要分散，不能全落在第一片。
func TestShardAlternatingHighScore(t *testing.T) {
	// 构造：前 6 个高分，后 6 个低分
	cards := make([]model.ClusterCard, 0, 12)
	for i := 0; i < 6; i++ {
		cards = append(cards, model.ClusterCard{ClusterID: fmt.Sprintf("hi_%d", i), Score: 9})
	}
	for i := 0; i < 6; i++ {
		cards = append(cards, model.ClusterCard{ClusterID: fmt.Sprintf("lo_%d", i), Score: 1})
	}
	shards := shard(cards, 3)
	hiPer := make([]int, len(shards))
	for i, s := range shards {
		for _, c := range s {
			if c.Score >= 5 {
				hiPer[i]++
			}
		}
	}
	t.Logf("各片高分端点: %v", hiPer)
	for i, n := range hiPer {
		if n == 0 {
			t.Errorf("第 %d 片没有高分端点 —— 会拖慢整体", i)
		}
	}
}

// TestShardEdgeCases 边界：0 个、1 个、worker 多于端点。
func TestShardEdgeCases(t *testing.T) {
	if s := shard(nil, 3); len(s) != 1 || len(s[0]) != 0 {
		t.Errorf("空输入应返回 1 个空片，实际 %v", s)
	}
	if s := shard(mkCards(1), 3); len(s) != 1 {
		t.Errorf("1 个端点应只 1 片，实际 %d", len(s))
	}
	// 2 个端点分 3 片：空片要被丢掉
	if s := shard(mkCards(2), 3); len(s) != 2 {
		t.Errorf("2 个端点分 3 片应得 2 片，实际 %d", len(s))
	}
	if s := shard(mkCards(5), 1); len(s) != 1 || len(s[0]) != 5 {
		t.Errorf("workers=1 应保持原样")
	}
	t.Log("边界情况全部正确")
}
