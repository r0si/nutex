package engine

import (
	"fmt"
	"testing"

	"nutex/daemon/internal/orchestrator"
)

func TestEventsSinceOver500(t *testing.T) {
	eng, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 连续发出 520 条事件，超过 500 条环形上限
	for i := 1; i <= 520; i++ {
		eng.emit(orchestrator.Event{Kind: "info", Message: fmt.Sprintf("ev-%d", i)})
	}

	evs, cursor := eng.EventsSince(0)
	if len(evs) != 500 || cursor != 520 {
		t.Fatalf("want 500 buffered events and cursor=520, got len=%d cursor=%d", len(evs), cursor)
	}
	if evs[0].Message != "ev-21" || evs[len(evs)-1].Message != "ev-520" {
		t.Fatalf("unexpected window: first=%s last=%s", evs[0].Message, evs[len(evs)-1].Message)
	}

	// 再发 5 条，游标应精准返回这 5 条，不会像旧版那样永远返回空
	for i := 521; i <= 525; i++ {
		eng.emit(orchestrator.Event{Kind: "info", Message: fmt.Sprintf("ev-%d", i)})
	}
	delta, next := eng.EventsSince(cursor)
	if len(delta) != 5 || next != 525 {
		t.Fatalf("want 5 new events and cursor=525, got len=%d cursor=%d", len(delta), next)
	}
	if delta[0].Message != "ev-521" || delta[4].Message != "ev-525" {
		t.Fatalf("unexpected delta: first=%s last=%s", delta[0].Message, delta[4].Message)
	}
}
