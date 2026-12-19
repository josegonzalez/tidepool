package jobs

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestHold(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{Workers: 1})
	var held atomic.Bool
	held.Store(true)
	calls := make(chan Job, 10)
	h.q.Register("k", func(_ context.Context, j Job) error {
		calls <- j
		if held.Load() {
			return Hold("Cloud")
		}
		return nil
	})
	first := h.enqueue("k", "first", MaxAttempts(1))
	h.clock.Advance(time.Second)
	second := h.enqueue("k", "second", MaxAttempts(1))
	h.run()
	recv(t, calls)
	recv(t, calls)
	h.waitFor(0, HoldRecheck)
	for _, id := range []string{first.ID, second.ID} {
		got := h.get(id)
		if got.State != StatePending || got.Attempts != 0 || got.HeldBy != "cloud" ||
			got.Error != "" || got.RunAt.Before(epoch.Add(HoldRecheck)) {
			t.Fatalf("held job = %+v", got)
		}
	}
	list, err := h.q.Held(t.Context(), "CLOUD")
	if err != nil || len(list) != 2 || list[0].ID != first.ID {
		t.Fatalf("Held = %+v, %v", list, err)
	}
	// Rechecking after HoldRecheck holds them again, without using up
	// their one attempt.
	h.clock.Advance(HoldRecheck)
	recv(t, calls)
	recv(t, calls)
	h.waitFor(0, HoldRecheck)
	if got := h.get(first.ID); got.State != StatePending || got.Attempts != 0 {
		t.Fatalf("held job after a recheck = %+v", got)
	}
	// Release runs them at once, in the order they were made.
	held.Store(false)
	if n, err := h.q.Release(t.Context(), "cloud"); err != nil || n != 2 {
		t.Fatalf("Release = %d, %v", n, err)
	}
	if c := recv(t, calls); c.ID != first.ID || c.Attempts != 1 || c.HeldBy != "" {
		t.Errorf("first released = %+v", c)
	}
	if c := recv(t, calls); c.ID != second.ID {
		t.Errorf("second released = %+v", c)
	}
	h.waitFor(0, testPoll)
	if got := h.get(first.ID); got.State != StateSucceeded || got.HeldBy != "" {
		t.Errorf("released job = %+v", got)
	}
	if n, err := h.q.Release(t.Context(), "cloud"); err != nil || n != 0 {
		t.Errorf("Release of nothing = %d, %v", n, err)
	}
	if ok, err := h.q.Wake(t.Context(), first.ID); ok || err != nil {
		t.Errorf("Wake of a finished job = %v, %v", ok, err)
	}
	later := h.enqueue("k", "later", RunAt(h.clock.Now().Add(time.Hour)))
	if ok, err := h.q.Wake(t.Context(), later.ID); !ok || err != nil {
		t.Errorf("Wake = %v, %v", ok, err)
	}
	if c := recv(t, calls); c.ID != later.ID {
		t.Errorf("woken = %+v", c)
	}
	if _, ok := IsHold(errBoom); ok {
		t.Error("IsHold(boom)")
	}
}
