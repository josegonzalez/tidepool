package audit

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRelated(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	ctx := context.Background()
	vm := Target{Type: "vm", ID: "vm-1", Name: "brave-otter"}
	sys := &Actor{Kind: KindSystem, Name: "system"}
	add := func(action string, target Target, details map[string]any) {
		h.record(t, ctx, Entry{Actor: sys, Action: action, Target: target, Details: details})
		h.clock.Advance(time.Second)
	}
	add("session.start", vm, map[string]any{"recording_id": "r0"})
	since := h.clock.Now()
	add("session.start", vm, map[string]any{"recording_id": "r1"})
	add("session.join", vm, map[string]any{"session": "s1"})
	add("session.join", vm, map[string]any{"session": "s2"})
	add("session.start", Target{Type: "vm", ID: "vm-2"}, map[string]any{"recording_id": "r1"})
	add("session.end", vm, map[string]any{"recording_id": "r1"})
	q := RelatedQuery{Target: vm, Since: since, Details: map[string]string{"recording_id": "r1", "session": "s1"}, Limit: 10}
	read := func(q RelatedQuery) ([]string, int64, bool, error) {
		var got []string
		last, more, err := h.rec.Related(ctx, q, func(ev Event) error {
			got = append(got, ev.Action)
			return nil
		})
		return got, last, more, err
	}
	got, last, more, err := read(q)
	if err != nil || more || strings.Join(got, ",") != "session.start,session.join,session.end" {
		t.Fatalf("Related = %v, %v, %v", got, more, err)
	}
	q.Limit = 2
	if got, _, more, err := read(q); err != nil || !more || len(got) != 2 {
		t.Errorf("Related with a limit = %v, %v, %v", got, more, err)
	}
	q.Limit = 10
	// Only some actions, and only up to an entry.
	q.Actions = []string{"session.start", "session.end"}
	if got, _, _, _ := read(q); strings.Join(got, ",") != "session.start,session.end" {
		t.Errorf("Related of some actions = %v", got)
	}
	add("session.end", vm, map[string]any{"recording_id": "r1"})
	q.Through = last
	if got, _, _, _ := read(q); len(got) != 2 {
		t.Errorf("Related through %d = %v", last, got)
	}
	// Without keys, everything on the target since.
	if got, _, _, _ := read(RelatedQuery{Target: vm, Since: since, Limit: 10}); len(got) != 5 {
		t.Errorf("Related without keys = %v", got)
	}
	broken := errors.New("broken")
	if _, _, err := h.rec.Related(ctx, q, func(Event) error { return broken }); !errors.Is(err, broken) {
		t.Errorf("Related with a failing callback = %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := h.rec.Related(cctx, q, func(Event) error { return nil }); err == nil {
		t.Error("Related with a cancelled context succeeded")
	}
}

// TestRelatedBatches reads more entries than a batch holds.
func TestRelatedBatches(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	ctx := context.Background()
	vm := Target{Type: "vm", ID: "vm-1"}
	sys := &Actor{Kind: KindSystem, Name: "system"}
	for range relatedBatch + 10 {
		h.record(t, ctx, Entry{Actor: sys, Action: "session.join", Target: vm, Details: map[string]any{"session": "s1"}})
	}
	for limit, want := range map[int]bool{relatedBatch + 10: false, relatedBatch + 5: true, relatedBatch: true} {
		n := 0
		_, more, err := h.rec.Related(ctx, RelatedQuery{Target: vm, Details: map[string]string{"session": "s1"}, Limit: limit},
			func(Event) error { n++; return nil })
		if err != nil || more != want || n != min(limit, relatedBatch+10) {
			t.Errorf("limit %d: %d entries, more %v, %v", limit, n, more, err)
		}
	}
}
