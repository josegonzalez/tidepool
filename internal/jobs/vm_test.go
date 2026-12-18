package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestActiveForVM(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	ctx := context.Background()
	started, release := make(chan struct{}), make(chan struct{})
	// The handler ignores its cancel until released, as a provider call
	// that can't be interrupted would.
	h.q.Register("slow", func(context.Context, Job) error {
		close(started)
		<-release
		return nil
	})
	ids := func() []string {
		t.Helper()
		active, err := h.q.ActiveForVM(ctx, "vm1")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, j := range active {
			out = append(out, j.Kind)
		}
		return out
	}
	slow := h.enqueue("slow", nil, ForVM("vm1"))
	h.run()
	<-started
	pending := h.enqueue("later", nil, ForVM("vm1"))
	h.enqueue("other", nil, ForVM("vm2"))
	if got := fmt.Sprint(ids()); got != "[slow later]" {
		t.Errorf("active = %s", got)
	}
	if err := h.q.Cancel(ctx, pending.ID); err != nil {
		t.Fatal(err)
	}
	if err := h.q.Cancel(ctx, slow.ID); err != nil {
		t.Fatal(err)
	}
	// Cancelled, but its handler hasn't returned.
	if got := fmt.Sprint(ids()); got != "[slow]" {
		t.Errorf("active after the cancels = %s", got)
	}
	close(release)
	h.waitFor(0, 0)
	if got := ids(); len(got) != 0 {
		t.Errorf("active once it returned = %v", got)
	}

	if _, err := h.st.DB().Exec(`DROP TABLE jobs`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.q.ActiveForVM(ctx, "vm1"); err == nil {
		t.Error("listed without a jobs table")
	}
}

func TestIsPermanent(t *testing.T) {
	t.Parallel()
	if !IsPermanent(fmt.Errorf("wrapped: %w", Permanent(errors.New("x")))) || IsPermanent(errors.New("x")) || IsPermanent(Safe(errors.New("x"))) {
		t.Error("IsPermanent is wrong")
	}
}

func TestIsTimeout(t *testing.T) {
	t.Parallel()
	if !IsTimeout(Safe(fmt.Errorf("%w after 1m", errAttemptTimeout))) || IsTimeout(errShutdown) || IsTimeout(errCancelled) {
		t.Error("IsTimeout is wrong")
	}
}

func TestDedupePendingForVM(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	first := h.enqueue("slow", nil, ForVM("vm1"), DedupePendingForVM())
	again := h.enqueue("slow", nil, ForVM("vm1"), DedupePendingForVM())
	if again.ID != first.ID {
		t.Error("a pending job wasn't deduplicated")
	}
	// Once the first runs, another is added, and a third is folded into it.
	if _, err := h.st.DB().Exec(`UPDATE jobs SET state = 'running' WHERE id = ?`, first.ID); err != nil {
		t.Fatal(err)
	}
	second := h.enqueue("slow", nil, ForVM("vm1"), DedupePendingForVM())
	third := h.enqueue("slow", nil, ForVM("vm1"), DedupePendingForVM())
	if second.ID == first.ID || third.ID != second.ID {
		t.Errorf("first %s, second %s, third %s", first.ID, second.ID, third.ID)
	}
	if other := h.enqueue("slow", nil, ForVM("vm2"), DedupePendingForVM()); other.ID == second.ID {
		t.Error("another server's job was deduplicated")
	}
	if _, err := h.st.DB().Exec(`ALTER TABLE jobs RENAME COLUMN vm_id TO server_id`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.q.Enqueue(context.Background(), "slow", nil, ForVM("vm1"), DedupePendingForVM()); err == nil {
		t.Error("enqueued without a vm_id column")
	}
}
