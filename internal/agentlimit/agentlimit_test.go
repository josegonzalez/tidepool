package agentlimit

import (
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/pki"
)

func TestBucket(t *testing.T) {
	t.Parallel()
	now := time.Unix(0, 0)
	b := &bucket{burst: 2, every: time.Second}
	if got := takes(b, now, 3); got != "yyn" {
		t.Fatalf("the burst isn't 2: %s", got)
	}
	if w := b.wait(now); w != time.Second {
		t.Errorf("wait = %s", w)
	}
	now = now.Add(time.Second)
	if got := takes(b, now, 2); got != "yn" {
		t.Errorf("a second didn't give one token: %s", got)
	}
	// A clock that went back gives nothing and takes nothing.
	if got := takes(b, now.Add(-time.Minute), 1); got != "n" {
		t.Errorf("a clock gone back gave a token: %s", got)
	}
	now = now.Add(time.Hour)
	if w := b.wait(now); w != 0 {
		t.Errorf("wait with tokens = %s", w)
	}
	if got := takes(b, now, 3); got != "yyn" {
		t.Errorf("tokens grew past the burst: %s", got)
	}
	// A wait is rounded up to a second.
	b = &bucket{burst: 1, every: 10 * time.Second}
	b.take(now)
	if w := b.wait(now.Add(2500 * time.Millisecond)); w != 8*time.Second {
		t.Errorf("wait = %s", w)
	}
}

// takes takes n tokens at now, y for each it got and n for each it
// didn't.
func takes(b *bucket, now time.Time, n int) string {
	out := ""
	for range n {
		if b.take(now) {
			out += "y"
		} else {
			out += "n"
		}
	}
	return out
}

// TestLimitsBounded fills a limit past its agents: the one closest to
// refilled makes room, and agents whose budget has refilled are dropped
// as idle.
func TestLimitsBounded(t *testing.T) {
	t.Parallel()
	now := time.Unix(0, 0)
	l := New(1, time.Second, 3)
	vm := func(id string) pki.Identity { return pki.Identity{Kind: pki.KindVM, ID: id} }
	for i, id := range []string{"a", "b", "c"} {
		l.Take(vm(id), now.Add(time.Duration(i)*100*time.Millisecond))
	}
	now = now.Add(300 * time.Millisecond)
	l.Take(vm("d"), now)
	if l.Len() != 3 {
		t.Fatalf("%d agents held", l.Len())
	}
	if _, ok := l.m[vm("a")]; ok {
		t.Error("the agent closest to refilled wasn't the one dropped")
	}
	// b is still empty and refused; refilled agents, refused or not, are
	// dropped at the next prune.
	if ok, wait := l.Take(vm("b"), now); ok || wait != time.Second {
		t.Errorf("b = %v, %s", ok, wait)
	}
	now = now.Add(PruneTick)
	l.Take(vm("e"), now)
	if l.Len() != 1 {
		t.Errorf("%d agents held after they refilled", l.Len())
	}
	// A full map with refilled agents drops those rather than another.
	l = New(1, time.Second, 2)
	l.Take(vm("a"), now)
	l.Take(vm("b"), now.Add(2*time.Second))
	l.Take(vm("c"), now.Add(2*time.Second))
	if _, ok := l.m[vm("b")]; !ok || l.Len() != 2 {
		t.Errorf("held %v", l.m)
	}
}
