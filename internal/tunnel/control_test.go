package tunnel

import (
	"encoding/json"
	"testing"
	"time"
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

func TestMessagesWithinTheirLimitPass(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	tn := e.waitTunnel(t, "vm1")
	if err := c.Send("small", json.RawMessage(`"012345"`)); err != nil {
		t.Fatal(err)
	}
	if err := c.Send("note", json.RawMessage(`1`)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-e.messages:
	case <-time.After(5 * time.Second):
		t.Fatal("no message")
	}
	select {
	case <-tn.Done():
		t.Fatal("the tunnel closed")
	default:
	}
}
