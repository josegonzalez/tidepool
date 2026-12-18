package tunnel

import (
	"encoding/json"
	"testing"
	"time"
)

func TestBucket(t *testing.T) {
	t.Parallel()
	now := time.Unix(0, 0)
	b := &bucket{burst: 2, every: time.Second, now: func() time.Time { return now }}
	if got := takes(b, 3); got != "yyn" {
		t.Fatalf("the burst isn't 2: %s", got)
	}
	now = now.Add(time.Second)
	if got := takes(b, 2); got != "yn" {
		t.Errorf("a second didn't give one token: %s", got)
	}
	now = now.Add(time.Hour)
	if got := takes(b, 3); got != "yyn" {
		t.Errorf("tokens grew past the burst: %s", got)
	}
}

// takes takes n tokens, y for each it got and n for each it didn't.
func takes(b *bucket, n int) string {
	out := ""
	for range n {
		if b.take() {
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
