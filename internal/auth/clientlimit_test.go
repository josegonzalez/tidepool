package auth

import (
	"testing"
	"time"
)

func TestClientKey(t *testing.T) {
	t.Parallel()
	for ip, want := range map[string]string{
		"192.0.2.1":          "192.0.2.1",
		"2001:db8:1:2:3::4":  "2001:db8:1:2::/64",
		"not an address":     "not an address",
		"2001:db8:1:2::ffff": "2001:db8:1:2::/64",
		"::ffff:192.0.2.1":   "192.0.2.1",
	} {
		if got := ClientKey(ip); got != want {
			t.Errorf("ClientKey(%q) = %q, want %q", ip, got, want)
		}
	}
}

func TestClientLimiter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := NewClientLimiter()
	for i := range pairMaxFailures {
		if w := c.Wait("a", now); w != 0 {
			t.Fatalf("attempt %d waits %v", i, w)
		}
		c.Fail("a", now)
	}
	if w := c.Wait("a", now); w != pairFirstBlock {
		t.Errorf("after %d failures, wait = %v", pairMaxFailures, w)
	}
	if w := c.Wait("b", now); w != 0 {
		t.Errorf("another client waits %v", w)
	}
	c.Fail("b", now)
	c.Success("b")
	if n := len(c.l.pair.m); n != 1 {
		t.Errorf("entries after success = %d", n)
	}

	// Full of blocked clients: a new one doesn't wait, and takes the
	// place of the one closest to unblocking.
	full := newClientLimiter(2)
	for range pairMaxFailures {
		full.Fail("a", now)
	}
	for range pairMaxFailures {
		full.Fail("b", now.Add(time.Second))
	}
	if w := full.Wait("c", now); w != 0 {
		t.Errorf("a new client of a full limiter waits %v", w)
	}
	full.Fail("c", now)
	if w := full.Wait("a", now); w != 0 {
		t.Errorf("the client closest to unblocking still waits %v", w)
	}
	if w := full.Wait("b", now); w == 0 {
		t.Error("the other blocked client was dropped")
	}
}
