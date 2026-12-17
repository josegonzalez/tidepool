package clock

import (
	"testing"
	"time"
)

// These tests exercise the thin wrappers around the time package with
// very short real durations; code under test uses Fake instead.

func TestRealNowSinceUntil(t *testing.T) {
	t.Parallel()
	c := New()
	before := time.Now()
	now := c.Now()
	if now.Before(before) {
		t.Fatalf("Now = %v, before %v", now, before)
	}
	if c.Since(before) < 0 {
		t.Fatal("Since is negative")
	}
	if c.Until(now.Add(time.Hour)) <= 0 {
		t.Fatal("Until an hour from now is not positive")
	}
}

func TestRealAfter(t *testing.T) {
	t.Parallel()
	<-New().After(time.Millisecond)
}

func TestRealTimer(t *testing.T) {
	t.Parallel()
	c := New()
	timer := c.NewTimer(time.Hour)
	if !timer.Reset(time.Millisecond) {
		t.Fatal("Reset on an active timer returned false")
	}
	<-timer.C()
	if timer.Stop() {
		t.Fatal("Stop on a fired timer returned true")
	}
}

func TestRealAfterFunc(t *testing.T) {
	t.Parallel()
	done := make(chan struct{})
	timer := New().AfterFunc(time.Millisecond, func() { close(done) })
	if timer.C() != nil {
		t.Fatal("AfterFunc timer has a channel")
	}
	<-done
}

func TestRealTicker(t *testing.T) {
	t.Parallel()
	ticker := New().NewTicker(time.Hour)
	ticker.Reset(time.Millisecond)
	<-ticker.C()
	ticker.Stop()
}
