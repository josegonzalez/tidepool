package oidcapi

import (
	"strconv"
	"testing"
	"time"
)

// TestLimiterPrunes drops agents whose window ended once the limiter
// tracks limiterCap of them, and keeps those still counting.
func TestLimiterPrunes(t *testing.T) {
	t.Parallel()
	l := &limiter{m: map[string]*window{}}
	start := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	for i := range limiterCap - 1 {
		l.take(strconv.Itoa(i), start)
	}
	later := start.Add(RateWindow / 2)
	l.take("recent", later)
	if len(l.m) != limiterCap {
		t.Fatalf("tracking %d", len(l.m))
	}
	// A new agent with the map full prunes the ended windows.
	l.take("new", start.Add(RateWindow))
	if len(l.m) != 2 || l.m["recent"] == nil || l.m["new"] == nil {
		t.Errorf("after pruning, tracking %d", len(l.m))
	}
}
