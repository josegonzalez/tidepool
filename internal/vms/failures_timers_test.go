package vms_test

import (
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// TestDegradedHoldsTimers: a timer action waits while the provider is
// degraded, and is checked again once it recovers, so a pause set
// meanwhile holds it.
func TestDegradedHoldsTimers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	// The idle action's warnings are sent on time (§7.22).
	if got := e.until(59*time.Minute+30*time.Second, v.ID); got != -1 {
		t.Fatalf("an action ran after %s", got)
	}
	e.degrade()
	e.clock.Advance(time.Hour)
	// The agent is seen, so the idle action doesn't wait for the
	// offline grace.
	e.beat(v.ID, vms.Heartbeat{})
	if ran, _, err := e.svc.CheckTimers(e.t.Context()); err != nil || ran != 0 {
		t.Fatalf("timers while degraded = %d, %v", ran, err)
	}
	e.wantState(v.ID, vms.StateRunning)
	e.pause(v.ID, vms.PauseRequest{Duration: time.Hour})
	e.svc.Probe(e.t.Context(), "fake")
	if e.Providers.Health("fake") != providers.HealthHealthy {
		t.Fatal("not recovered")
	}
	if ran, _, err := e.svc.CheckTimers(e.t.Context()); err != nil || ran != 0 {
		t.Fatalf("timers of a paused server after recovery = %d, %v", ran, err)
	}
	e.wantState(v.ID, vms.StateRunning)
	// Once the pause ends, the action runs, its warnings sent before.
	if got := e.until(time.Hour+time.Minute, v.ID); got != time.Hour {
		t.Fatalf("the action ran after %s, want 1h", got)
	}
}
