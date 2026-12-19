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
	e.degrade()
	e.clock.Advance(2 * time.Hour)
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
	// Once the pause ends, the action runs.
	e.clock.Advance(time.Hour + time.Minute)
	e.beat(v.ID, vms.Heartbeat{})
	if ran, _, err := e.svc.CheckTimers(e.t.Context()); err != nil || ran != 1 {
		t.Fatalf("timers after the pause = %d, %v", ran, err)
	}
}
