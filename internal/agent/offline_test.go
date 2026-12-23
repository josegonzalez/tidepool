package agent

import (
	"errors"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

const offlineDir = "/var/lib/tidepool-agent"

func newOfflineTest(t *testing.T, managed bool) (*offliner, *agenttest.Machine, *clock.Fake) {
	t.Helper()
	m := agenttest.New(t)
	sys := HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}
	if err := sys.MkdirAll(offlineDir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := clock.NewFake(time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC))
	return newOffliner(sys, offlineDir, c, slog.New(slog.DiscardHandler), func() bool { return managed }), m, c
}

func TestOfflineAction(t *testing.T) {
	t.Parallel()
	o, m, c := newOfflineTest(t, true)
	o.set(&gen.AgentOfflinePlan{GraceSeconds: 3600, Action: gen.AgentOfflinePlanActionStop})
	o.up()
	c.Advance(2 * time.Hour)
	if o.due() {
		t.Fatal("due while the tunnel is open")
	}
	o.down()
	c.Advance(time.Hour - time.Second)
	if o.due() {
		t.Fatal("due before the grace passed")
	}
	c.Advance(time.Second)
	if !o.due() {
		t.Fatal("not due after the grace")
	}
	if o.due() {
		t.Error("due twice")
	}
	o.poweroff(t.Context())
	if ran := m.Ran(); !slices.Contains(ran, "poweroff") {
		t.Errorf("ran %v", ran)
	}
	// A restarted agent still knows the settings.
	again := newOffliner(o.sys, offlineDir, c, o.log, o.isManaged)
	if again.plan.GraceSeconds != 3600 || again.plan.Action != gen.AgentOfflinePlanActionStop {
		t.Errorf("restarted plan = %+v", again.plan)
	}
}

func TestOfflineActionNone(t *testing.T) {
	t.Parallel()
	o, _, c := newOfflineTest(t, false)
	o.set(&gen.AgentOfflinePlan{GraceSeconds: 60, Action: gen.AgentOfflinePlanActionNone})
	c.Advance(time.Hour)
	if o.due() {
		t.Error("none is due")
	}
	o.set(nil)
	if o.due() {
		t.Error("no plan is due")
	}
}

func TestOfflinePoweroffInAContainer(t *testing.T) {
	t.Parallel()
	o, m, _ := newOfflineTest(t, false)
	o.poweroff(t.Context())
	if ran := m.Ran(); !slices.Equal(ran, []string{"kill terminated 1"}) {
		t.Errorf("ran %v", ran)
	}
	// A failed poweroff falls back to the signal; a failed signal is
	// logged.
	o, m, _ = newOfflineTest(t, true)
	m.Fail("poweroff", errors.New("no"), "")
	m.Fail("kill", errors.New("denied"), "")
	o.poweroff(t.Context())
	if ran := m.Ran(); !slices.Equal(ran, []string{"poweroff", "kill terminated 1"}) {
		t.Errorf("ran %v", ran)
	}
}
