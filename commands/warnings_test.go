package commands

import (
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// TestWarningCLI: info and list show a server's pending warning (§7.22).
// It sets the environment and swaps stdout, so it isn't parallel.
func TestWarningCLI(t *testing.T) {
	s := newServersAPI(t)
	s.useToken(t, "bob")
	ok(t, "create", "calm-heron", "--template", "go-dev", "--no-wait")
	var id string
	if err := s.Store.DB().QueryRow(`SELECT id FROM vms WHERE name = 'calm-heron'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	_ = s.Drain()
	if err := s.Bootstrap(id); err != nil {
		t.Fatal(err)
	}
	if out := ok(t, "info", "calm-heron"); strings.Contains(out, "Warning:") {
		t.Errorf("info before a warning = %q", out)
	}
	s.Clock.Advance(45 * time.Minute)
	if err := s.Service.Heartbeat(s.Ctx, id, vms.Heartbeat{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Service.CheckTimers(s.Ctx); err != nil {
		t.Fatal(err)
	}
	at := s.Clock.Now().Add(15 * time.Minute).UTC().Format(time.RFC3339)
	if out := ok(t, "info", "calm-heron"); !strings.Contains(out, "Warning:      stops for being idle at "+at+" (warned ") {
		t.Errorf("info = %q", out)
	}
	if out := ok(t, "list"); !strings.Contains(out, "running (stops for being idle at "+at+")") {
		t.Errorf("list = %q", out)
	}
}

func TestWarningText(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	term := gen.VMWarningActionTerminate
	for _, c := range []struct {
		w    gen.VMWarning
		want string
	}{
		{gen.VMWarning{Reason: gen.VMWarningReasonPause, At: at}, "pause ends at 2026-12-23T12:00:00Z"},
		{gen.VMWarning{Reason: gen.VMWarningReasonLifetime, Action: &term, At: at}, "terminates for reaching its lifetime at 2026-12-23T12:00:00Z"},
		{gen.VMWarning{Reason: gen.VMWarningReasonIdle, At: at}, "stops for being idle at 2026-12-23T12:00:00Z"},
	} {
		if got := warningText(c.w); got != c.want {
			t.Errorf("warningText(%+v) = %q, want %q", c.w, got, c.want)
		}
	}
}
