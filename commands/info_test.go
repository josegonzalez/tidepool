package commands

import (
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

func TestEventText(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 18, 1, 2, 3, 0, time.UTC)
	step, status := gen.SetupScript, gen.BootstrapStatusFailed
	got := eventText(gen.VMEvent{At: at, Kind: "step", Step: &step, Status: &status,
		Detail: "the setup script failed\n  2026-12-18T01:02:03Z  state  running\n"})
	want := "  2026-12-18T01:02:03Z  setup_script failed  the setup script failed\n" +
		strings.Repeat(" ", 36) + "|   2026-12-18T01:02:03Z  state  running"
	if got != want {
		t.Errorf("eventText =\n%q\nwant\n%q", got, want)
	}
	if got := eventText(gen.VMEvent{At: at, Kind: "state", Detail: "running"}); got != "  2026-12-18T01:02:03Z  state                running" {
		t.Errorf("eventText = %q", got)
	}
	v := gen.VM{AgentLastSeenAt: &at, LastActivityAt: &at}
	if text := vmText(v); !strings.Contains(text, "Agent seen:   2026-12-18T01:02:03Z (-)") ||
		!strings.Contains(text, "Last active:  2026-12-18T01:02:03Z") {
		t.Errorf("vmText = %q", text)
	}
}
