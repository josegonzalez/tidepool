package commands

import (
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

func TestHealthText(t *testing.T) {
	t.Parallel()
	if got := healthWord(gen.Host{}); got != "" {
		t.Errorf("health of a deregistered host = %q", got)
	}
	at, why := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC), "no route"
	for want, h := range map[string]gen.HostHealth{
		"unknown":                                {State: gen.HostHealthStateUnknown},
		"key changed since 2026-12-26T10:00:00Z": {State: gen.HostHealthStateKeyChanged, ChangedAt: &at},
		"unreachable since 2026-12-26T10:00:00Z: no route": {State: gen.HostHealthStateUnreachable, ChangedAt: &at, Error: &why},
	} {
		if got := healthText(gen.Host{Health: &h}); got != want {
			t.Errorf("health = %q, want %q", got, want)
		}
	}
}
