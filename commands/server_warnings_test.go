package commands

import (
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// fakeNotifier keeps the notices it was asked to write.
type fakeNotifier struct {
	mu  sync.Mutex
	got []string
}

func (f *fakeNotifier) Notify(vmID, msg string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, vmID+": "+msg)
	return 1
}

// TestWarningNotifier: a warning is written into the gateway's sessions
// of the server, and an agent without a tunnel is skipped.
func TestWarningNotifier(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	gw := &fakeNotifier{}
	hub := tunnel.NewTunnelHub(tunnel.RegistryOptions{Clock: clk})
	notify := warningNotifier(gw, hub, clk, slog.New(slog.DiscardHandler))
	notify(t.Context(), vms.VM{ID: "vm1", Name: "brave-otter"},
		vms.Warning{Reason: vms.ReasonIdle, Action: vms.ActionStop, At: clk.Now().Add(15 * time.Minute)})
	if len(gw.got) != 1 || gw.got[0] != "vm1: brave-otter stops for being idle in 15 minutes" {
		t.Errorf("notices = %q", gw.got)
	}
}

// TestAgentUnmounter: an agent without a tunnel isn't connected.
func TestAgentUnmounter(t *testing.T) {
	t.Parallel()
	hub := tunnel.NewTunnelHub(tunnel.RegistryOptions{Clock: clock.NewFake(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))})
	if _, err := agentUnmounter(hub)(t.Context(), "vm1", vms.UnmountRequest{Home: &vms.NetworkHomePlan{Home: "/home/ada"}}); !errors.Is(err, vms.ErrNoAgent) {
		t.Errorf("unmount = %v", err)
	}
}
