package commands

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// TestDirectRefresherRetries tries a failed list of a user's servers
// again after 1, 2 and 4 seconds, then logs it.
func TestDirectRefresherRetries(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	logs := &logtest.Buffer{}
	var tries atomic.Int32
	done := make(chan struct{}, 2)
	okAt := int32(3)
	list := func(context.Context, vms.Filter) ([]vms.VM, error) {
		n := tries.Add(1)
		if n == okAt {
			done <- struct{}{}
			return []vms.VM{{ID: "vm-1"}}, nil
		}
		if n == 4+okAt {
			done <- struct{}{}
		}
		return nil, errors.New("down")
	}
	refresh := directRefresherOf(t.Context(), list, tunnel.NewTunnelHub(tunnel.RegistryOptions{}), clk, slog.New(slog.NewJSONHandler(logs, nil)))
	refresh("u1")
	for _, wait := range []time.Duration{time.Second, 2 * time.Second} {
		if err := clk.BlockUntil(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		clk.Advance(wait)
	}
	<-done
	// Every try fails.
	refresh("u1")
	for _, wait := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		if err := clk.BlockUntil(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		clk.Advance(wait)
	}
	<-done
	if err := logs.WaitFor(t.Context(), "listing a user's servers"); err != nil {
		t.Fatal(err)
	}
	// A server stopping ends the retries.
	ctx, cancel := context.WithCancel(t.Context())
	stopped := directRefresherOf(ctx, func(context.Context, vms.Filter) ([]vms.VM, error) { return nil, errors.New("down") },
		nil, clk, slog.New(slog.DiscardHandler))
	stopped("u1")
	if err := clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	cancel()
}
