package tunnel

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// refreshHandler accepts refresh streams, counting them, and refuses the
// rest.
type refreshHandler struct{ got chan Header }

func (h refreshHandler) ServeStream(_ context.Context, hdr Header, s *Stream) {
	if hdr.Type != TypeRefresh {
		s.Refuse("not a refresh")
		return
	}
	// The header is counted before the refresh is answered, so a caller
	// that saw the answer sees it.
	h.got <- hdr
	_ = s.Accept()
}

// flakyRefresh drops the first fail refresh streams without an answer,
// then accepts like refreshHandler.
type flakyRefresh struct {
	refreshHandler
	fail  int32
	calls *atomic.Int32
}

func (h flakyRefresh) ServeStream(ctx context.Context, hdr Header, s *Stream) {
	if h.calls.Add(1) <= h.fail {
		s.answered = true
		_ = s.Close()
		return
	}
	h.refreshHandler.ServeStream(ctx, hdr, s)
}

// advanceWhileRunning advances clk by step until done is closed.
func advanceWhileRunning(t *testing.T, clk *clock.Fake, done <-chan struct{}) {
	t.Helper()
	for {
		select {
		case <-done:
			return
		case <-time.After(10 * time.Millisecond):
			clk.Advance(refreshBackoff)
		case <-t.Context().Done():
			return
		}
	}
}

// TestRefreshAgents refreshes only the agents named.
func TestRefreshAgents(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	got1, got2 := make(chan Header, 1), make(chan Header, 1)
	c1 := e.dial(t, "vm1", 10)
	go c1.Serve(t.Context(), refreshHandler{got: got1})
	c2 := e.dial(t, "vm2", 11)
	go c2.Serve(t.Context(), refreshHandler{got: got2})
	t1 := e.waitTunnel(t, "vm1")
	e.waitTunnel(t, "vm2")
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	RefreshAgents(t.Context(), e.hub, []pki.Identity{t1.Agent}, clk, slog.New(slog.DiscardHandler))
	if len(got1) != 1 || len(got2) != 0 {
		t.Errorf("refreshed vm1 %d times, vm2 %d", len(got1), len(got2))
	}
}

// TestRefreshAllRetries tries a refresh that failed again, with waits
// on the clock, and logs one that never succeeds at Warn.
func TestRefreshAllRetries(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	got := make(chan Header, 4)
	var calls1, calls2 atomic.Int32
	c1 := e.dial(t, "vm1", 10)
	go c1.Serve(t.Context(), flakyRefresh{refreshHandler: refreshHandler{got: got}, fail: 2, calls: &calls1})
	c2 := e.dial(t, "vm2", 11)
	go c2.Serve(t.Context(), flakyRefresh{refreshHandler: refreshHandler{got: got}, fail: refreshAttempts, calls: &calls2})
	e.waitTunnel(t, "vm1")
	e.waitTunnel(t, "vm2")
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	logs := &logtest.Buffer{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		RefreshAll(t.Context(), e.hub, clk, slog.New(slog.NewJSONHandler(logs, nil)))
	}()
	advanceWhileRunning(t, clk, done)
	<-done
	if calls1.Load() != 3 || len(got) != 1 {
		t.Errorf("vm1 was asked %d times, %d refreshes taken", calls1.Load(), len(got))
	}
	if calls2.Load() != refreshAttempts || strings.Count(logs.String(), "didn't take a refresh") != 1 ||
		!strings.Contains(logs.String(), `"level":"WARN"`) {
		t.Errorf("vm2 was asked %d times; logs = %s", calls2.Load(), logs)
	}

	// A tunnel that closed isn't asked again after the wait.
	c3 := e.dial(t, "vm3", 12)
	tn := e.waitTunnel(t, "vm3")
	_ = c3.Close()
	for {
		if _, ok := e.hub.Get(tn.Agent); !ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	logs = &logtest.Buffer{}
	done = make(chan struct{})
	go func() {
		defer close(done)
		refresh(t.Context(), e.hub, tn, clk, slog.New(slog.NewJSONHandler(logs, nil)))
	}()
	advanceWhileRunning(t, clk, done)
	<-done
	if logs.String() != "" {
		t.Errorf("a closed tunnel's refresh logged %s", logs)
	}
	// Nor once ctx ends: the wait ends with it.
	c4 := e.dial(t, "vm4", 13)
	tn = e.waitTunnel(t, "vm4")
	_ = c4.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	refresh(ctx, e.hub, tn, clk, slog.New(slog.DiscardHandler))
}

// TestRefreshAll tells every agent with an open tunnel that its keys
// changed (§8.7.4); an agent that refuses, as an older one does, is
// logged and left alone.
func TestRefreshAll(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	got := make(chan Header, 4)
	c1 := e.dial(t, "vm1", 10)
	go c1.Serve(t.Context(), refreshHandler{got: got})
	c2 := e.dial(t, "vm2", 11)
	go c2.Serve(t.Context(), LoopbackDialer{})
	tn := e.waitTunnel(t, "vm1")
	e.waitTunnel(t, "vm2")
	if n := len(e.hub.All()); n != 2 {
		t.Fatalf("All = %d tunnels", n)
	}
	logs := &logtest.Buffer{}
	RefreshAll(t.Context(), e.hub, clock.NewFake(time.Now()), slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if h := <-got; h.Type != TypeRefresh {
		t.Errorf("header = %+v", h)
	}
	if !strings.Contains(logs.String(), "refused a refresh") {
		t.Errorf("logs = %s", logs)
	}
	// A refresh the agent refuses is an error.
	if err := e.waitTunnel(t, "vm2").Refresh(t.Context()); !errors.Is(err, ErrRefused) {
		t.Errorf("Refresh of an agent that refuses = %v", err)
	}
	if err := tn.Refresh(t.Context()); err != nil {
		t.Errorf("Refresh = %v", err)
	}
}
