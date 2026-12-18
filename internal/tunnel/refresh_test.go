package tunnel

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/logtest"
)

// refreshHandler accepts refresh streams, counting them, and refuses the
// rest.
type refreshHandler struct{ got chan Header }

func (h refreshHandler) ServeStream(_ context.Context, hdr Header, s *Stream) {
	if hdr.Type != TypeRefresh {
		s.Refuse("not a refresh")
		return
	}
	_ = s.Accept()
	h.got <- hdr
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
	RefreshAll(t.Context(), e.hub, slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if h := <-got; h.Type != TypeRefresh {
		t.Errorf("header = %+v", h)
	}
	if !strings.Contains(logs.String(), "didn't take a refresh") {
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
