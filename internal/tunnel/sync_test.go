package tunnel

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// syncHandler accepts sync streams and finishes each with the next
// outcome, or holds it until its context ends when hold is set.
type syncHandler struct {
	outcomes chan error
	hold     bool
	// drop ends the stream without an outcome.
	drop bool
}

func (h syncHandler) ServeStream(ctx context.Context, hdr Header, s *Stream) {
	if hdr.Type != TypeSync {
		s.Refuse("not a sync")
		return
	}
	_ = s.Accept()
	if h.drop {
		_ = s.Close()
		return
	}
	if h.hold {
		buf := make([]byte, 1)
		_, _ = s.Read(buf)
		return
	}
	_ = s.Finish(<-h.outcomes)
}

func TestSyncPushAgent(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	outcomes := make(chan error, 3)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), syncHandler{outcomes: outcomes})
	tun := e.waitTunnel(t, "vm1")
	outcomes <- nil
	if err := SyncPushAgent(t.Context(), e.hub, tun.Agent); err != nil {
		t.Fatal(err)
	}
	outcomes <- errors.New("disk full")
	if err := tun.SyncPush(t.Context()); !errors.Is(err, ErrSyncFailed) || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("failed push = %v", err)
	}
	// A long message is cut.
	outcomes <- errors.New(strings.Repeat("x", MaxHeader))
	if err := tun.SyncPush(t.Context()); !errors.Is(err, ErrSyncFailed) || len(err.Error()) > MaxHeader {
		t.Errorf("long = %d bytes", len(err.Error()))
	}
	if err := SyncPushAgent(t.Context(), e.hub, pki.Identity{Kind: pki.KindVM, ID: "nope"}); !errors.Is(err, ErrNoTunnel) {
		t.Errorf("no tunnel: %v", err)
	}
}

func TestSyncPushEnds(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), syncHandler{hold: true})
	tun := e.waitTunnel(t, "vm1")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- tun.SyncPush(ctx) }()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled = %v", err)
	}
	// An agent that drops the stream says nothing of the push.
	d := e.dial(t, "vm3", 10)
	go d.Serve(t.Context(), syncHandler{drop: true})
	if err := e.waitTunnel(t, "vm3").SyncPush(t.Context()); err == nil || !strings.Contains(err.Error(), "reading the push's outcome") {
		t.Errorf("dropped = %v", err)
	}
	// An agent of a version without sync homes refuses the stream.
	r := e.dial(t, "vm2", 10)
	go r.Serve(t.Context(), refreshHandler{got: make(chan Header, 1)})
	tun2 := e.waitTunnel(t, "vm2")
	if err := tun2.SyncPush(t.Context()); !errors.Is(err, ErrRefused) {
		t.Errorf("refused = %v", err)
	}
}
