package tunnel

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/pki"
)

var start = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

// fakeSession records when it is closed.
type fakeSession struct {
	once   sync.Once
	closed chan struct{}
}

func newFake() *fakeSession { return &fakeSession{closed: make(chan struct{})} }

func (f *fakeSession) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

func (f *fakeSession) isClosed() bool {
	select {
	case <-f.closed:
		return true
	default:
		return false
	}
}

func waitClosed(t *testing.T, f *fakeSession) {
	t.Helper()
	select {
	case <-f.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the session wasn't closed")
	}
}

var vm1 = pki.Identity{Kind: pki.KindVM, ID: "vm1"}

func TestRegistryRevokedAndReplaced(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(start)
	h := NewRegistry[*fakeSession](RegistryOptions{Clock: c})
	first := newFake()
	h.Register(vm1, "s1", start.Add(time.Hour), first)
	if got, ok := h.Get(vm1); !ok || got != first || h.Len() != 1 {
		t.Fatalf("Get = %v %v, Len = %d", got, ok, h.Len())
	}
	// A second tunnel of the agent replaces the first.
	second := newFake()
	unregister := h.Register(vm1, "s2", start.Add(time.Hour), second)
	waitClosed(t, first)
	if got, _ := h.Get(vm1); got != second {
		t.Error("the newer tunnel isn't held")
	}
	// Revoking the first serial changes nothing now.
	h.Revoked([]string{"s1", "other"})
	if second.isClosed() {
		t.Error("revoking another serial closed the tunnel")
	}
	h.Revoked([]string{"s2"})
	waitClosed(t, second)
	if _, ok := h.Get(vm1); ok || h.Len() != 0 {
		t.Error("a revoked tunnel is still held")
	}
	unregister()
	// The expiry timer was stopped.
	if c.Waiters() != 0 {
		t.Errorf("%d timers left", c.Waiters())
	}
}

func TestRegistryClosesAtNotAfter(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(start)
	h := NewRegistry[*fakeSession](RegistryOptions{Clock: c})
	s := newFake()
	h.Register(vm1, "s1", start.Add(time.Hour), s)
	c.Advance(time.Hour - time.Second)
	if s.isClosed() {
		t.Fatal("closed before not_after")
	}
	c.Advance(time.Second)
	waitClosed(t, s)
	if h.Len() != 0 {
		t.Error("an expired tunnel is still held")
	}
	// Already expired: closed at once.
	late := newFake()
	h.Register(vm1, "s2", start, late)
	waitClosed(t, late)
}

func TestRegistryUnregister(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(start)
	h := NewRegistry[*fakeSession](RegistryOptions{Clock: c})
	s := newFake()
	unregister := h.Register(vm1, "s1", start.Add(time.Hour), s)
	unregister()
	if h.Len() != 0 || c.Waiters() != 0 {
		t.Error("unregister left the tunnel or its timer")
	}
	h.Revoked([]string{"s1"})
	if s.isClosed() {
		t.Error("an unregistered tunnel was closed")
	}
	unregister()
}

func TestRegistryClose(t *testing.T) {
	t.Parallel()
	h := NewRegistry[*fakeSession](RegistryOptions{})
	a, b := newFake(), newFake()
	h.Register(vm1, "s1", time.Now().Add(time.Hour), a)
	h.Register(pki.Identity{Kind: pki.KindVM, ID: "vm2"}, "s2", time.Now().Add(time.Hour), b)
	h.Close()
	waitClosed(t, a)
	waitClosed(t, b)
	late := newFake()
	h.Register(vm1, "s3", time.Now().Add(time.Hour), late)()
	waitClosed(t, late)
	if h.Len() != 0 {
		t.Error("a closed registry holds tunnels")
	}
}

func TestDialAgentWithoutTunnel(t *testing.T) {
	t.Parallel()
	h := NewTunnelHub(RegistryOptions{})
	if _, err := DialAgent(context.Background(), h, vm1, "u1", 22, false); err != ErrNoTunnel {
		t.Errorf("DialAgent = %v", err)
	}
	if _, err := DialAgentPreview(context.Background(), h, vm1, 22, false); err != ErrNoTunnel {
		t.Errorf("DialAgentPreview = %v", err)
	}
	if _, err := DialAgentForward(context.Background(), h, vm1, "::1", 22); err != ErrNoTunnel {
		t.Errorf("DialAgentForward = %v", err)
	}
}
