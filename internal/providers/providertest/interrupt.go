package providertest

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// Hang is a call a provider holds until it is interrupted.
type Hang struct {
	// Started is closed once the call is running and holding.
	Started <-chan struct{}
	// Expire runs out the call's own timeout.
	Expire func()
	// Release lets the call finish normally; nil when the provider can't.
	Release func()
	// Request is the call that holds; a regions call when nil. The
	// suite fills in its version and provider.
	Request *providers.Request
}

// Interruptible returns a provider whose next call holds, and that
// call's Hang.
type Interruptible func(t *testing.T) (providers.Provider, Hang)

// RunInterrupted is the conformance suite's part for calls interrupted
// while they run: one its caller cancels is KindCancelled and doesn't
// count against health, and one that runs past its own timeout or past
// its caller's deadline is KindTimeout and does.
func RunInterrupted(t *testing.T, newProvider Interruptible) {
	t.Run("cancelled mid-call", func(t *testing.T) {
		p, h := newProvider(t)
		ctx, cancel := context.WithCancel(context.Background())
		done := callAsync(ctx, p, h)
		<-h.Started
		cancel()
		checkKind(t, <-done, providers.KindCancelled, false)
	})
	t.Run("timed out mid-call", func(t *testing.T) {
		p, h := newProvider(t)
		done := callAsync(context.Background(), p, h)
		<-h.Started
		h.Expire()
		checkKind(t, <-done, providers.KindTimeout, true)
	})
	t.Run("caller's deadline mid-call", func(t *testing.T) {
		p, h := newProvider(t)
		ctx := newDeadlineContext()
		done := callAsync(ctx, p, h)
		<-h.Started
		ctx.expire()
		checkKind(t, <-done, providers.KindTimeout, true)
	})
}

func callAsync(ctx context.Context, p providers.Provider, h Hang) <-chan error {
	req := providers.Request{Mode: providers.ModeRegions}
	if h.Request != nil {
		req = *h.Request
	}
	req.Version, req.Provider = providers.ContractVersion, "conformance"
	done := make(chan error, 1)
	go func() {
		_, err := p.Call(ctx, req)
		done <- err
	}()
	return done
}

func checkKind(t tb, err error, kind providers.Kind, degrades bool) {
	t.Helper()
	pe, ok := errors.AsType[*providers.Error](err)
	if !ok || pe.Kind != kind || pe.Degrades() != degrades {
		t.Errorf("err = %v, want %s (degrades: %v)", err, kind, degrades)
	}
}

// deadlineContext is a context whose deadline passes when the test says,
// rather than at a time on the clock.
type deadlineContext struct {
	context.Context
	once sync.Once
	done chan struct{}
}

func newDeadlineContext() *deadlineContext {
	return &deadlineContext{Context: context.Background(), done: make(chan struct{})}
}

func (c *deadlineContext) expire() { c.once.Do(func() { close(c.done) }) }

func (c *deadlineContext) Done() <-chan struct{} { return c.done }

func (c *deadlineContext) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}
