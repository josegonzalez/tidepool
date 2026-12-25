package agent

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// finalPushHold is how long after a final push succeeded the agent still
// refuses to start what writes into the home. The control server asks for
// a refresh or a run only while the server is running, and waits
// tunnel.DotfilesTimeout for the answer, so one that was asked for before
// the stop comes within the hold, and one that comes later is asked of a
// server that runs again.
const finalPushHold = 2 * tunnel.DotfilesTimeout

// writersWait is how long a push or an unmount waits for what writes into
// the home, and the next bootstrap run for the one before it, once they
// were ended. It is longer than an ended command takes (askedWait), so
// one that takes longer was killed and can't be collected, as when
// another process of the owner's traces it: it writes no more.
const writersWait = 30 * time.Second

// stoppingError is the answer to a refresh, a run or an apply that is
// refused for a final push.
const stoppingError = "the server is stopping; if it goes on running, try again in a minute"

// errStopping ends what writes into the home as the server is about to
// stop.
var errStopping = errors.New("the server is stopping")

// finalPush keeps what writes into the home from starting once the push
// that comes before a stop or terminate, or a network home's unmount,
// began: what it wrote would be missing from the push, or come into it
// half written. What was under way then ends first.
type finalPush struct {
	clock clock.Clock
	// mu is held while a writer starts, so a push that begins either
	// finds it or keeps it from starting.
	mu sync.Mutex
	// writers are what writes into the home, besides the bootstrap,
	// which is the booter's to end: a refresh of the secrets, a run of
	// the dotfiles and an apply of the home files.
	writers map[*homeWriting]struct{}
	// pushing counts the pushes under way: the control server can ask
	// for the next before one it gave up on has ended.
	pushing int
	until   time.Time
}

// homeWriting is one writer under way: what stops it, and done, closed
// once it ended.
type homeWriting struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
}

// stopping reports whether a final push is under way or just succeeded,
// with mu held.
func (f *finalPush) stopping() bool {
	return f.pushing > 0 || f.clock.Now().Before(f.until)
}

// begin starts a push and ends the writers under way, which it returns.
func (f *finalPush) begin() []*homeWriting {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pushing++
	out := make([]*homeWriting, 0, len(f.writers))
	for w := range f.writers {
		w.cancel(errStopping)
		out = append(out, w)
	}
	return out
}

// end ends a push with its error: after one that failed the server may go
// on running, so what was refused may start again.
func (f *finalPush) end(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pushing--
	if err == nil {
		f.until = f.clock.Now().Add(finalPushHold)
	}
}

// startWriting lets something that writes into the home start, on ctx: a
// stop ends the context it returns, with errStopping as its cause, and
// waits for the func it returns, which must be called once the writer
// ended. An upgrade waits for it too. It returns why not when a stop or an
// upgrade is under way.
func (a *Agent) startWriting(ctx context.Context) (context.Context, func(), error) {
	a.stop.mu.Lock()
	defer a.stop.mu.Unlock()
	if a.stop.stopping() {
		return nil, nil, errors.New(stoppingError)
	}
	release, ok := a.boot.hold()
	if !ok {
		return nil, nil, errors.New(upgradingError)
	}
	ctx, cancel := context.WithCancelCause(ctx)
	w := &homeWriting{cancel: cancel, done: make(chan struct{})}
	if a.stop.writers == nil {
		a.stop.writers = map[*homeWriting]struct{}{}
	}
	a.stop.writers[w] = struct{}{}
	return ctx, sync.OnceFunc(func() {
		a.stop.mu.Lock()
		delete(a.stop.writers, w)
		a.stop.mu.Unlock()
		cancel(nil)
		close(w.done)
		release()
	}), nil
}

// beginFinalPush ends what writes into the home before a final push, or
// a network home's unmount, the bootstrap among it, and waits for it to
// end, for writersWait at most and until ctx ends. Nothing of it starts
// until the func it returns is called with the push's error, or longer
// (finalPushHold).
func (a *Agent) beginFinalPush(ctx context.Context) func(error) {
	// All are told before any is waited for, as one may wait for
	// another.
	var ends []<-chan struct{}
	for _, w := range a.stop.begin() {
		ends = append(ends, w.done)
	}
	if ended := a.boot.pause(); ended != nil {
		ends = append(ends, ended)
	}
	late := a.clock.NewTimer(writersWait)
	defer late.Stop()
wait:
	for _, ended := range ends {
		select {
		case <-ended:
		case <-ctx.Done():
			break wait
		case <-late.C():
			a.log.Warn("agent: what writes into the home doesn't end; going on without it", slog.String("waited", writersWait.String()))
			break wait
		}
	}
	return func(err error) {
		a.stop.end(err)
		a.boot.resume()
	}
}

// waitDone waits for done to close, or for ctx to end.
func waitDone(ctx context.Context, done <-chan struct{}) {
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// endsWithin waits for done to close, at most limit, and reports whether it
// did.
func endsWithin(done <-chan struct{}, limit time.Duration) bool {
	late := time.NewTimer(limit)
	defer late.Stop()
	select {
	case <-done:
		return true
	case <-late.C:
		return false
	}
}
