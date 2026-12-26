package clock

import (
	"context"
	"slices"
	"sync"
	"time"
)

// Fake is a Clock for tests. Its time moves only when Advance or Set is
// called, and timers, tickers and AfterFunc callbacks due by the new time
// fire in order of their deadlines, each seeing Now at its own deadline.
//
// Channels behave like time.Timer's since Go 1.23: they hold one value, a
// tick that finds the channel full is dropped, and Stop and Reset drain a
// pending value, so a stopped or reset timer never delivers a stale time.
// Stop and Reset report a timer that fired but was not yet received from as
// still active, so `if !t.Stop() { <-t.C() }` never blocks.
//
// A ticker that falls behind skips the ticks it missed, so one Advance
// delivers at most one tick per ticker, as a slow reader of a time.Ticker
// sees.
//
// AfterFunc callbacks that come due during Advance or Set run synchronously
// inside it, without the clock's lock held, so they may use the clock. A
// callback scheduled with a delay of zero or less runs on its own goroutine,
// as time.AfterFunc's does, so a caller holding a lock the callback takes
// does not deadlock.
//
// A goroutine woken by a timer's channel runs beside the Advance or Set
// that woke it. What it does next, such as arming its next wait or
// reading Now, happens at the fired timer's deadline when it gets there
// while the clock is still moving, and at the target when it gets there
// later, and a timer it arms meanwhile that is due by the target fires in
// the same call. So a test that counts a loop's waits, or that moves the
// clock past several of a goroutine's deadlines whose order matters,
// moves it by one wait at a time, with BlockUntil in between.
type Fake struct {
	mu      sync.Mutex
	now     time.Time
	waiters []*waiter
	seq     uint64
	changed chan struct{}
}

var _ Clock = (*Fake)(nil)

type waiter struct {
	when   time.Time
	period time.Duration
	seq    uint64
	ch     chan time.Time
	fn     func()
	active bool
}

// NewFake returns a Fake whose time starts at now.
func NewFake(now time.Time) *Fake {
	return &Fake{now: now, changed: make(chan struct{})}
}

// Now returns the fake's current time.
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

// Since returns the fake time elapsed since t.
func (f *Fake) Since(t time.Time) time.Duration {
	return f.Now().Sub(t)
}

// Until returns the fake duration until t.
func (f *Fake) Until(t time.Time) time.Duration {
	return t.Sub(f.Now())
}

// After returns a channel that receives the fake time once it has advanced
// by d.
func (f *Fake) After(d time.Duration) <-chan time.Time {
	return f.NewTimer(d).C()
}

// NewTimer returns a Timer that fires once the fake time has advanced by d.
// A timer with d <= 0 fires at once.
func (f *Fake) NewTimer(d time.Duration) Timer {
	w := &waiter{ch: make(chan time.Time, 1)}
	f.schedule(w, d, 0)
	return &fakeTimer{clock: f, w: w}
}

// AfterFunc calls fn once the fake time has advanced by d. With d <= 0, fn
// runs at once on its own goroutine.
func (f *Fake) AfterFunc(d time.Duration, fn func()) Timer {
	w := &waiter{fn: fn}
	f.schedule(w, d, 0)
	return &fakeTimer{clock: f, w: w}
}

// NewTicker returns a Ticker that ticks every d of fake time. It panics if
// d is not positive.
func (f *Fake) NewTicker(d time.Duration) Ticker {
	if d <= 0 {
		panic("clock: non-positive interval for NewTicker")
	}
	w := &waiter{ch: make(chan time.Time, 1)}
	f.schedule(w, d, d)
	return &fakeTicker{clock: f, w: w}
}

// Advance moves the fake time forward by d, firing everything that comes
// due on the way.
func (f *Fake) Advance(d time.Duration) {
	f.mu.Lock()
	target := f.now.Add(d)
	f.mu.Unlock()
	f.advanceTo(target)
}

// Set moves the fake time to t. Moving forward fires everything that comes
// due on the way; moving backward fires nothing.
func (f *Fake) Set(t time.Time) {
	f.mu.Lock()
	if t.Before(f.now) {
		f.now = t
		f.mu.Unlock()
		return
	}
	f.mu.Unlock()
	f.advanceTo(t)
}

// Waiters returns how many timers, tickers and AfterFunc callbacks are
// waiting on the clock.
func (f *Fake) Waiters() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.waiters)
}

// BlockUntilDue waits until, for each of ds, a timer, ticker or AfterFunc
// callback is due that long from now. Unlike BlockUntil it can't be misled
// by others that come and go. It returns the context's error if ctx ends
// first.
func (f *Fake) BlockUntilDue(ctx context.Context, ds ...time.Duration) error {
	for {
		f.mu.Lock()
		due := func(d time.Duration) bool {
			return slices.ContainsFunc(f.waiters, func(w *waiter) bool { return w.when.Equal(f.now.Add(d)) })
		}
		missing := slices.ContainsFunc(ds, func(d time.Duration) bool { return !due(d) })
		changed := f.changed
		f.mu.Unlock()
		if !missing {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// BlockUntil waits until at least n timers, tickers or AfterFunc callbacks
// are waiting on the clock, so a test knows the code under test has started
// waiting before it calls Advance. It returns the context's error if ctx
// ends first.
func (f *Fake) BlockUntil(ctx context.Context, n int) error {
	for {
		f.mu.Lock()
		if len(f.waiters) >= n {
			f.mu.Unlock()
			return nil
		}
		changed := f.changed
		f.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// schedule (re)arms w to fire after d, with period for tickers. It reports
// whether w was active, counting a value waiting on its channel. A timer
// with d <= 0 fires at once: its channel gets the current time, or its
// callback starts on a new goroutine.
func (f *Fake) schedule(w *waiter, d, period time.Duration) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	wasActive := f.disarm(w)
	w.period = period
	if d <= 0 {
		if w.fn != nil {
			go w.fn()
		} else {
			w.ch <- f.now
		}
		f.notify()
		return wasActive
	}
	f.seq++
	w.seq = f.seq
	w.when = f.now.Add(d)
	w.active = true
	f.waiters = append(f.waiters, w)
	f.notify()
	return wasActive
}

// stop disarms w and reports whether it was active, counting a value
// waiting on its channel.
func (f *Fake) stop(w *waiter) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	wasActive := f.disarm(w)
	f.notify()
	return wasActive
}

// disarm removes w from the waiters and drains its channel. It reports
// whether w was armed or had a value waiting. The caller holds f.mu.
func (f *Fake) disarm(w *waiter) bool {
	drained := false
	if w.ch != nil {
		select {
		case <-w.ch:
			drained = true
		default:
		}
	}
	if !w.active {
		return drained
	}
	w.active = false
	f.remove(w)
	return true
}

// notify wakes BlockUntil callers. The caller holds f.mu.
func (f *Fake) notify() {
	close(f.changed)
	f.changed = make(chan struct{})
}

// advanceTo fires, in deadline order, every waiter due by target, then
// moves the time to target. It never moves the time backward. Channel sends
// happen under f.mu so a concurrent Stop or Reset sees them; callbacks run
// without it.
func (f *Fake) advanceTo(target time.Time) {
	for {
		f.mu.Lock()
		w := f.next(target)
		if w == nil {
			if target.After(f.now) {
				f.now = target
			}
			f.mu.Unlock()
			return
		}
		if w.when.After(f.now) {
			f.now = w.when
		}
		if w.period > 0 {
			// Skip the ticks missed before target; the channel holds
			// only one anyway.
			missed := target.Sub(w.when) / w.period
			f.seq++
			w.seq = f.seq
			w.when = w.when.Add((missed + 1) * w.period)
		} else {
			w.active = false
			f.remove(w)
			f.notify()
		}
		if w.ch != nil {
			select {
			case w.ch <- f.now:
			default:
			}
		}
		fn := w.fn
		f.mu.Unlock()
		if fn != nil {
			fn()
		}
	}
}

// remove deletes w from the waiters. The caller holds f.mu.
func (f *Fake) remove(w *waiter) {
	for i, other := range f.waiters {
		if other == w {
			f.waiters = append(f.waiters[:i], f.waiters[i+1:]...)
			return
		}
	}
}

// next returns the waiter with the earliest deadline not after target,
// ties going to the one armed first, or nil. The caller holds f.mu.
func (f *Fake) next(target time.Time) *waiter {
	var best *waiter
	for _, w := range f.waiters {
		if w.when.After(target) {
			continue
		}
		if best == nil || w.when.Before(best.when) || (w.when.Equal(best.when) && w.seq < best.seq) {
			best = w
		}
	}
	return best
}

type fakeTimer struct {
	clock *Fake
	w     *waiter
}

func (t *fakeTimer) C() <-chan time.Time {
	return t.w.ch
}

func (t *fakeTimer) Stop() bool {
	return t.clock.stop(t.w)
}

func (t *fakeTimer) Reset(d time.Duration) bool {
	return t.clock.schedule(t.w, d, 0)
}

type fakeTicker struct {
	clock *Fake
	w     *waiter
}

func (t *fakeTicker) C() <-chan time.Time {
	return t.w.ch
}

func (t *fakeTicker) Stop() {
	t.clock.stop(t.w)
}

func (t *fakeTicker) Reset(d time.Duration) {
	if d <= 0 {
		panic("clock: non-positive interval for Ticker.Reset")
	}
	t.clock.schedule(t.w, d, d)
}
