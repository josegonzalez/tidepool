package clock

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

var epoch = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// received returns the value waiting on ch, failing the test if there is
// none.
func received(t *testing.T, ch <-chan time.Time) time.Time {
	t.Helper()
	select {
	case v := <-ch:
		return v
	default:
		t.Fatal("expected a value on the channel")
		return time.Time{}
	}
}

// empty fails the test if a value is waiting on ch.
func empty(t *testing.T, ch <-chan time.Time) {
	t.Helper()
	select {
	case v := <-ch:
		t.Fatalf("unexpected value on the channel: %v", v)
	default:
	}
}

func mustPanic(t *testing.T, want string, fn func()) {
	t.Helper()
	defer func() {
		t.Helper()
		got := recover()
		if got != want {
			t.Fatalf("panic = %v, want %q", got, want)
		}
	}()
	fn()
}

func TestFakeNowSinceUntil(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	if got := f.Now(); !got.Equal(epoch) {
		t.Fatalf("Now = %v, want %v", got, epoch)
	}
	f.Advance(90 * time.Second)
	if got := f.Since(epoch); got != 90*time.Second {
		t.Fatalf("Since = %v, want 90s", got)
	}
	if got := f.Until(epoch.Add(2 * time.Minute)); got != 30*time.Second {
		t.Fatalf("Until = %v, want 30s", got)
	}
}

func TestFakeSet(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	timer := f.NewTimer(time.Hour)

	f.Set(epoch.Add(-time.Hour))
	if got := f.Now(); !got.Equal(epoch.Add(-time.Hour)) {
		t.Fatalf("Now after moving back = %v", got)
	}
	empty(t, timer.C())

	f.Set(epoch.Add(2 * time.Hour))
	if got := f.Now(); !got.Equal(epoch.Add(2 * time.Hour)) {
		t.Fatalf("Now after moving forward = %v", got)
	}
	if got := received(t, timer.C()); !got.Equal(epoch.Add(time.Hour)) {
		t.Fatalf("timer fired at %v, want its deadline", got)
	}
}

func TestFakeTimer(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	timer := f.NewTimer(time.Minute)

	f.Advance(59 * time.Second)
	empty(t, timer.C())
	f.Advance(time.Second)
	if got := received(t, timer.C()); !got.Equal(epoch.Add(time.Minute)) {
		t.Fatalf("fired at %v", got)
	}
	f.Advance(time.Hour)
	empty(t, timer.C())

	if timer.Stop() {
		t.Fatal("Stop on a fired timer returned true")
	}
	if timer.Reset(time.Second) {
		t.Fatal("Reset on a fired timer returned true")
	}
	f.Advance(time.Second)
	received(t, timer.C())
}

func TestFakeTimerStop(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	timer := f.NewTimer(time.Minute)
	if !timer.Stop() {
		t.Fatal("Stop on an active timer returned false")
	}
	if timer.Stop() {
		t.Fatal("second Stop returned true")
	}
	f.Advance(time.Hour)
	empty(t, timer.C())
	if f.Waiters() != 0 {
		t.Fatalf("Waiters = %d, want 0", f.Waiters())
	}
}

func TestFakeTimerResetActive(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	timer := f.NewTimer(time.Minute)
	f.Advance(30 * time.Second)
	if !timer.Reset(time.Minute) {
		t.Fatal("Reset on an active timer returned false")
	}
	f.Advance(59 * time.Second)
	empty(t, timer.C())
	f.Advance(time.Second)
	if got := received(t, timer.C()); !got.Equal(epoch.Add(90 * time.Second)) {
		t.Fatalf("fired at %v", got)
	}
}

func TestFakeTimerStopDrainsPendingValue(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	timer := f.NewTimer(time.Second)
	f.Advance(time.Second)
	// A fired timer whose value was not received counts as active, as on
	// Go 1.23 and later.
	if !timer.Stop() {
		t.Fatal("Stop on a fired, unread timer returned false")
	}
	empty(t, timer.C())

	if timer.Reset(time.Second) {
		t.Fatal("Reset on a stopped timer returned true")
	}
	f.Advance(time.Second)
	if !timer.Reset(time.Second) {
		t.Fatal("Reset on a fired, unread timer returned false")
	}
	empty(t, timer.C())
}

func TestFakeTimerStopIdiomDoesNotBlock(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	timer := f.NewTimer(time.Second)
	f.Advance(time.Second)
	<-timer.C()
	// The value was received, so Stop reports false and the channel is
	// empty: the idiom must not try to receive again.
	if timer.Stop() {
		t.Fatal("Stop after receiving returned true")
	}

	timer.Reset(time.Second)
	f.Advance(time.Second)
	if !timer.Stop() {
		<-timer.C()
	}
	empty(t, timer.C())
}

func TestFakeStopRacesAdvance(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	for range 500 {
		timer := f.NewTimer(time.Second)
		done := make(chan struct{})
		go func() {
			f.Advance(time.Second)
			close(done)
		}()
		timer.Reset(time.Hour)
		<-done
		// Whichever ran first, Reset leaves no value from the first
		// deadline behind.
		empty(t, timer.C())
		timer.Stop()
	}
}

func TestFakeTimerNonPositive(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	for _, d := range []time.Duration{0, -time.Second} {
		timer := f.NewTimer(d)
		if got := received(t, timer.C()); !got.Equal(epoch) {
			t.Fatalf("NewTimer(%v) sent %v, want the current time", d, got)
		}
		if !f.Now().Equal(epoch) {
			t.Fatalf("NewTimer(%v) moved the clock to %v", d, f.Now())
		}
	}
	received(t, f.After(0))
}

func TestFakeAfter(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	ch := f.After(time.Second)
	empty(t, ch)
	f.Advance(time.Second)
	received(t, ch)
}

func TestFakeAfterFunc(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	var calls []time.Time
	timer := f.AfterFunc(time.Minute, func() {
		// Callbacks run without the lock held, so they may use the clock.
		calls = append(calls, f.Now())
	})
	if timer.C() != nil {
		t.Fatal("AfterFunc timer has a channel")
	}
	f.Advance(2 * time.Minute)
	if want := []time.Time{epoch.Add(time.Minute)}; !slices.Equal(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}

	stopped := f.AfterFunc(time.Minute, func() { t.Error("stopped callback ran") })
	if !stopped.Stop() {
		t.Fatal("Stop returned false")
	}
	f.Advance(time.Hour)

	// With no delay the callback runs on its own goroutine, so a caller
	// holding a lock the callback takes does not deadlock.
	var mu sync.Mutex
	ran := make(chan struct{})
	mu.Lock()
	immediate := f.AfterFunc(0, func() {
		mu.Lock()
		defer mu.Unlock()
		close(ran)
	})
	mu.Unlock()
	<-ran
	if immediate.Stop() {
		t.Fatal("Stop on a run callback returned true")
	}

	again := make(chan struct{})
	reset := f.AfterFunc(time.Hour, func() { close(again) })
	if !reset.Reset(0) {
		t.Fatal("Reset on an armed callback returned false")
	}
	<-again
	if f.Waiters() != 0 {
		t.Fatalf("Waiters = %d, want 0", f.Waiters())
	}
}

func TestFakeTicker(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	ticker := f.NewTicker(time.Second)

	f.Advance(time.Second)
	if got := received(t, ticker.C()); !got.Equal(epoch.Add(time.Second)) {
		t.Fatalf("first tick at %v", got)
	}

	// Ticks that find the channel full are dropped.
	f.Advance(5 * time.Second)
	if got := received(t, ticker.C()); !got.Equal(epoch.Add(2 * time.Second)) {
		t.Fatalf("kept tick at %v, want the first undelivered one", got)
	}
	empty(t, ticker.C())

	ticker.Reset(time.Minute)
	f.Advance(59 * time.Second)
	empty(t, ticker.C())
	f.Advance(time.Second)
	received(t, ticker.C())

	ticker.Stop()
	f.Advance(time.Hour)
	empty(t, ticker.C())
	if f.Waiters() != 0 {
		t.Fatalf("Waiters = %d, want 0", f.Waiters())
	}
}

func TestFakeTickerPanics(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	mustPanic(t, "clock: non-positive interval for NewTicker", func() { f.NewTicker(0) })
	ticker := f.NewTicker(time.Second)
	mustPanic(t, "clock: non-positive interval for Ticker.Reset", func() { ticker.Reset(-time.Second) })
}

func TestFakeTickerSkipsMissedTicks(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	ticker := f.NewTicker(time.Second)
	var timerAt time.Time
	f.AfterFunc(2500*time.Millisecond, func() { timerAt = f.Now() })

	f.Advance(10*time.Second + 500*time.Millisecond)
	if got := received(t, ticker.C()); !got.Equal(epoch.Add(time.Second)) {
		t.Fatalf("tick at %v, want the first one", got)
	}
	if !timerAt.Equal(epoch.Add(2500 * time.Millisecond)) {
		t.Fatalf("timer between ticks fired at %v", timerAt)
	}
	f.Advance(499 * time.Millisecond)
	empty(t, ticker.C())
	f.Advance(time.Millisecond)
	if got := received(t, ticker.C()); !got.Equal(epoch.Add(11 * time.Second)) {
		t.Fatalf("next tick at %v, want +11s", got)
	}

	// A huge jump does not loop once per period.
	f.Advance(1000 * time.Hour)
	received(t, ticker.C())
	f.Advance(time.Second)
	received(t, ticker.C())
}

func TestFakeFiresInDeadlineOrder(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	var order []string
	record := func(name string) func() {
		return func() { order = append(order, name+"@"+f.Since(epoch).String()) }
	}
	f.AfterFunc(3*time.Second, record("c"))
	f.AfterFunc(time.Second, record("a"))
	f.AfterFunc(2*time.Second, record("b1"))
	f.AfterFunc(2*time.Second, record("b2"))

	f.Advance(10 * time.Second)
	want := []string{"a@1s", "b1@2s", "b2@2s", "c@3s"}
	if !slices.Equal(order, want) {
		t.Fatalf("order = %v, want %v", order, want)
	}
	if got := f.Since(epoch); got != 10*time.Second {
		t.Fatalf("clock ended at +%v, want +10s", got)
	}
}

func TestFakeCallbackSchedulesWithinAdvance(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	var fired []time.Duration
	var again func()
	again = func() {
		fired = append(fired, f.Since(epoch))
		if len(fired) < 3 {
			f.AfterFunc(time.Second, again)
		}
	}
	f.AfterFunc(time.Second, again)
	f.Advance(time.Minute)
	if want := []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}; !slices.Equal(fired, want) {
		t.Fatalf("fired = %v, want %v", fired, want)
	}
}

func TestFakeBlockUntil(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	done := make(chan time.Time)
	go func() {
		done <- <-f.After(time.Minute)
	}()

	if err := f.BlockUntil(context.Background(), 1); err != nil {
		t.Fatalf("BlockUntil: %v", err)
	}
	if f.Waiters() != 1 {
		t.Fatalf("Waiters = %d, want 1", f.Waiters())
	}
	f.Advance(time.Minute)
	if got := <-done; !got.Equal(epoch.Add(time.Minute)) {
		t.Fatalf("goroutine woke at %v", got)
	}
	if err := f.BlockUntil(context.Background(), 0); err != nil {
		t.Fatalf("BlockUntil(0): %v", err)
	}
}

func TestFakeBlockUntilDue(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	// Another timer doesn't count, also once time went on.
	f.NewTimer(time.Second)
	f.NewTimer(time.Hour)
	f.Advance(time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	errs := make(chan error)
	go func() { errs <- f.BlockUntilDue(ctx, time.Minute, 59*time.Minute) }()
	f.NewTimer(2 * time.Minute)
	select {
	case err := <-errs:
		t.Fatalf("BlockUntilDue returned early: %v", err)
	default:
	}
	f.NewTimer(time.Minute)
	if err := <-errs; err != nil {
		t.Fatalf("BlockUntilDue: %v", err)
	}
	go func() { errs <- f.BlockUntilDue(ctx, time.Hour) }()
	f.NewTimer(time.Second)
	cancel()
	if err := <-errs; !errors.Is(err, context.Canceled) {
		t.Fatalf("BlockUntilDue = %v, want context.Canceled", err)
	}
}

func TestFakeBlockUntilContext(t *testing.T) {
	t.Parallel()
	f := NewFake(epoch)
	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error)
	go func() {
		errs <- f.BlockUntil(ctx, 2)
	}()
	// Wake the waiter with an unrelated change before cancelling, so it
	// goes round its loop at least once.
	f.NewTimer(time.Hour)
	cancel()
	if err := <-errs; !errors.Is(err, context.Canceled) {
		t.Fatalf("BlockUntil = %v, want context.Canceled", err)
	}
}
