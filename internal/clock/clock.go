// Package clock lets code that reads the time or waits on timers take its
// clock as a dependency, so tests can drive time with a Fake instead of
// sleeping.
package clock

import "time"

// Clock tells the time and makes timers and tickers. Real uses the system
// clock; Fake moves only when a test advances it.
type Clock interface {
	// Now returns the current time.
	Now() time.Time
	// Since returns the time elapsed since t.
	Since(t time.Time) time.Duration
	// Until returns the duration until t.
	Until(t time.Time) time.Duration
	// After waits for the duration to elapse and then sends the current
	// time on the returned channel.
	After(d time.Duration) <-chan time.Time
	// NewTimer creates a Timer that sends the current time on its channel
	// after at least duration d.
	NewTimer(d time.Duration) Timer
	// AfterFunc waits for the duration to elapse and then calls f. The
	// returned Timer's C is nil.
	AfterFunc(d time.Duration, f func()) Timer
	// NewTicker returns a Ticker that sends the current time on its
	// channel every d. It panics if d is not positive.
	NewTicker(d time.Duration) Ticker
}

// Timer is a single event, like time.Timer.
type Timer interface {
	// C returns the channel the time is delivered on, or nil for a timer
	// made by AfterFunc.
	C() <-chan time.Time
	// Stop prevents the timer from firing. It returns false if the timer
	// had already fired or been stopped.
	Stop() bool
	// Reset changes the timer to fire after duration d. It returns true if
	// the timer had been active.
	Reset(d time.Duration) bool
}

// Ticker delivers ticks at intervals, like time.Ticker.
type Ticker interface {
	// C returns the channel the ticks are delivered on.
	C() <-chan time.Time
	// Stop turns off the ticker.
	Stop()
	// Reset stops the ticker and resets its period to d. It panics if d
	// is not positive.
	Reset(d time.Duration)
}
