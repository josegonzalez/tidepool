package agent

import (
	"math/rand/v2"
	"time"
)

// Backoff is how long the agent waits between attempts to reach the
// control server: doubling from Min up to Max, each wait jittered to
// between half and all of that, so agents that lost the server at once
// don't all come back at once.
type Backoff struct {
	Min, Max time.Duration
	// Rand returns a number in [0, 1); math/rand/v2's Float64 when nil.
	Rand func() float64

	n int
}

// DefaultBackoff is the agent's backoff: from 1 second to 1 minute.
var DefaultBackoff = Backoff{Min: time.Second, Max: time.Minute}

// Next returns the next wait.
func (b *Backoff) Next() time.Duration {
	d := b.Min
	for i := 0; i < b.n && d < b.Max; i++ {
		d *= 2
	}
	d = min(d, b.Max)
	b.n++
	r := b.Rand
	if r == nil {
		r = rand.Float64
	}
	return d/2 + time.Duration(r()*float64(d/2))
}

// Reset starts the waits from Min again, after a success.
func (b *Backoff) Reset() { b.n = 0 }
