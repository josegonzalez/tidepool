package agent

import (
	"context"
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

// stoppingError is the answer to a refresh or a run that is refused for a
// final push.
const stoppingError = "the server is stopping; if it goes on running, try again in a minute"

// finalPush keeps a refresh of the secrets and a run of the dotfiles from
// starting once the push that comes before a stop or terminate began:
// what they wrote into the home would be missing from the push, or come
// into it half written.
type finalPush struct {
	clock clock.Clock
	// mu is held while a refresh or a run starts, so a push that begins
	// either finds it or keeps it from starting.
	mu sync.Mutex
	// pushing counts the pushes under way: the control server can ask
	// for the next before one it gave up on has ended.
	pushing int
	until   time.Time
}

// stopping reports whether a final push is under way or just succeeded,
// with mu held.
func (f *finalPush) stopping() bool {
	return f.pushing > 0 || f.clock.Now().Before(f.until)
}

// begin starts a push. The func it returns ends it with the push's error:
// after one that failed the server may go on running, so what was refused
// may start again.
func (f *finalPush) begin() func(error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pushing++
	return func(err error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.pushing--
		if err == nil {
			f.until = f.clock.Now().Add(finalPushHold)
		}
	}
}

// beginFinalPush ends the secrets refresh under way before a final push,
// and keeps another, and a run of the dotfiles, from starting until the
// func it returns is called with the push's error, or longer
// (finalPushHold).
func (a *Agent) beginFinalPush(ctx context.Context) func(error) {
	end := a.stop.begin()
	a.stopSecretsRefresh(ctx)
	return end
}
