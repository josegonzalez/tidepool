package agent

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// secretsRefreshTimeout bounds a refresh of the server's secrets the
// control server asked for (§7.19.2): the plan's read and the step.
const secretsRefreshTimeout = 2 * time.Minute

// startSecrets answers a secrets stream: it starts the refresh of the
// server's secrets the header names and says so, or says one is under
// way. A stream that only asks says whether one is. As a run of the
// dotfiles (startDotfiles), the refresh isn't the stream's: it goes on
// when the stream or its tunnel ends, on a limit of its own, and
// reports its end in a secrets message (secretsRefresh). An upgrade
// waits for it, and none starts while an upgrade may replace the
// process, or once a stop's final push began (finalPush). The bootstrap's secrets step and a refresh run one at a
// time.
func (a *Agent) startSecrets(_ context.Context, h tunnel.Header) tunnel.DotfilesAnswer {
	o := a.boot.steps.owner
	if h.Probe {
		if !o.secMu.TryLock() {
			return tunnel.DotfilesAnswer{Busy: true}
		}
		o.secMu.Unlock()
		// A refresh whose end is being sent, or that no tunnel took
		// yet, isn't over for the control server: the end goes out now,
		// and the next answer names the refresh and how it ended, as the
		// end may still be on its way.
		if !a.secEndMu.TryLock() {
			return tunnel.DotfilesAnswer{Busy: true}
		}
		defer a.secEndMu.Unlock()
		if a.flushSecretsEnd() {
			return tunnel.DotfilesAnswer{Busy: true}
		}
		return a.secLast
	}
	if id := a.seedID.Load(); id == nil {
		return tunnel.DotfilesAnswer{Error: "the agent has no identity yet"}
	}
	life := a.life.Load()
	if life == nil || (*life).Err() != nil {
		return tunnel.DotfilesAnswer{Error: "the agent is stopping"}
	}
	a.stop.mu.Lock()
	defer a.stop.mu.Unlock()
	if a.stop.stopping() {
		return tunnel.DotfilesAnswer{Error: stoppingError}
	}
	release, ok := a.boot.hold()
	if !ok {
		return tunnel.DotfilesAnswer{Error: "the agent is upgrading; try again in a moment"}
	}
	if !o.secMu.TryLock() {
		release()
		return tunnel.DotfilesAnswer{Busy: true}
	}
	ctx, cancel := context.WithCancelCause(*life)
	run := &secretsRun{cancel: cancel, done: make(chan struct{})}
	a.secRun.Store(run)
	a.dots.Go(func() {
		defer release()
		defer cancel(nil)
		defer close(run.done)
		// The next refresh may have started by then.
		defer a.secRun.CompareAndSwap(run, nil)
		end, last := a.secretsRefresh(ctx, h.Run)
		// The refresh is over for the control server once it has the end,
		// so another may start before anything can send it, which takes
		// secEndMu.
		a.secEndMu.Lock()
		a.secEnd, a.secLast = end, last
		o.secMu.Unlock()
		a.secEndMu.Unlock()
		a.sendSecretsEnd()
	})
	return tunnel.DotfilesAnswer{Started: true}
}

// secretsRun is a refresh under way: what stops it, and done, closed
// once it ended.
type secretsRun struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
}

// errStopping ends a refresh as the server is about to stop.
var errStopping = errors.New("the server is stopping")

// stopSecretsRefresh ends the refresh under way, and waits for it to
// end, or for ctx: a home about to be unmounted, or pushed for the last
// time, is written no more.
func (a *Agent) stopSecretsRefresh(ctx context.Context) {
	run := a.secRun.Load()
	if run == nil {
		return
	}
	run.cancel(errStopping)
	select {
	case <-run.done:
	case <-ctx.Done():
	}
}

// secretsRefresh reads the plan again, so refs changed or removed since
// the server started apply, and runs the secrets step with it, on its
// own limit, and returns how it ended with the run's id, as a message and
// as the answer to a probe: the secrets fetched and skipped, by name and
// store, never a value. A failure to fetch changes nothing: the step
// writes nothing until every ref it needs was fetched. One while it writes
// leaves the variables as they were, and may leave some files with their
// new values (fetchSecrets).
func (a *Agent) secretsRefresh(ctx context.Context, run int64) ([]byte, tunnel.DotfilesAnswer) {
	ctx, cancel := context.WithTimeout(ctx, secretsRefreshTimeout)
	defer cancel()
	detail, err := a.refreshSecrets(ctx)
	if err != nil && errors.Is(context.Cause(ctx), errStopping) {
		err = errStopping
	}
	status := gen.BootstrapStatusSucceeded
	if err != nil {
		status, detail = gen.BootstrapStatusFailed, "the secrets weren't refreshed: "+strings.ReplaceAll(err.Error(), "\n", " ")
	}
	// Nothing in it is a value, but what a store or a command said is
	// masked as a dotfiles run's is, the new values among the secrets.
	if acct := a.account.Load(); acct != nil {
		detail = maskSecrets(detail, a.boot.steps.owner.secretValues(*acct))
	}
	end := fit(tunnel.MaxSecretsBody, keepStart(detail, maxStepOutput), "", func(d string) any {
		return gen.AgentSecretsMessage{Run: run, Status: status, Detail: &d}
	})
	return end, tunnel.DotfilesAnswer{Ended: run, Status: string(status)}
}

// refreshSecrets reads the plan and runs its secrets step. A network
// home's mount is held while it runs, so nothing is written where the
// home isn't mounted, as after an unmount for a stop.
func (a *Agent) refreshSecrets(ctx context.Context) (string, error) {
	id := a.seedID.Load()
	p, err := a.readPlan(ctx, *id)
	if errors.Is(err, errNoPlan) {
		return "", errors.New("the control server has no plan for this server")
	}
	if err != nil {
		return "", err
	}
	if p.Account.Login == "" {
		return "", errors.New("the server has no owner's account yet")
	}
	a.account.Store(&p.Account)
	if nh := p.NetworkHome; nh != nil {
		a.homes.op.Lock()
		defer a.homes.op.Unlock()
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if a.homes.currentMode() != string(gen.AgentNetworkHomeModeLocal) {
			if ok, err := a.boot.steps.mounted(nh.Home); err != nil {
				return "", err
			} else if !ok {
				return "", errors.New("the network home isn't mounted")
			}
		}
	}
	return a.boot.steps.fetchSecrets(ctx, p, true)
}

// sendSecretsEnd sends the end of a refresh no tunnel took yet: as the
// refresh ends, or later when the tunnel was down then.
func (a *Agent) sendSecretsEnd() {
	a.secEndMu.Lock()
	defer a.secEndMu.Unlock()
	a.flushSecretsEnd()
}

// flushSecretsEnd sends the end no tunnel took yet, with secEndMu held,
// and reports whether there was one.
func (a *Agent) flushSecretsEnd() bool {
	if a.secEnd == nil {
		return false
	}
	if a.out.sendRaw(tunnel.MessageSecrets, a.secEnd) {
		a.secEnd = nil
	}
	return true
}
