package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// losing is a control server that answers the restore reports with errs,
// one each, before it takes one, and lets only a holder whose report it
// took push.
func losing(c *syncControl, errs ...error) syncRequester {
	c.lease = gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter}
	return func(ctx context.Context, method, path string, body, out any) error {
		if path == "/agent/sync/report" && body.(gen.AgentSyncReport).Kind == gen.AgentSyncReportKindRestore {
			c.mu.Lock()
			if len(errs) > 0 {
				err := errs[0]
				errs = errs[1:]
				c.mu.Unlock()
				return err
			}
			c.lease.Ready = true
			c.mu.Unlock()
		}
		return c.req(ctx, method, path, body, out)
	}
}

// TestSyncLostRestoreReport: a restore whose report is lost is reported
// again until the control server takes it, so the server's pushes go on and
// its changes aren't lost.
func TestSyncLostRestoreReport(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Now())
	r := &fakeRunner{res: homesync.Result{Files: 1}}
	s, _ := newSyncer(r, clk)
	c := &syncControl{}
	s.configure(t.Context(), testSyncPlan("/home/ada"), losing(c, errors.New("connection reset"), &APIError{Status: http.StatusBadGateway},
		&APIError{Status: http.StatusTooManyRequests}), "vm-1")
	defer s.stop()
	done := make(chan error, 1)
	go func() {
		_, err := s.restore(t.Context())
		done <- err
	}()
	for ended := false; !ended; {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			ended = true
		case <-time.After(time.Millisecond):
			clk.Advance(time.Second)
		}
	}
	if pushed, err := s.pushIfHolder(t.Context(), true); !pushed || err != nil {
		t.Errorf("the push after the restore = %v, %v", pushed, err)
	}
	if n := len(r.ops()); n < 2 || r.ops()[1] == homesync.OpRestore {
		t.Errorf("jobs = %v, want one restore", r.ops())
	}
}

// TestSyncRefusedRestoreReport: a restore the control server doesn't count
// fails the step, which restores again.
func TestSyncRefusedRestoreReport(t *testing.T) {
	t.Parallel()
	s, _ := newSyncer(&fakeRunner{}, clock.NewFake(time.Now()))
	s.configure(t.Context(), testSyncPlan("/home/ada"), losing(&syncControl{}, &APIError{Status: http.StatusConflict, Code: "wrong_state"}), "vm-1")
	defer s.stop()
	if _, err := s.restore(t.Context()); err == nil || !strings.Contains(err.Error(), "reporting the restored home") {
		t.Errorf("a refused report = %v", err)
	}
	// One that can't be delivered before the step's time is up fails too.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	lose := losing(&syncControl{}, errors.New("connection reset"))
	s.configure(t.Context(), testSyncPlan("/home/ada"), func(c context.Context, method, path string, body, out any) error {
		if path == "/agent/sync/report" {
			cancel()
		}
		return lose(c, method, path, body, out)
	}, "vm-1")
	if _, err := s.restore(ctx); err == nil || !strings.Contains(err.Error(), "connection reset") {
		t.Errorf("an undelivered report = %v", err)
	}
}

// slowPush is a runner whose jobs last until end is closed.
type slowPush struct{ began, end chan struct{} }

func (p slowPush) Run(context.Context, homesync.Job, int, int, homesync.Broker) (homesync.Result, error) {
	p.began <- struct{}{}
	<-p.end
	return homesync.Result{}, nil
}

// serveFinal has the syncer serve the control server's request for a final
// push, and says whether it succeeded.
func serveFinal(t *testing.T, s *syncer) chan bool {
	done := make(chan bool, 1)
	a, b := net.Pipe()
	go s.serve(t.Context(), &tunnel.Stream{Conn: a})
	go func() {
		defer func() { _ = b.Close() }()
		dec, ok := frames(b), true
		for range 2 {
			var rep tunnel.Reply
			ok = dec(&rep) == nil && rep.OK && ok
		}
		done <- ok
	}()
	return done
}

// pushing is a syncer whose upgrades b holds off, whose pushes run, and
// only when the test says.
func pushing(t *testing.T, b *testBooter, clk clock.Clock) (*syncer, slowPush) {
	slow := slowPush{began: make(chan struct{}, 4), end: make(chan struct{})}
	s, _ := newSyncer(slow, clk)
	s.hold = b.holdPush
	c := &syncControl{lease: gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter, Ready: true}}
	s.configure(t.Context(), testSyncPlan("/home/ada"), c.req, "vm-1")
	s.stop()
	return s, slow
}

// upgradeWaits has an upgrade wait for the booter, and returns once it does.
func upgradeWaits(t *testing.T, b *testBooter) chan bool {
	claimed := make(chan bool, 1)
	go func() { claimed <- b.claimWhenIdle(t.Context()) }()
	eventually(t, "the upgrade's wait", func() bool {
		b.booter.mu.Lock()
		defer b.booter.mu.Unlock()
		return b.waiting > 0
	})
	return claimed
}

// TestUpgradeWaitsForAPush: an upgrade waits for the push of an interval
// under way, but no longer than maxPushHold, and meanwhile none starts.
func TestUpgradeWaitsForAPush(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Now())
	b := newBooter(t)
	s, slow := pushing(t, b, clk)
	push := func() chan bool {
		done := make(chan bool, 1)
		go func() {
			pushed, err := s.pushIfHolder(t.Context(), false)
			done <- pushed && err == nil
		}()
		return done
	}
	first := push()
	<-slow.began
	if b.claim() {
		t.Fatal("an upgrade cut a push short")
	}
	claimed := upgradeWaits(t, b)
	if <-push() {
		t.Error("a push started while an upgrade waits")
	}
	slow.end <- struct{}{}
	if !<-first || !<-claimed {
		t.Error("the push, or the upgrade after it, didn't go on")
	}
	b.release()

	// A push that doesn't end holds an upgrade only so long.
	last := push()
	<-slow.began
	clk.Advance(maxPushHold)
	eventually(t, "the upgrade", b.claim)
	close(slow.end)
	<-last
}

// TestUpgradeWaitsForAFinalPush: an upgrade that waits for a writer the
// final push ends waits for that push too, which goes on all the same when
// the upgrade came first.
func TestUpgradeWaitsForAFinalPush(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	s, slow := pushing(t, b, clock.NewFake(time.Now()))
	writer, ok := b.hold()
	if !ok {
		t.Fatal("no hold")
	}
	claimed := upgradeWaits(t, b)
	s.quiesce = func(context.Context) func(error) {
		writer()
		return func(error) {}
	}
	final := serveFinal(t, s)
	<-slow.began
	if b.claim() {
		t.Error("an upgrade cut the final push short")
	}
	close(slow.end)
	if !<-final || !<-claimed {
		t.Error("the final push, or the upgrade after it, didn't go on")
	}
	s.quiesce = nil
	if !<-serveFinal(t, s) {
		t.Error("no final push during an upgrade")
	}
}

// TestFinalPushAfterALostAnswer: a stop that ends a restore whose report
// arrived, but whose answer was lost, pushes the home, which is whole.
func TestFinalPushAfterALostAnswer(t *testing.T) {
	t.Parallel()
	r := &fakeRunner{}
	s, logs := newSyncer(r, clock.NewFake(time.Now()))
	c := &syncControl{lease: gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter}}
	s.configure(t.Context(), testSyncPlan("/home/ada"), func(ctx context.Context, method, path string, body, out any) error {
		err := c.req(ctx, method, path, body, out)
		if path == "/agent/sync/report" {
			c.mu.Lock()
			c.lease.Ready = true
			c.mu.Unlock()
			return errors.New("connection reset")
		}
		return err
	}, "vm-1")
	defer s.stop()
	ctx, stop := context.WithCancel(t.Context())
	restored := make(chan error, 1)
	go func() {
		_, err := s.restore(ctx)
		restored <- err
	}()
	eventually(t, "a lost answer", func() bool { return strings.Contains(logs.String(), "trying again") })
	s.quiesce = func(context.Context) func(error) {
		stop()
		return func(error) {}
	}
	if !<-serveFinal(t, s) {
		t.Error("the final push failed")
	}
	if err := <-restored; err == nil {
		t.Error("the restore went on")
	}
	if ops := r.ops(); len(ops) != 2 || ops[1] != homesync.OpPush {
		t.Errorf("jobs = %v, want a restore and a push", ops)
	}
}
