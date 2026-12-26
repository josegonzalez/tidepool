package vms_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// The agent's waits for URLs it is told to wait for: it asks agentTries
// times, waiting the longer of what it is told and a backoff that
// doubles from agentBackoff to agentBackoffMax (its syncRetries,
// syncRetryMin and syncRetryMax).
const (
	agentTries      = 8
	agentBackoff    = time.Second
	agentBackoffMax = 30 * time.Second
)

// heldSweep is a sweep held at its listing of a home.
type heldSweep struct {
	entered, release, done chan struct{}
}

// sweeper is the control server's sweep loop (RunSyncSweep) on the fake
// clock, moved by the test: a sweep begins at once and then a
// SyncSweepInterval after the one before it ended, and one that measures
// a home takes takes. Time passes only through pass.
type sweeper struct {
	e     *syncEnv
	takes time.Duration
	// failing has object storage fail the sweeps' listings, so no home
	// is measured.
	failing atomic.Bool
	// due is when the next sweep begins; running is the sweep under way,
	// which ends at ends.
	due     time.Time
	running *heldSweep
	ends    time.Time
	// hold is the sweep that waits at its next listing.
	hold atomic.Pointer[heldSweep]
	// sweeps counts the sweeps begun, and long those that took takes.
	sweeps, long int
}

// newSweeper is a sweeper whose next sweep is due in half a
// SyncSweepInterval, as for a control server that began at another time
// than the push. It answers the fake object store's listings.
func newSweeper(e *syncEnv, takes time.Duration) *sweeper {
	sw := &sweeper{e: e, takes: takes, due: e.clock.Now().Add(vms.SyncSweepInterval / 2)}
	e.store.Fail = func(r *http.Request) int {
		if !r.URL.Query().Has("list-type") {
			return 0
		}
		if h := sw.hold.Swap(nil); h != nil {
			close(h.entered)
			<-h.release
		}
		if sw.failing.Load() {
			return http.StatusInternalServerError
		}
		return 0
	}
	e.t.Cleanup(sw.finish)
	return sw
}

// finish lets the sweep under way end.
func (sw *sweeper) finish() {
	if sw.running != nil {
		close(sw.running.release)
		<-sw.running.done
		sw.running = nil
	}
}

// pass moves the clock on by d, beginning and ending the sweeps that
// come due on the way.
func (sw *sweeper) pass(d time.Duration) {
	target := sw.e.clock.Now().Add(d)
	for {
		if sw.running != nil {
			if sw.ends.After(target) {
				break
			}
			sw.e.clock.Set(sw.ends)
			sw.finish()
			sw.due = sw.ends.Add(vms.SyncSweepInterval)
			continue
		}
		if sw.due.After(target) {
			break
		}
		sw.e.clock.Set(sw.due)
		sw.sweeps++
		h := &heldSweep{entered: make(chan struct{}), release: make(chan struct{}), done: make(chan struct{})}
		sw.hold.Store(h)
		go func() {
			defer close(h.done)
			if _, err := sw.e.svc.SweepSync(sw.e.ctx); err != nil {
				sw.e.t.Error(err)
			}
		}()
		select {
		case <-h.entered:
			// It measures a home, which takes a while.
			sw.long++
			sw.running, sw.ends = h, sw.due.Add(sw.takes)
		case <-h.done:
			// It had nothing to measure.
			sw.hold.Store(nil)
			sw.due = sw.due.Add(vms.SyncSweepInterval)
		}
	}
	sw.e.clock.Set(target)
}

// broker presigns as the server's agent does: told to wait for the
// home's measurement, it waits the longer of what it is told and its
// backoff, on the sweeper's clock, and asks again, agentTries times at
// most. It counts the waits in waits.
func (sw *sweeper) broker(id string, waits *int) homesync.Broker {
	return homesync.BrokerFunc(func(ctx context.Context, ops []homesync.Op) ([]homesync.Signed, error) {
		backoff := agentBackoff
		for i := 0; ; i++ {
			out, err := sw.e.svc.PresignSync(ctx, id, "", ops)
			ue, ok := errors.AsType[*vms.SyncUnmeasuredError](err)
			if !ok || i == agentTries-1 {
				return out, err
			}
			*waits++
			sw.pass(max(backoff, ue.RetryAfter))
			backoff = min(2*backoff, agentBackoffMax)
		}
	})
}

// slowUploads is a transport on which each blob's upload begins
// every later than the one before it, on the sweeper's clock.
type slowUploads struct {
	sw    *sweeper
	every time.Duration
	// after, when set, is called once the first upload was made.
	after func()
	puts  atomic.Int32
}

func (s *slowUploads) RoundTrip(r *http.Request) (*http.Response, error) {
	base := s.sw.e.http.Transport
	if r.Method != http.MethodPut || !strings.Contains(r.URL.Path, "/"+homesync.BlobsPrefix) {
		return base.RoundTrip(r)
	}
	s.sw.pass(s.every)
	resp, err := base.RoundTrip(r)
	if s.puts.Add(1) == 1 && s.after != nil {
		s.after()
	}
	return resp, err
}

// slowPush pushes root as the server's agent would, over tr and with
// b's URLs, and reports it.
func (e *syncEnv) slowPush(id, root string, b homesync.Broker, tr http.RoundTripper) (homesync.Result, error) {
	e.t.Helper()
	en := &homesync.Engine{Job: homesync.Job{Op: homesync.OpPush, Root: root, MaxBytes: 10 << 20, VMID: id},
		Broker: b, HTTP: &http.Client{Transport: tr}, Now: e.clock.Now}
	res, err := en.Run(e.ctx)
	rep := vms.SyncReport{Kind: homesync.OpPush, OK: err == nil, Result: res, Warnings: res.Warnings}
	if err != nil {
		rep.Error = err.Error()
	}
	if rerr := e.svc.ReportSync(e.ctx, id, rep); rerr != nil {
		e.t.Fatal(rerr)
	}
	return res, err
}

// slowHome is a home of three files.
func slowHome(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"a", "b", "c"} {
		writeFile(t, filepath.Join(root, name), "body of "+name)
	}
	return root
}

// TestSyncSlowPushFinishes pushes a home whose uploads take longer than
// its URLs live: object storage refuses the expired URLs, the control
// server holds off new ones until its sweep has measured the home, and
// the push waits for that and finishes (#255). It does so too when each
// measurement takes 40 seconds, most of the time between two sweeps.
func TestSyncSlowPushFinishes(t *testing.T) {
	t.Parallel()
	for name, takes := range map[string]time.Duration{"quick sweeps": 0, "sweeps of 40s": 40 * time.Second} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newSyncEnv(t)
			v := e.writer()
			root := slowHome(t)
			began := e.clock.Now()
			sw := newSweeper(e, takes)
			waits := 0
			// The second upload begins 20 seconds after its URL expired,
			// before the sweep that measures the home.
			tr := &slowUploads{sw: sw, every: 160 * time.Second}
			res, err := e.slowPush(v.ID, root, sw.broker(v.ID, &waits), tr)
			if err != nil || res.Files != 3 || res.Transferred != 3 || len(res.Warnings) != 0 {
				t.Fatalf("push = %+v, %v after %d waits and %d sweeps", res, err, waits, sw.sweeps)
			}
			// It ran past the URLs' life, was refused expired URLs and
			// waited for the home to be measured before it got new ones.
			if took := e.clock.Now().Sub(began); took <= vms.SyncURLTTL || waits == 0 || tr.puts.Load() <= 3 || sw.long == 0 {
				t.Errorf("the push took %s with %d waits, %d uploads and %d of %d sweeps measuring", took, waits, tr.puts.Load(),
					sw.long, sw.sweeps)
			}
			if st, err := e.svc.SyncStatusOf(e.ctx, v); err != nil || st.PushedAt.IsZero() || st.Error != "" {
				t.Errorf("status = %+v, %v", st, err)
			}
			// What it stored restores.
			sw.finish()
			r := e.server()
			e.lease(r.ID, true)
			dst := t.TempDir()
			if res, err := e.syncOp(r.ID, homesync.OpRestore, dst); err != nil || res.Files != 3 {
				t.Fatalf("restore = %+v, %v", res, err)
			}
			if b, _ := os.ReadFile(filepath.Join(dst, "c")); string(b) != "body of c" {
				t.Errorf("restored = %q", b)
			}
		})
	}
}

// TestSyncSlowPushGivesUp is that push while the control server can't
// measure the home: no new URLs are given, each ask is told to wait, and
// the push fails once the agent's tries are over rather than waiting for
// ever (#255).
func TestSyncSlowPushGivesUp(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	root := slowHome(t)
	sw := newSweeper(e, 0)
	waits := 0
	tr := &slowUploads{sw: sw, every: 160 * time.Second}
	// Object storage stops answering listings once the uploads began, so
	// the home can't be measured.
	tr.after = func() { sw.failing.Store(true) }
	res, err := e.slowPush(v.ID, root, sw.broker(v.ID, &waits), tr)
	if _, ok := errors.AsType[*vms.SyncUnmeasuredError](err); !ok || !strings.Contains(err.Error(), "expired before it was measured") {
		t.Fatalf("push = %+v, %v", res, err)
	}
	if waits != agentTries-1 || sw.long < waits-1 {
		t.Errorf("%d waits and %d of %d sweeps listing", waits, sw.long, sw.sweeps)
	}
	// Nothing new was presigned meanwhile, no manifest was stored, and
	// the push is recorded as failed.
	if _, ok := e.store.Get("tp/homes/" + vmstest.Ada + "/" + homesync.ManifestKey); ok {
		t.Error("a push that gave up stored its manifest")
	}
	if st, err := e.svc.SyncStatusOf(e.ctx, v); err != nil || !strings.Contains(st.Error, "expired before it was measured") {
		t.Errorf("status = %+v, %v", st, err)
	}
	// Once the home can be measured, the next push finishes.
	sw.failing.Store(false)
	waits = 0
	if res, err := e.slowPush(v.ID, root, sw.broker(v.ID, &waits), e.http.Transport); err != nil || res.Files != 3 {
		t.Errorf("next push = %+v, %v after %d waits", res, err, waits)
	}
}

// TestSyncUnmeasuredRetryAfter checks how long a presign held off for a
// measurement is told to wait: until the next sweep is due, an interval
// after the last ended, a second at least and an interval at most.
func TestSyncUnmeasuredRetryAfter(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	put := func(i int) []homesync.Op {
		return []homesync.Op{{Op: "PUT", Key: "blobs/" + strings.Repeat("0", 63) + string(rune('0'+i)), Size: 1}}
	}
	wait := func() time.Duration {
		t.Helper()
		_, err := e.svc.PresignSync(e.ctx, v.ID, "", put(1))
		ue, ok := errors.AsType[*vms.SyncUnmeasuredError](err)
		if !ok || !strings.HasPrefix(ue.Error(), "vms: URLs presigned") {
			// Not Fatal: a sweep's listing asks from the fake's goroutine.
			t.Errorf("presign = %v", err)
			return 0
		}
		return ue.RetryAfter
	}
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", put(0)); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(vms.SyncURLTTL)
	// No sweep has run yet.
	if d := wait(); d != vms.SyncSweepInterval {
		t.Errorf("before a sweep = %s", d)
	}
	// A sweep that takes 10 seconds and couldn't measure the home. A
	// presign while it runs waits an interval, as the sweep may go on for
	// a while, and the next sweep is due an interval after this one ended.
	var during time.Duration
	e.store.Fail = func(*http.Request) int {
		e.clock.Advance(5 * time.Second)
		during = wait()
		e.clock.Advance(5 * time.Second)
		return http.StatusInternalServerError
	}
	if n, err := e.svc.SweepSync(e.ctx); n != 0 || err != nil {
		t.Fatalf("sweep = %d, %v", n, err)
	}
	if during != vms.SyncSweepInterval {
		t.Errorf("during a sweep = %s", during)
	}
	e.store.Fail = nil
	e.clock.Advance(20 * time.Second)
	if d := wait(); d != 40*time.Second {
		t.Errorf("20s after a sweep = %s", d)
	}
	// One that is overdue asks again in a second.
	e.clock.Advance(2 * time.Minute)
	if d := wait(); d != time.Second {
		t.Errorf("overdue = %s", d)
	}
	// Deletes and reads go on meanwhile, and PUTs once it is measured.
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "DELETE", Key: put(1)[0].Key}}); err != nil {
		t.Errorf("delete while unmeasured = %v", err)
	}
	if n, err := e.svc.SweepSync(e.ctx); n != 1 || err != nil {
		t.Fatalf("sweep = %d, %v", n, err)
	}
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", put(1)); err != nil {
		t.Errorf("after the measurement = %v", err)
	}
}
