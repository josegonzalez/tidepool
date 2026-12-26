package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// TestMain runs the sync worker when the test binary is started as one,
// as ExecSyncRunner starts the agent's binary.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == HomeSyncCommand {
		os.Exit(RunHomeSync(context.Background()))
	}
	os.Exit(m.Run())
}

// fakeRunner records its jobs and answers with res and err.
type fakeRunner struct {
	mu   sync.Mutex
	jobs []homesync.Job
	res  homesync.Result
	err  error
}

func (f *fakeRunner) Run(ctx context.Context, job homesync.Job, uid, gid int, b homesync.Broker) (homesync.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jobs = append(f.jobs, job)
	return f.res, f.err
}

func (f *fakeRunner) ops() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, j := range f.jobs {
		out = append(out, j.Op)
	}
	return out
}

// syncControl answers the sync routes.
type syncControl struct {
	mu      sync.Mutex
	lease   gen.AgentSyncLease
	leaseFn func(take bool) (gen.AgentSyncLease, error)
	reports []gen.AgentSyncReport
	presign func(gen.AgentSyncPresignRequest) (gen.AgentSyncPresign, error)
}

func (c *syncControl) req(ctx context.Context, method, path string, body, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch path {
	case "/agent/sync/lease":
		l, err := c.lease, error(nil)
		if c.leaseFn != nil {
			l, err = c.leaseFn(body.(gen.AgentSyncLeaseRequest).Take)
		}
		if err != nil {
			return err
		}
		*out.(*gen.AgentSyncLease) = l
	case "/agent/sync/report":
		c.reports = append(c.reports, body.(gen.AgentSyncReport))
	case "/agent/sync/presign":
		p, err := c.presign(body.(gen.AgentSyncPresignRequest))
		if err != nil {
			return err
		}
		*out.(*gen.AgentSyncPresign) = p
	}
	return nil
}

func (c *syncControl) lastReport() gen.AgentSyncReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reports[len(c.reports)-1]
}

func newSyncer(r HomeSyncRunner, clk clock.Clock) (*syncer, *logtest.Buffer) {
	logs := &logtest.Buffer{}
	return &syncer{runner: r, clock: clk, log: slog.New(slog.NewTextHandler(logs, nil))}, logs
}

func testSyncPlan(home string) gen.AgentBootstrap {
	return gen.AgentBootstrap{Account: gen.AgentAccount{Login: "ada", Uid: 1000, Gid: 1000},
		Sync: &gen.AgentSyncPlan{Home: home, PushIntervalSeconds: 60, Excludes: []string{"node_modules/"}, MaxBytes: 1 << 20}}
}

func TestSyncRestoreStep(t *testing.T) {
	t.Parallel()
	r := &fakeRunner{res: homesync.Result{Files: 2, Bytes: 10, Transferred: 1}}
	s, _ := newSyncer(r, clock.NewFake(time.Now()))
	if _, err := s.restore(t.Context()); !errors.Is(err, errNoSyncPlan) {
		t.Errorf("no plan = %v", err)
	}
	c := &syncControl{lease: gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.configure(ctx, testSyncPlan("/home/ada"), c.req, "vm-1")
	defer s.stop()
	msg, err := s.restore(t.Context())
	if err != nil || !strings.Contains(msg, "restored 2 files") || !strings.Contains(msg, "holds the write lease") {
		t.Fatalf("restore = %q, %v", msg, err)
	}
	if rep := c.lastReport(); rep.Kind != gen.AgentSyncReportKindRestore || !rep.Ok || *rep.Files != 2 {
		t.Errorf("report = %+v", rep)
	}
	if j := r.jobs[0]; j.Root != "/home/ada" || j.VMID != "vm-1" || j.MaxBytes != 1<<20 || j.Excludes[0] != "node_modules/" {
		t.Errorf("job = %+v", j)
	}
	// A reader restores read-only.
	c.lease = gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleReader}
	if msg, _ := s.restore(t.Context()); !strings.Contains(msg, "read-only") {
		t.Errorf("reader = %q", msg)
	}
	// A new home.
	r.res = homesync.Result{New: true}
	if msg, _ := s.restore(t.Context()); !strings.Contains(msg, "is new") {
		t.Errorf("new = %q", msg)
	}
	// A holder with unpushed changes pushes them.
	c.lease = gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter, Unpushed: true, Ready: true}
	if msg, err := s.restore(t.Context()); err != nil || !strings.Contains(msg, "pushed the changes") || r.ops()[3] != homesync.OpPush {
		t.Errorf("unpushed = %q, %v (%v)", msg, err, r.ops())
	}
	// One whose push fails comes up all the same, keeping them.
	r.err = errors.New(strings.Repeat("e", 3000))
	if msg, err := s.restore(t.Context()); err != nil || !strings.Contains(msg, "couldn't push the changes") || len(msg) > 1024 {
		t.Errorf("failed unpushed = %q, %v", msg, err)
	}
	if rep := c.lastReport(); rep.Ok || len(*rep.Error) > 2048 {
		t.Errorf("failed report = %+v", rep)
	}
	c.lease = gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter}
	if _, err := s.restore(t.Context()); err == nil {
		t.Error("a failed restore succeeded")
	}
	c.leaseFn = func(bool) (gen.AgentSyncLease, error) { return gen.AgentSyncLease{}, errors.New("no lease") }
	if _, err := s.restore(t.Context()); err == nil || !strings.Contains(err.Error(), "write lease") {
		t.Errorf("lease = %v", err)
	}
	// An account without ids can't own the home.
	p := testSyncPlan("/home/ada")
	p.Account.Uid = 0
	s.configure(ctx, p, c.req, "vm-1")
	if _, err := s.restore(t.Context()); err == nil || !strings.Contains(err.Error(), "uid") {
		t.Errorf("root = %v", err)
	}
}

// TestSyncRestoreNotesNew: the restore says whether the home is new for
// the home_seed step, and only the writer's can be: a reader, as a
// snapshot_copy one, never pushes what it would seed.
func TestSyncRestoreNotesNew(t *testing.T) {
	t.Parallel()
	r := &fakeRunner{}
	s, _ := newSyncer(r, clock.NewFake(time.Now()))
	var notes []bool
	s.noteNew = func(isNew, writer bool) { notes = append(notes, isNew && writer) }
	c := &syncControl{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.configure(ctx, testSyncPlan("/home/ada"), c.req, "vm-1")
	defer s.stop()
	for _, tc := range []struct {
		lease gen.AgentSyncLease
		isNew bool
		want  bool
	}{
		{gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter}, true, true},
		{gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter}, false, false},
		{gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleReader}, true, false},
		{gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter, Unpushed: true, Ready: true}, true, false},
	} {
		notes = nil
		c.lease, r.res = tc.lease, homesync.Result{New: tc.isNew}
		if _, err := s.restore(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(notes) != 1 || notes[0] != tc.want {
			t.Errorf("%+v new %v: notes %v", tc.lease, tc.isNew, notes)
		}
	}
	// A restore that fails says nothing.
	notes = nil
	c.lease, r.err = gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter}, errors.New("down")
	if _, err := s.restore(t.Context()); err == nil || len(notes) != 0 {
		t.Errorf("failed restore = %v, notes %v", err, notes)
	}
}

// tickerClock is a fake clock that says when a ticker is made, and with
// what interval.
type tickerClock struct {
	*clock.Fake
	made chan time.Duration
}

func (c tickerClock) NewTicker(d time.Duration) clock.Ticker {
	t := c.Fake.NewTicker(d)
	c.made <- d
	return t
}

func TestSyncPushes(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Now())
	tc := tickerClock{Fake: clk, made: make(chan time.Duration, 4)}
	r := &fakeRunner{res: homesync.Result{Files: 1, Warnings: []string{strings.Repeat("w", 600)}}}
	s, logs := newSyncer(r, tc)
	if _, err := s.pushIfHolder(t.Context(), false); !errors.Is(err, errNoSyncPlan) {
		t.Errorf("no plan = %v", err)
	}
	c := &syncControl{lease: gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter, Ready: true}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.configure(ctx, testSyncPlan("/home/ada"), c.req, "vm-1")
	// The same plan keeps the loop; a new interval starts another.
	s.configure(ctx, testSyncPlan("/home/ada"), c.req, "vm-1")
	p := testSyncPlan("/home/ada")
	p.Sync.PushIntervalSeconds = 120
	s.configure(ctx, p, c.req, "vm-1")
	// Advance only once both loops have made their tickers and the first
	// has stopped its own, so the tick reaches the second loop and the
	// stopped one can't push.
	made := map[time.Duration]bool{}
	for range 2 {
		select {
		case d := <-tc.made:
			made[d] = true
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for the loops' tickers, got %v", made)
		}
	}
	if !made[time.Minute] || !made[2*time.Minute] {
		t.Fatalf("tickers = %v", made)
	}
	eventually(t, "the first loop to stop", func() bool { return clk.Waiters() == 1 })
	clk.Advance(2 * time.Minute)
	eventually(t, "a periodic push", func() bool { c.mu.Lock(); defer c.mu.Unlock(); return len(c.reports) == 1 })
	if rep := c.lastReport(); rep.Kind != gen.AgentSyncReportKindPush || len((*rep.Warnings)[0]) > 512 {
		t.Errorf("report = %+v", rep)
	}
	// A failed push is logged.
	r.mu.Lock()
	r.err = errors.New("boom")
	r.mu.Unlock()
	clk.Advance(2 * time.Minute)
	eventually(t, "a failed push", func() bool { return strings.Contains(logs.String(), "pushing the sync home failed") })
	// A reader, or a holder whose restore isn't done, doesn't push.
	c.mu.Lock()
	c.lease = gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter}
	c.mu.Unlock()
	if pushed, err := s.pushIfHolder(t.Context(), false); pushed || err != nil {
		t.Errorf("not ready = %v, %v", pushed, err)
	}
	c.mu.Lock()
	c.leaseFn = func(bool) (gen.AgentSyncLease, error) { return gen.AgentSyncLease{}, errors.New("down") }
	c.mu.Unlock()
	if _, err := s.pushIfHolder(t.Context(), false); err == nil {
		t.Error("a lease error pushed")
	}
	// A plan without a sync home stops the loop.
	s.configure(ctx, gen.AgentBootstrap{}, c.req, "vm-1")
	s.mu.Lock()
	looping := s.loop != nil
	s.mu.Unlock()
	if looping {
		t.Error("the loop runs without a sync home")
	}
	s.stop()
}

func TestSyncServesPushStreams(t *testing.T) {
	t.Parallel()
	r := &fakeRunner{}
	s, _ := newSyncer(r, clock.NewFake(time.Now()))
	c := &syncControl{lease: gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter, Ready: true}}
	s.configure(t.Context(), testSyncPlan("/home/ada"), c.req, "vm-1")
	defer s.stop()
	for _, fail := range []error{nil, errors.New("disk full")} {
		r.mu.Lock()
		r.err = fail
		r.mu.Unlock()
		a, b := net.Pipe()
		// The refresh handler passes sync streams to the syncer.
		go refreshStreams{sync: s.serve}.ServeStream(t.Context(), tunnel.Header{Type: tunnel.TypeSync}, &tunnel.Stream{Conn: a})
		var replies []tunnel.Reply
		dec := frames(b)
		for range 2 {
			var rep tunnel.Reply
			if err := dec(&rep); err != nil {
				t.Fatal(err)
			}
			replies = append(replies, rep)
		}
		_ = b.Close()
		if !replies[0].OK || replies[1].OK != (fail == nil) || (fail != nil && replies[1].Error != "disk full") {
			t.Errorf("replies = %+v", replies)
		}
	}
	// The control server asks before a stop or terminate: its pushes are
	// final ones, which an interval's push isn't.
	if _, err := s.pushIfHolder(t.Context(), false); err == nil {
		t.Error("the runner's failure wasn't the push's")
	}
	r.mu.Lock()
	var finals []bool
	for _, j := range r.jobs {
		finals = append(finals, j.Final)
	}
	r.mu.Unlock()
	if !slices.Equal(finals, []bool{true, true, false}) {
		t.Errorf("final pushes = %v", finals)
	}
	// A stream that can't be accepted ends.
	a, b := net.Pipe()
	_ = b.Close()
	s.serve(t.Context(), &tunnel.Stream{Conn: a})
}

// frames reads the stream's length-prefixed JSON frames.
func frames(c net.Conn) func(v any) error {
	return func(v any) error {
		var n [2]byte
		if _, err := ioReadFull(c, n[:]); err != nil {
			return err
		}
		b := make([]byte, int(n[0])<<8|int(n[1]))
		if _, err := ioReadFull(c, b); err != nil {
			return err
		}
		return json.Unmarshal(b, v)
	}
}

func ioReadFull(c net.Conn, b []byte) (int, error) {
	got := 0
	for got < len(b) {
		n, err := c.Read(b[got:])
		got += n
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

func TestSyncBroker(t *testing.T) {
	t.Parallel()
	s, _ := newSyncer(&fakeRunner{}, clock.NewFake(time.Now()))
	var got gen.AgentSyncPresignRequest
	c := &syncControl{presign: func(in gen.AgentSyncPresignRequest) (gen.AgentSyncPresign, error) {
		got = in
		return gen.AgentSyncPresign{Urls: []gen.AgentSyncSigned{{Method: "PUT", Url: "u1"}, {Method: "GET", Url: "u2"}}}, nil
	}}
	b := s.broker(c.req)
	out, err := b.Presign(t.Context(), []homesync.Op{{Op: "PUT", Key: "blobs/x", Size: 3}, {Op: "LIST", Key: "blobs/", After: "k"}})
	if err != nil || len(out) != 2 || out[1].URL != "u2" {
		t.Fatalf("presign = %+v, %v", out, err)
	}
	if *got.Ops[0].Size != 3 || got.Ops[0].After != nil || got.Ops[1].Size != nil || *got.Ops[1].After != "k" {
		t.Errorf("request = %+v", got)
	}
	c.presign = func(gen.AgentSyncPresignRequest) (gen.AgentSyncPresign, error) {
		return gen.AgentSyncPresign{}, errors.New("not the lease holder")
	}
	if _, err := b.Presign(t.Context(), []homesync.Op{{Op: "GET", Key: "manifest.json"}}); err == nil {
		t.Error("a refused presign succeeded")
	}
}

func TestSyncRestoreStepFunc(t *testing.T) {
	t.Parallel()
	b := &booter{syncRestore: func(context.Context) (string, error) { return "ok", nil }}
	f, timeout := b.stepFunc(gen.SyncRestore, gen.AgentBootstrap{})
	if msg, _ := f(t.Context()); msg.String() != "ok" || timeout != syncRestoreTimeout {
		t.Errorf("step = %q %s", msg, timeout)
	}
}

// TestExecSyncRunner runs a push and a restore in a worker process (this
// test binary, as `home-sync`) against a fake object store.
func TestSyncRetriesRateLimits(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Now())
	limited := &APIError{Status: http.StatusTooManyRequests, RetryAfter: 3 * time.Second}
	// Retry-After counts while it is longer than the doubling backoff.
	var mu sync.Mutex
	calls := 0
	req := retryLimited(clk, func(context.Context, string, string, any, any) error {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls < 3 {
			return limited
		}
		return nil
	})
	done := make(chan error, 1)
	// waiting returns once the request waits on clk for its next try. A
	// request that ended instead, or one that isn't waiting within a
	// minute, fails the test rather than leaving it to wait for a timer
	// that never comes.
	waiting := func(clk *clock.Fake) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		blocked := make(chan error, 1)
		go func() { blocked <- clk.BlockUntil(ctx, 1) }()
		select {
		case err := <-blocked:
			if err != nil {
				t.Fatalf("the request isn't waiting to retry: %v", err)
			}
		case err := <-done:
			t.Fatalf("the request ended before its retries did: %v", err)
		}
	}
	go func() { done <- req(t.Context(), http.MethodPost, "/agent/sync/presign", nil, nil) }()
	for _, wait := range []time.Duration{3 * time.Second, 3 * time.Second} {
		waiting(clk)
		clk.Advance(wait)
	}
	if err := <-done; err != nil || calls != 3 {
		t.Errorf("err = %v after %d calls", err, calls)
	}
	// Other errors aren't retried, and a limit that lasts gives up.
	other := errors.New("refused")
	if err := retryLimited(clk, func(context.Context, string, string, any, any) error { return other })(t.Context(), "", "", nil,
		nil); !errors.Is(err, other) {
		t.Errorf("other = %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cclk := clock.NewFake(time.Now())
	go func() {
		done <- retryLimited(cclk, func(context.Context, string, string, any, any) error { return limited })(ctx, "", "", nil, nil)
	}()
	waiting(cclk)
	cancel()
	if err := <-done; !errors.Is(err, limited) {
		t.Errorf("cancelled = %v", err)
	}
	lclk := clock.NewFake(time.Now())
	var tries atomic.Int32
	go func() {
		done <- retryLimited(lclk, func(context.Context, string, string, any, any) error {
			tries.Add(1)
			return limited
		})(t.Context(), "", "", nil, nil)
	}()
	// Each wait is advanced by exactly its length. Advancing by more lets
	// the request's next wait, when it starts while the clock is still
	// advancing, end in the same Advance, so the request runs out of
	// tries before the test has seen each of its waits.
	backoff := syncRetryMin
	for range syncRetries - 1 {
		waiting(lclk)
		lclk.Advance(max(backoff, limited.RetryAfter))
		backoff = min(backoff*2, syncRetryMax)
	}
	if err := <-done; !errors.Is(err, limited) || tries.Load() != syncRetries {
		t.Errorf("lasting = %v after %d tries", err, tries.Load())
	}
}

func TestExecSyncRunner(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	store := objstoretest.New(t, nil)
	cl, err := objstore.New(store.Config(), time.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	broker := homesync.BrokerFunc(func(ctx context.Context, ops []homesync.Op) ([]homesync.Signed, error) {
		out := make([]homesync.Signed, len(ops))
		for i, op := range ops {
			m, u, err := cl.Presign(op.Op, "h/"+op.Key, op.After, op.Size, time.Minute)
			if err != nil {
				return nil, err
			}
			out[i] = homesync.Signed{Method: m, URL: u}
		}
		return out, nil
	})
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "a.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := ExecSyncRunner{Executable: exe}
	res, err := r.Run(t.Context(), homesync.Job{Op: homesync.OpPush, Root: home}, os.Getuid(), os.Getgid(), broker)
	if err != nil || res.Files != 1 {
		t.Fatalf("push = %+v, %v", res, err)
	}
	other := t.TempDir()
	if res, err := r.Run(t.Context(), homesync.Job{Op: homesync.OpRestore, Root: other}, os.Getuid(), os.Getgid(), broker); err != nil || res.Files != 1 {
		t.Fatalf("restore = %+v, %v", res, err)
	}
	if b, _ := os.ReadFile(filepath.Join(other, "a.txt")); string(b) != "hello" {
		t.Errorf("restored %q", b)
	}
	// A failing job says why.
	store.Fail = func(*http.Request) int { return http.StatusForbidden }
	if _, err := r.Run(t.Context(), homesync.Job{Op: homesync.OpRestore, Root: other}, 0, 0, broker); err == nil {
		t.Error("a failed restore succeeded")
	}
	if _, err := (ExecSyncRunner{}).Run(t.Context(), homesync.Job{}, 0, 0, broker); err == nil {
		t.Error("no executable ran")
	}
	if _, err := (ExecSyncRunner{Executable: filepath.Join(home, "nope")}).Run(t.Context(), homesync.Job{Root: home}, 0, 0, broker); err == nil {
		t.Error("a missing executable ran")
	}
	// The worker's stderr is kept to a bound.
	lb := limitedBuffer{b: &bytes.Buffer{}, n: 3}
	if n, _ := lb.Write([]byte("hello")); n != 5 || lb.b.String() != "hel" {
		t.Errorf("limited = %d %q", n, lb.b.String())
	}
	_, _ = lb.Write([]byte("more"))
	if lb.b.String() != "hel" {
		t.Errorf("limited = %q", lb.b.String())
	}
}

// TestSyncPushGivesUpUnmeasured pushes a home while the control server
// keeps answering that it waits to be measured, as when its sweep keeps
// failing: the agent asks again after each wait it is told, for its
// bounded tries, and then the push fails instead of waiting for ever
// (#255).
func TestSyncPushGivesUpUnmeasured(t *testing.T) {
	t.Parallel()
	store := objstoretest.New(t, nil)
	cl, err := objstore.New(store.Config(), time.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	unmeasured := &APIError{Status: http.StatusTooManyRequests, Code: "sync_unmeasured", RetryAfter: time.Minute}
	var asks atomic.Int32
	c := &syncControl{presign: func(in gen.AgentSyncPresignRequest) (gen.AgentSyncPresign, error) {
		var out gen.AgentSyncPresign
		for _, op := range in.Ops {
			if op.Op == gen.AgentSyncOpOpPUT {
				asks.Add(1)
				return out, unmeasured
			}
			after := ""
			if op.After != nil {
				after = *op.After
			}
			m, u, err := cl.Presign(string(op.Op), "h/"+op.Key, after, -1, time.Minute)
			if err != nil {
				return out, err
			}
			out.Urls = append(out.Urls, gen.AgentSyncSigned{Method: m, Url: u})
		}
		return out, nil
	}}
	clk := clock.NewFake(time.Now())
	s, _ := newSyncer(&fakeRunner{}, clk)
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "a.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	en := &homesync.Engine{Job: homesync.Job{Op: homesync.OpPush, Root: home, VMID: "vm1"}, Broker: s.broker(retryLimited(clk, c.req)),
		HTTP: &http.Client{Transport: tr}}
	done := make(chan error, 1)
	go func() {
		_, err := en.Run(t.Context())
		done <- err
	}()
	// Each wait is the minute the control server said, and is advanced
	// by exactly that. A push that ended early, or one that isn't waiting
	// within a minute, fails the test rather than hanging it.
	for range syncRetries - 1 {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		blocked := make(chan error, 1)
		go func() { blocked <- clk.BlockUntil(ctx, 1) }()
		select {
		case err := <-blocked:
			cancel()
			if err != nil {
				t.Fatalf("the push isn't waiting to ask again: %v", err)
			}
		case err := <-done:
			cancel()
			t.Fatalf("the push ended before its tries did: %v", err)
		}
		clk.Advance(unmeasured.RetryAfter)
	}
	if err := <-done; !errors.Is(err, unmeasured) || asks.Load() != syncRetries {
		t.Errorf("push = %v after %d asks", err, asks.Load())
	}
	if keys := store.Keys(""); len(keys) != 0 {
		t.Errorf("a push that gave up stored %v", keys)
	}
}
