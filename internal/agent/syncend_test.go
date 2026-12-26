package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// stoppedWorker is a syncer whose real workers push a home with one file
// to a fake object store, and whose first one is stopped, as its owner can
// with SIGSTOP, once it asks for the URL to store that file. stopped is
// closed then.
func stoppedWorker(t *testing.T, clk clock.Clock) (s *syncer, c *syncControl, stopped chan struct{}) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	store := objstoretest.New(t, nil)
	cl, err := objstore.New(store.Config(), time.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir, home := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "a.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	script, pids := filepath.Join(dir, "worker"), filepath.Join(dir, "pids")
	exectest.Write(t, script, fmt.Sprintf("#!/bin/sh\necho $$ >> '%s'\nexec '%s' \"$@\"\n", pids, exe))
	stopped = make(chan struct{})
	var once sync.Once
	c = writerLease()
	c.presign = func(in gen.AgentSyncPresignRequest) (gen.AgentSyncPresign, error) {
		var out gen.AgentSyncPresign
		for _, op := range in.Ops {
			after, size := "", int64(-1)
			if op.After != nil {
				after = *op.After
			}
			if op.Size != nil {
				size = *op.Size
				once.Do(func() {
					b, _ := os.ReadFile(pids)
					pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
					if pid < 2 || syscall.Kill(pid, syscall.SIGSTOP) != nil {
						t.Errorf("stopping the worker %q failed", b)
					}
					close(stopped)
				})
			}
			m, u, err := cl.Presign(string(op.Op), "h/"+op.Key, after, size, time.Minute)
			if err != nil {
				return out, err
			}
			out.Urls = append(out.Urls, gen.AgentSyncSigned{Method: m, Url: u})
		}
		return out, nil
	}
	s, _ = newSyncer(ExecSyncRunner{Executable: script}, clk)
	s.configure(t.Context(), testSyncPlan(home), c.req, "vm-1")
	s.stop()
	return s, c, stopped
}

// TestFinalPushEndsAStoppedWorker: the push before a stop or terminate
// ends the interval's push whose worker the owner stopped, and then pushes
// the home itself.
func TestFinalPushEndsAStoppedWorker(t *testing.T) {
	t.Parallel()
	s, c, stopped := stoppedWorker(t, clock.Real{})
	interval := make(chan error, 1)
	go func() {
		_, err := s.pushIfHolder(t.Context(), false)
		interval <- err
	}()
	within(t, "the stopped worker", stopped)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if pushed, err := s.pushIfHolder(ctx, true); !pushed || err != nil {
		t.Errorf("the final push = %v, %v", pushed, err)
	}
	if err := within(t, "the interval's push", interval); err == nil {
		t.Error("the interval's push succeeded")
	}
	if rep := c.lastReport(); !rep.Ok || *rep.Files != 1 {
		t.Errorf("the report = %+v", rep)
	}
}

// TestFinalPushEndsTheIntervalsFirst: the interval's push ends before the
// wait for what writes into the home, not after it.
func TestFinalPushEndsTheIntervalsFirst(t *testing.T) {
	t.Parallel()
	s, _, stopped := stoppedWorker(t, clock.Real{})
	interval := make(chan error, 1)
	go func() {
		_, err := s.pushIfHolder(t.Context(), false)
		interval <- err
	}()
	within(t, "the stopped worker", stopped)
	s.quiesce = func(context.Context) func(error) {
		if err := within(t, "the interval's push", interval); !errors.Is(err, errFinalPush) {
			t.Errorf("the interval's push = %v", err)
		}
		return func(error) {}
	}
	if !within(t, "the final push", serveFinal(t, s)) {
		t.Error("the final push failed")
	}
}

// TestStalledPushEnds: an interval's push whose worker gets nowhere is
// ended after pushStall, reported as such, and the next one pushes.
func TestStalledPushEnds(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Now())
	s, c, stopped := stoppedWorker(t, clk)
	interval := make(chan error, 1)
	go func() {
		_, err := s.pushIfHolder(t.Context(), false)
		interval <- err
	}()
	within(t, "the stopped worker", stopped)
	var err error
	// The answer to the worker's last question counts too, and may come
	// after an advance.
	eventually(t, "the push's end", func() bool {
		clk.Advance(pushStall)
		select {
		case err = <-interval:
			return true
		default:
			return false
		}
	})
	if !errors.Is(err, errPushStalled) {
		t.Errorf("the stopped push = %v", err)
	}
	if rep := c.lastReport(); rep.Ok || !strings.Contains(*rep.Error, "got nowhere for 10m0s") {
		t.Errorf("the report = %+v", rep)
	}
	if pushed, err := s.pushIfHolder(t.Context(), false); !pushed || err != nil {
		t.Errorf("the next push = %v, %v", pushed, err)
	}
}

// movingRunner is a worker that gets on for as long as the test says.
type movingRunner struct{ gotOn, moved chan struct{} }

func (r movingRunner) Run(ctx context.Context, job homesync.Job, _, _ int, _ homesync.Broker) (homesync.Result, error) {
	for range r.gotOn {
		if ctx.Err() != nil {
			return homesync.Result{}, ctx.Err()
		}
		if job.OnProgress != nil {
			job.OnProgress()
		}
		r.moved <- struct{}{}
	}
	return homesync.Result{}, nil
}

// TestLongPushGoesOn: a push that gets on takes as long as it needs, and
// one never begins beside a final push.
func TestLongPushGoesOn(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Now())
	r := movingRunner{gotOn: make(chan struct{}), moved: make(chan struct{}, 1<<16)}
	s, _ := newSyncer(r, clk)
	s.configure(t.Context(), testSyncPlan("/home/ada"), writerLease().req, "vm-1")
	s.stop()
	push := func(final bool) chan error {
		done := make(chan error, 1)
		go func() {
			_, err := s.pushIfHolder(t.Context(), final)
			done <- err
		}()
		return done
	}
	long := push(false)
	for range 20 {
		r.gotOn <- struct{}{}
		<-r.moved
		clk.Advance(pushStall - time.Second)
	}
	r.gotOn <- struct{}{}
	<-r.moved
	final := push(true)
	// The final push ends it as it next looks.
	eventually(t, "the long push's end", func() bool {
		select {
		case r.gotOn <- struct{}{}:
			return false
		case <-r.moved:
			return false
		case err := <-long:
			if !errors.Is(err, errFinalPush) {
				t.Errorf("the long push = %v", err)
			}
			return true
		}
	})
	if err := within(t, "a push beside the final one", push(false)); !errors.Is(err, errFinalPush) {
		t.Errorf("a push beside the final one = %v", err)
	}
	close(r.gotOn)
	if err := within(t, "the final push", final); err != nil {
		t.Errorf("the final push = %v", err)
	}
}

// finishingRunner is a worker that asks for a URL for op, says so, and
// then ends when the test lets it, or when it is killed. refused gets the
// answer when it asks for another URL.
type finishingRunner struct {
	op      homesync.Op
	asked   chan struct{}
	finish  chan struct{}
	refused chan error
}

func (r finishingRunner) Run(ctx context.Context, job homesync.Job, _, _ int, b homesync.Broker) (homesync.Result, error) {
	if job.Final {
		return homesync.Result{}, nil
	}
	if _, err := b.Presign(ctx, []homesync.Op{r.op}); err != nil {
		return homesync.Result{}, err
	}
	close(r.asked)
	select {
	case <-r.finish:
	case <-ctx.Done():
		return homesync.Result{}, ctx.Err()
	}
	_, err := b.Presign(ctx, []homesync.Op{{Op: objstore.OpDelete, Key: "blobs/x"}})
	r.refused <- err
	return homesync.Result{}, nil
}

// TestFinishingWorkerGetsAMoment: a worker that is storing its manifest or
// deleting files when a final push ends its push may finish that, gets no
// further URL, and is killed after finishWait; any other is killed at once.
func TestFinishingWorkerGetsAMoment(t *testing.T) {
	t.Parallel()
	manifest := homesync.Op{Op: objstore.OpPut, Key: homesync.ManifestKey}
	for name, tc := range map[string]struct {
		op homesync.Op
		// finishes is whether it ends by itself, and killed whether
		// it is killed.
		finishes, killed bool
	}{
		"manifest":      {manifest, true, false},
		"delete":        {homesync.Op{Op: objstore.OpDelete, Key: "blobs/x"}, true, false},
		"manifest hung": {manifest, false, true},
		"file":          {homesync.Op{Op: objstore.OpPut, Key: "blobs/x"}, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clk := clock.NewFake(time.Now())
			r := finishingRunner{op: tc.op, asked: make(chan struct{}), finish: make(chan struct{}), refused: make(chan error, 1)}
			s, _ := newSyncer(r, clk)
			c := writerLease()
			c.presign = func(gen.AgentSyncPresignRequest) (gen.AgentSyncPresign, error) {
				return gen.AgentSyncPresign{}, nil
			}
			s.configure(t.Context(), testSyncPlan("/home/ada"), func(ctx context.Context, method, path string, body, out any) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				return c.req(ctx, method, path, body, out)
			}, "vm-1")
			s.stop()
			interval := make(chan error, 1)
			go func() {
				_, err := s.pushIfHolder(t.Context(), false)
				interval <- err
			}()
			within(t, "the worker's question", r.asked)
			final := make(chan error, 1)
			go func() {
				_, err := s.pushIfHolder(t.Context(), true)
				final <- err
			}()
			if tc.finishes {
				eventually(t, "the final push", func() bool {
					s.mu.Lock()
					defer s.mu.Unlock()
					return s.finals > 0
				})
				close(r.finish)
				if err := within(t, "the URL after the end", r.refused); err == nil {
					t.Error("the worker got another URL")
				}
			}
			var err error
			eventually(t, "the interval's push", func() bool {
				if tc.killed && tc.op.Finishes() {
					clk.Advance(finishWait)
				}
				select {
				case err = <-interval:
					return true
				default:
					return false
				}
			})
			if tc.killed != errors.Is(err, errFinalPush) || !tc.killed && err != nil {
				t.Errorf("the interval's push = %v", err)
			}
			if err := within(t, "the final push", final); err != nil {
				t.Errorf("the final push = %v", err)
			}
		})
	}
}

// TestStoppingAgentKillsAFinishingWorker: a worker that is storing its
// manifest gets no moment when the agent stops, also when a final push had
// ended its push before.
func TestStoppingAgentKillsAFinishingWorker(t *testing.T) {
	t.Parallel()
	for name, final := range map[string]bool{"stop": false, "final push, then stop": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// The clock stands still, so finishWait never passes.
			r := finishingRunner{op: homesync.Op{Op: objstore.OpPut, Key: homesync.ManifestKey}, asked: make(chan struct{})}
			s, _ := newSyncer(r, clock.NewFake(time.Now()))
			c := writerLease()
			c.presign = func(gen.AgentSyncPresignRequest) (gen.AgentSyncPresign, error) {
				return gen.AgentSyncPresign{}, nil
			}
			s.configure(t.Context(), testSyncPlan("/home/ada"), c.req, "vm-1")
			s.stop()
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			s.stopped = ctx.Done
			interval := make(chan error, 1)
			go func() {
				_, err := s.pushIfHolder(ctx, false)
				interval <- err
			}()
			within(t, "the worker's question", r.asked)
			if final {
				defer s.ending()()
			}
			stop()
			if err := within(t, "the killed worker", interval); err == nil {
				t.Error("the push succeeded")
			}
		})
	}
}

// TestFinishingWorkerOutlastsItsContext: a worker that is storing its
// manifest gets its moment also when what its push began on ends: the
// bootstrap, which a final push ends for a push of kept changes, or the
// loop, which a plan with another interval replaces.
func TestFinishingWorkerOutlastsItsContext(t *testing.T) {
	t.Parallel()
	for name, kept := range map[string]bool{"kept changes": true, "another interval": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clk := clock.NewFake(time.Now())
			r := finishingRunner{op: homesync.Op{Op: objstore.OpPut, Key: homesync.ManifestKey},
				asked: make(chan struct{}), finish: make(chan struct{}), refused: make(chan error, 1)}
			s, _ := newSyncer(r, clk)
			c := writerLease()
			c.lease.Unpushed = kept
			c.presign = func(gen.AgentSyncPresignRequest) (gen.AgentSyncPresign, error) {
				return gen.AgentSyncPresign{}, nil
			}
			req := func(ctx context.Context, method, path string, body, out any) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				return c.req(ctx, method, path, body, out)
			}
			plan := testSyncPlan("/home/ada")
			s.configure(t.Context(), plan, req, "vm-1")
			defer s.stop()
			detail, final := make(chan string, 1), make(chan struct{})
			if kept {
				s.stop()
				boot, end := context.WithCancel(t.Context())
				defer end()
				s.quiesce = func(context.Context) func(error) {
					end()
					return func(error) {}
				}
				go func() {
					d, err := s.restore(boot)
					detail <- fmt.Sprint(d, err)
				}()
				within(t, "the worker's question", r.asked)
				here, there := net.Pipe()
				go func() { _, _ = io.Copy(io.Discard, there) }()
				go func() {
					defer close(final)
					s.serve(t.Context(), &tunnel.Stream{Conn: here})
					_ = here.Close()
				}()
			} else {
				close(final)
				if err := clk.BlockUntil(t.Context(), 1); err != nil {
					t.Fatal(err)
				}
				clk.Advance(time.Minute)
				within(t, "the worker's question", r.asked)
				plan.Sync = &gen.AgentSyncPlan{Home: "/home/ada", PushIntervalSeconds: 120}
				s.configure(t.Context(), plan, req, "vm-1")
			}
			ctx, over := context.WithTimeout(t.Context(), 10*time.Second)
			defer over()
			if err := clk.BlockUntilDue(ctx, finishWait); err != nil {
				t.Fatalf("the worker gets no moment: %v", err)
			}
			close(r.finish)
			if err := within(t, "the URL after the end", r.refused); err == nil {
				t.Error("the worker got another URL")
			}
			within(t, "the final push", final)
			if kept {
				if d := within(t, "the step", detail); !strings.HasPrefix(d, "pushed the changes") {
					t.Errorf("the step = %q", d)
				}
			}
		})
	}
}
