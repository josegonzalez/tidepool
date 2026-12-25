// Package runstest is a jobs service for the tests of what is built on
// it: real servers from vmstest, and sessions the test answers in place
// of the gateway's.
package runstest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/jobrun"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/runs"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// Bob starts the jobs: a developer who may use every template.
var Bob = vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: permissions.Permissions{Templates: []string{permissions.Any}}}

// Env is a jobs service over vmstest's servers.
type Env struct {
	*vmstest.Env
	Jobs *runs.Service

	tb    testing.TB
	stop  context.CancelFunc
	calls chan *Call
	waits chan time.Duration
}

// Stop stops the service, as the control server does when it shuts
// down, and waits for its runners.
func (e *Env) Stop() {
	e.stop()
	e.Jobs.Wait()
}

// Call is a session the service opened, for the test to answer.
type Call struct {
	Request gateway.JobRequest
	s       *session
}

type session struct {
	r *io.PipeReader
	w *io.PipeWriter

	mu     sync.Mutex
	input  bytes.Buffer
	status int
	exited bool
}

func (s *session) Read(p []byte) (int, error) { return s.r.Read(p) }

func (s *session) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.input.Write(p)
}

func (s *session) CloseInput() error { return nil }

func (s *session) Exit() (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status, s.exited
}

func (s *session) Close() error { return s.r.Close() }

func (s *session) Refusal() *gateway.Refusal { return nil }

// JobID is the id of the job whose command the session runs or stops,
// or "" for a session that reads artifacts.
func (c *Call) JobID() string {
	fields := strings.Fields(c.Request.Command)
	for i, f := range fields[:max(len(fields)-1, 0)] {
		if f == "--id" {
			return fields[i+1]
		}
	}
	return ""
}

// Write sends output to the service.
func (c *Call) Write(p string) { _, _ = io.WriteString(c.s.w, p) }

// End ends the session with what its stderr held and its exit status.
func (c *Call) End(stderr string, status int) {
	_, _ = io.WriteString(c.Request.Stderr, stderr)
	c.s.mu.Lock()
	c.s.status, c.s.exited = status, true
	c.s.mu.Unlock()
	_ = c.s.w.Close()
}

// New returns an Env whose service stops with the test.
func New(tb testing.TB) *Env {
	tb.Helper()
	e := &Env{Env: vmstest.New(tb, nil), tb: tb, calls: make(chan *Call, 16), waits: make(chan time.Duration, 64)}
	e.Config.Storage.DataDir = tb.TempDir()
	e.KnownWithoutVolumes()
	ctx, stop := context.WithCancel(context.Background())
	e.Jobs = runs.New(ctx, runs.Options{Store: e.Store, Recorder: e.Recorder, Feed: e.Feed, Servers: e.Service, Open: e.open,
		User: func(_ context.Context, id string) (auth.User, error) {
			return auth.User{ID: id, Username: "bob"}, nil
		},
		Config: func() *config.Config { return e.Config }, Clock: e.Clock, Logger: slog.New(slog.NewTextHandler(e.Logs, nil)),
		OnWait: func(d time.Duration) {
			select {
			case e.waits <- d:
			case <-ctx.Done():
			}
		}})
	e.stop = stop
	tb.Cleanup(e.Stop)
	return e
}

func (e *Env) open(ctx context.Context, r gateway.JobRequest) (runs.Session, error) {
	pr, pw := io.Pipe()
	s := &session{r: pr, w: pw}
	// A session ends with its context, as the gateway's do.
	context.AfterFunc(ctx, func() { _ = pw.CloseWithError(ctx.Err()) })
	e.calls <- &Call{Request: r, s: s}
	return s, nil
}

func (e *Env) check(err error) {
	e.tb.Helper()
	if err != nil {
		e.tb.Fatal(err)
	}
}

// Start starts a job of Bob's that runs the command.
func (e *Env) Start(req runs.StartRequest) runs.Job {
	e.tb.Helper()
	if req.Command == "" {
		req.Command = "make test"
	}
	j, err := e.Jobs.Start(e.Ctx, Bob, req)
	e.check(err)
	return j
}

// Next returns the next session the service opens, advancing the clock
// past the service's waits until then.
func (e *Env) Next() *Call {
	e.tb.Helper()
	for {
		select {
		case c := <-e.calls:
			return c
		case d := <-e.waits:
			e.Clock.Advance(d)
		case <-e.tb.Context().Done():
			e.tb.Fatal("no session was opened")
		}
	}
}

// Await waits until the job is as cond wants, advancing the clock past
// the service's waits, and returns it.
func (e *Env) Await(id string, cond func(runs.Job) bool) runs.Job {
	e.tb.Helper()
	for {
		w := e.Jobs.Watch(id)
		j, err := e.Jobs.Get(e.tb.Context(), id)
		e.check(err)
		if cond(j) {
			return j
		}
		select {
		case <-w:
		case d := <-e.waits:
			e.Clock.Advance(d)
		case <-e.tb.Context().Done():
			e.tb.Fatalf("the job stayed %s", j.State)
		}
	}
}

// Run makes the job's server run, as its provider and agent do, and
// returns the session of the job's command.
func (e *Env) Run(j runs.Job) *Call {
	e.tb.Helper()
	e.RunAll()
	e.check(e.Bootstrap(j.VMID))
	c := e.Next()
	e.Await(j.ID, func(j runs.Job) bool { return j.State == runs.StateRunning })
	return c
}

// Result is the stderr of the session of a job's command that exited
// with the status: the result its server's runner signs.
func (e *Env) Result(id string, exit int) string {
	e.tb.Helper()
	var token string
	e.check(e.Store.DB().QueryRow(`SELECT token FROM run_jobs WHERE id = ?`, id).Scan(&token))
	r := jobrun.Result{State: jobrun.StateExited, ExitCode: exit, StartedAt: e.Clock.Now(), EndedAt: e.Clock.Now()}
	r.MAC = r.Sign(token)
	b, err := json.Marshal(r)
	e.check(err)
	return jobrun.ResultPrefix + string(b) + "\n"
}

// Finish runs the job to its end: its command writes the output and
// exits with the status. A job with artifacts has none to read.
func (e *Env) Finish(j runs.Job, output string, exit int) runs.Job {
	e.tb.Helper()
	c := e.Run(j)
	if output != "" {
		c.Write(output)
	}
	c.End(e.Result(j.ID, exit), 0)
	if j.ArtifactPath != "" {
		e.Next().End("tar: no such folder\n", 2)
	}
	return e.Await(j.ID, func(j runs.Job) bool { return j.State.Final() })
}
