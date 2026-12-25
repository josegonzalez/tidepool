package runs

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/jobrun"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/recording/archive"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// env is a Service over real servers (vmstest), whose sessions are the
// test's: each session a runner opens arrives as a call the test
// answers. The runners' waits on the clock arrive too, and the helpers
// that wait for something advance the clock past them.
type env struct {
	*vmstest.Env
	t     *testing.T
	svc   *Service
	stop  context.CancelFunc
	calls chan *call
	waits chan time.Duration

	mu sync.Mutex
	// openErr fails the next opens, and backend is the archive backend,
	// nil for none. diskLow answers the next looks at the disk's reserve;
	// once it is used up the disk has room.
	openErr []error
	backend archive.Backend
	diskLow []bool
	// opening, when set, is closed by the next open, which then waits for
	// its context to end.
	opening chan struct{}
}

// stuck is how long, in real time, the helpers that wait for a runner
// go without anything happening before they fail the test. The clock is
// fake, so a runner that works never needs a fraction of it.
const stuck = 10 * time.Second

// logged waits until the logs hold the text.
func (e *env) logged(text string) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(e.t.Context(), stuck)
	defer cancel()
	if err := e.Logs.WaitFor(ctx, text); err != nil {
		e.t.Fatalf("the logs never held %q: %s", text, e.Logs.String())
	}
}

// call is a session a runner opened.
type call struct {
	req  gateway.JobRequest
	sess *session
}

// session is the test's end of a job's session.
type session struct {
	r *io.PipeReader
	w *io.PipeWriter

	mu      sync.Mutex
	input   bytes.Buffer
	closed  bool
	status  int
	exited  bool
	refusal *gateway.Refusal
}

func (s *session) Refusal() *gateway.Refusal {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refusal
}

func (s *session) Read(p []byte) (int, error) { return s.r.Read(p) }

func (s *session) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.input.Write(p)
}

func (s *session) CloseInput() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *session) Exit() (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status, s.exited
}

func (s *session) Close() error { return s.r.Close() }

// sent is what the runner wrote to the session, once it closed its
// input.
func (s *session) sent() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.input.String(), s.closed
}

// write sends output to the runner.
func (c *call) write(p string) { _, _ = io.WriteString(c.sess.w, p) }

// end ends the session with what its stderr held and its exit status.
func (c *call) end(stderr string, status int) {
	_, _ = io.WriteString(c.req.Stderr, stderr)
	c.sess.mu.Lock()
	c.sess.status, c.sess.exited = status, true
	c.sess.mu.Unlock()
	_ = c.sess.w.Close()
}

// refuse ends the session as the gateway ends one it refuses: its
// message on stderr and exit status 1, as it tells an SSH client, with
// the refusal for who opened it.
func (c *call) refuse(code, msg string) {
	c.sess.mu.Lock()
	c.sess.refusal = &gateway.Refusal{Code: code, Message: msg}
	c.sess.mu.Unlock()
	c.end("tidepool: "+msg+"\r\n", 1)
}

// started says, as the server's runner does, that the server has the
// job's command.
func (c *call) started() { _, _ = io.WriteString(c.req.Stderr, jobrun.StartedLine+"\n") }

// drop ends the session as a lost connection does: without a status.
func (c *call) drop() { _ = c.sess.w.Close() }

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{Env: vmstest.New(t, nil), t: t, calls: make(chan *call, 16), waits: make(chan time.Duration, 64)}
	e.Config.Storage.DataDir = t.TempDir()
	e.KnownWithoutVolumes()
	e.svc = e.service()
	return e
}

// service returns a new Service over the env's store, as a control
// server that starts has, and stops the one before it.
func (e *env) service() *Service {
	if e.stop != nil {
		e.stop()
		e.svc.Wait()
		// Its last waits are over: advancing the clock for one of them
		// would move the new one's time.
		for len(e.waits) > 0 {
			<-e.waits
		}
	}
	ctx, stop := context.WithCancel(e.t.Context())
	e.stop = stop
	s := New(ctx, Options{Store: e.Store, Recorder: e.Recorder, Feed: e.Feed, Servers: e.Service, Open: e.open,
		User: func(_ context.Context, id string) (auth.User, error) {
			if id == "gone" {
				return auth.User{}, errors.New("no such user")
			}
			return auth.User{ID: id, Username: "bob"}, nil
		},
		Archive: func() (archive.Backend, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			if e.backend == nil {
				return nil, archive.ErrNoBackend
			}
			return e.backend, nil
		},
		DiskLow: func(context.Context) bool {
			e.mu.Lock()
			defer e.mu.Unlock()
			if len(e.diskLow) == 0 {
				return false
			}
			low := e.diskLow[0]
			e.diskLow = e.diskLow[1:]
			return low
		},
		Config: func() *config.Config { return e.Config }, Clock: e.Clock, Logger: slog.New(slog.NewTextHandler(e.Logs, nil)),
		OnWait: func(d time.Duration) {
			select {
			case e.waits <- d:
			case <-ctx.Done():
			}
		}})
	e.t.Cleanup(func() {
		stop()
		s.Wait()
	})
	return s
}

func (e *env) open(ctx context.Context, r gateway.JobRequest) (Session, error) {
	e.mu.Lock()
	if len(e.openErr) > 0 {
		err := e.openErr[0]
		e.openErr = e.openErr[1:]
		e.mu.Unlock()
		return nil, err
	}
	opening := e.opening
	e.opening = nil
	e.mu.Unlock()
	if opening != nil {
		close(opening)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	pr, pw := io.Pipe()
	s := &session{r: pr, w: pw}
	// A session ends with its context, as the gateway's do.
	context.AfterFunc(ctx, func() { _ = pw.CloseWithError(ctx.Err()) })
	select {
	case e.calls <- &call{req: r, sess: s}:
		return s, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// many is n times err.
func many(err error, n int) []error {
	out := make([]error, n)
	for i := range out {
		out[i] = err
	}
	return out
}

func (e *env) failOpens(errs ...error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.openErr = append(e.openErr, errs...)
}

func (e *env) check(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

// bob is who starts the jobs: a developer who may use every template.
var bob = vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: permissions.Permissions{Templates: []string{permissions.Any}}}

// start starts a job of bob's.
func (e *env) start(req StartRequest) Job {
	e.t.Helper()
	if req.Command == "" {
		req.Command = "make test"
	}
	j, err := e.svc.Start(e.Ctx, bob, req)
	e.check(err)
	return j
}

// boot makes the job's server run, as its provider and agent do.
func (e *env) boot(j Job) {
	e.t.Helper()
	e.RunAll()
	e.check(e.Bootstrap(j.VMID))
}

// next returns the next session a runner opens, advancing the clock
// past the runners' waits until then.
func (e *env) next() *call {
	e.t.Helper()
	for {
		select {
		case c := <-e.calls:
			return c
		case d := <-e.waits:
			e.Clock.Advance(d)
		case <-time.After(stuck):
			e.t.Fatalf("no session was opened; logs: %s", e.Logs.String())
		}
	}
}

// await waits until the job is as cond wants, advancing the clock past
// the runners' waits, and returns it.
func (e *env) await(id string, cond func(Job) bool) Job {
	e.t.Helper()
	for {
		w := e.svc.Watch(id)
		j, err := e.svc.get(e.t.Context(), id)
		e.check(err)
		if cond(j) {
			return j
		}
		select {
		case <-w:
		case d := <-e.waits:
			e.Clock.Advance(d)
		case <-time.After(stuck):
			e.t.Fatalf("the job stayed %+v", j)
		}
	}
}

// done waits until the job ended and its runner did what follows the
// end, and returns the job as Get does.
func (e *env) done(id string) Job {
	e.t.Helper()
	e.await(id, func(j Job) bool { return j.State.Final() })
	e.idle(id)
	j, err := e.svc.Get(e.t.Context(), id)
	e.check(err)
	return j
}

// idle waits until the job has no runner, advancing the clock past the
// runners' waits.
func (e *env) idle(id string) {
	e.t.Helper()
	for {
		w := e.svc.Watch(id)
		e.svc.mu.Lock()
		_, running := e.svc.runners[id]
		e.svc.mu.Unlock()
		if !running {
			return
		}
		select {
		case <-w:
		case d := <-e.waits:
			e.Clock.Advance(d)
		case <-time.After(stuck):
			e.t.Fatal("the job's runner didn't end")
		}
	}
}

// running starts a job, boots its server, and returns it with the
// session that runs its command.
func (e *env) running(req StartRequest) (Job, *call) {
	e.t.Helper()
	j := e.start(req)
	e.boot(j)
	c := e.next()
	c.started()
	j = e.await(j.ID, func(j Job) bool { return j.attached == attachStarted })
	j, err := e.svc.get(e.t.Context(), j.ID)
	e.check(err)
	return j, c
}

// result is the stderr of a job's session whose command ended.
func result(j Job, state string, exit int) string {
	return signed(j, jobrun.Result{State: state, ExitCode: exit, StartedAt: j.StartedAt, EndedAt: j.StartedAt.Add(time.Minute)})
}

// signed is the line that holds the result, signed as the server's
// runner does.
func signed(j Job, r jobrun.Result) string {
	r.MAC = r.Sign(j.token)
	b, _ := json.Marshal(r)
	return jobrun.ResultPrefix + string(b) + "\n"
}

func (e *env) vm(id string) vms.VM {
	e.t.Helper()
	v, err := e.Service.Get(e.t.Context(), id)
	e.check(err)
	return v
}

func (e *env) exec(query string, args ...any) {
	e.t.Helper()
	_, err := e.Store.DB().Exec(query, args...)
	e.check(err)
}

// count returns how many rows the query counts.
func (e *env) count(query string, args ...any) int {
	e.t.Helper()
	var n int
	e.check(e.Store.DB().QueryRow(query, args...).Scan(&n))
	return n
}

// tarOf returns a tar of the files, each with the content given.
func tarOf(files map[string]string, order ...string) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	_ = w.WriteHeader(&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755})
	for _, name := range order {
		_ = w.WriteHeader(&tar.Header{Name: "./" + name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(files[name]))})
		_, _ = io.WriteString(w, files[name])
	}
	_ = w.Close()
	return b.Bytes()
}

// memBackend is an archive backend in memory.
type memBackend struct {
	mu      sync.Mutex
	objects map[string][]byte
	putErr  error
	delErr  error
}

func (m *memBackend) Name() string { return archive.BackendS3 }

func (m *memBackend) Put(_ context.Context, rel, file string, _ int64, _ string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.putErr != nil {
		return "", m.putErr
	}
	b, err := readFile(file)
	if err != nil {
		return "", err
	}
	if m.objects == nil {
		m.objects = map[string][]byte{}
	}
	ref := archive.MakeRef(archive.BackendS3, rel)
	m.objects[ref] = b
	return ref, nil
}

func (m *memBackend) Open(_ context.Context, ref string, _ int64) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.objects[ref]
	if !ok {
		return nil, errors.New("no such object")
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (m *memBackend) Delete(_ context.Context, ref string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.delErr != nil {
		return m.delErr
	}
	delete(m.objects, ref)
	return nil
}

func (m *memBackend) has(ref string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.objects[ref]
	return ok
}
