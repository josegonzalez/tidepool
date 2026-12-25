package gateway_test

import (
	"bufio"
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

// jobServer stands in for the job runner on the server behind the
// gateway: it keeps the lines its sshd was asked to run, and runs each
// as the test says.
type jobServer struct {
	mu    sync.Mutex
	lines []string
	token string
	// run runs the next lines, in order; the last one stays.
	run []func(line string, stdout, stderr io.Writer) int
}

func (s *jobServer) exec(line string, stdin io.Reader, stdout, stderr io.Writer) int {
	s.mu.Lock()
	s.lines = append(s.lines, line)
	run := s.run[0]
	if len(s.run) > 1 {
		s.run = s.run[1:]
	}
	s.mu.Unlock()
	if strings.Contains(line, " --start ") {
		// The session that starts the command hands over the token.
		token, _ := bufio.NewReader(stdin).ReadString('\n')
		s.mu.Lock()
		s.token = strings.TrimSpace(token)
		s.mu.Unlock()
	}
	return run(line, stdout, stderr)
}

func (s *jobServer) asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lines...)
}

// result is the result line the runner signs for a command that exited
// with status 0.
func (s *jobServer) result(now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := jobrun.Result{State: jobrun.StateExited, StartedAt: now, EndedAt: now}
	r.MAC = r.Sign(s.token)
	b, _ := json.Marshal(r)
	return jobrun.ResultPrefix + string(b) + "\n"
}

// jobs is a jobs service whose sessions go through a real gateway to a
// server behind a real agent tunnel.
type jobs struct {
	t     *testing.T
	gw    *gateway.JobEnv
	vms   *vmstest.Env
	svc   *runs.Service
	stop  context.CancelFunc
	waits chan time.Duration
}

func (e *jobs) service() *runs.Service {
	if e.stop != nil {
		e.stop()
		e.svc.Wait()
	}
	ctx, stop := context.WithCancel(context.Background())
	e.stop = stop
	svc := runs.New(ctx, runs.Options{Store: e.vms.Store, Recorder: e.vms.Recorder, Feed: e.vms.Feed, Servers: e.vms.Service,
		// The job's server is the one the gateway's environment has.
		Open: func(ctx context.Context, r gateway.JobRequest) (runs.Session, error) {
			r.User, r.Server = e.gw.User, e.gw.ServerID()
			return e.gw.Gateway().OpenJob(ctx, r)
		},
		User:   func(_ context.Context, id string) (auth.User, error) { return auth.User{ID: id, Username: "bob"}, nil },
		Config: func() *config.Config { return e.vms.Config }, Clock: e.vms.Clock,
		Logger: slog.New(slog.NewTextHandler(e.vms.Logs, nil)),
		OnWait: func(d time.Duration) {
			select {
			case e.waits <- d:
			case <-ctx.Done():
			}
		}})
	e.t.Cleanup(func() {
		stop()
		svc.Wait()
	})
	return svc
}

// until waits until the job is as cond wants, letting the runner's waits
// pass.
func (e *jobs) until(id string, cond func(runs.Job) bool) runs.Job {
	e.t.Helper()
	for {
		watch := e.svc.Watch(id)
		j, err := e.svc.Get(e.t.Context(), id)
		if err != nil {
			e.t.Fatal(err)
		}
		if cond(j) {
			return j
		}
		select {
		case <-watch:
		case d := <-e.waits:
			e.vms.Clock.Advance(d)
		case <-e.t.Context().Done():
			e.t.Fatalf("the job stayed %+v", j)
		}
	}
}

// refused lets n of the runner's waits pass, each after a session the
// gateway refused, and checks the job is still running.
func (e *jobs) refused(id string, n int) {
	e.t.Helper()
	for range n {
		select {
		case d := <-e.waits:
			e.vms.Clock.Advance(d)
		case <-e.t.Context().Done():
			e.t.Fatal("the runner never waited")
		}
	}
	if j, err := e.svc.Get(e.t.Context(), id); err != nil || j.State != runs.StateRunning {
		e.t.Fatalf("after %d refused sessions the job is %+v, %v", n, j, err)
	}
}

// A job's sessions take the real gateway. One it refuses, as while the
// server's agent isn't connected, is no end of the job: the gateway says
// so apart from the message and status it gives the session, the command
// is sent again when the session that was to start it was refused, and a
// control server that restarts before its agents connect again finds its
// jobs where they were.
func TestJobsThroughTheGateway(t *testing.T) {
	t.Parallel()
	gw := gateway.NewJobEnv(t)
	server := &jobServer{}
	gw.OnExec(server.exec)
	e := &jobs{t: t, gw: gw, vms: vmstest.New(t, nil), waits: make(chan time.Duration, 64)}
	e.vms.Config.Storage.DataDir = t.TempDir()
	e.vms.KnownWithoutVolumes()
	e.svc = e.service()

	// The refusal itself, as the gateway gives it.
	gw.DisconnectAgent(t)
	stderr := &strings.Builder{}
	w, err := gw.Gateway().OpenJob(t.Context(), gateway.JobRequest{User: gw.User, Server: gw.ServerID(), Command: "true", Stderr: stderr})
	if err != nil {
		t.Fatalf("OpenJob with the agent away = %v", err)
	}
	_, _ = io.Copy(io.Discard, w)
	status, exited := w.Exit()
	if r := w.Refusal(); r == nil || r.Code != gateway.CodeAgentOffline || !exited || status != 1 ||
		!strings.HasPrefix(stderr.String(), "tidepool: ") {
		t.Fatalf("a refused session: refusal %+v, status %d (%v), stderr %q", r, status, exited, stderr.String())
	}
	_ = w.Close()

	// The command prints, then waits to be told to end.
	release := make(chan struct{})
	server.run = []func(string, io.Writer, io.Writer) int{
		func(_ string, stdout, stderr io.Writer) int {
			_, _ = io.WriteString(stderr, jobrun.StartedLine+"\n")
			_, _ = io.WriteString(stdout, "hello\n")
			<-release
			return 0
		},
		func(_ string, stdout, stderr io.Writer) int {
			_, _ = io.WriteString(stdout, "bye\n")
			_, _ = io.WriteString(stderr, server.result(e.vms.Clock.Now()))
			return 0
		},
	}
	j, err := e.svc.Start(e.vms.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, runs.StartRequest{Command: "make test"})
	if err != nil {
		t.Fatal(err)
	}
	e.vms.RunAll()
	if err := e.vms.Bootstrap(j.VMID); err != nil {
		t.Fatal(err)
	}
	// The agent is away: the session that was to start the command is
	// refused, again and again, and the job waits.
	e.until(j.ID, func(j runs.Job) bool { return j.State == runs.StateRunning })
	e.refused(j.ID, 5)
	if asked := server.asked(); len(asked) != 0 {
		t.Fatalf("the server was asked to run %q with its agent away", asked)
	}
	gw.ConnectAgent()
	e.until(j.ID, func(j runs.Job) bool { return j.OutputBytes == 6 })
	if asked := server.asked(); len(asked) != 1 || !strings.Contains(asked[0], " job-run --id "+j.ID+" --offset 0 --start ") {
		t.Fatalf("the server was asked to run %q", asked)
	}

	// The control server restarts, and the agent connects after it did.
	gw.DisconnectAgent(t)
	close(release)
	e.svc = e.service()
	if err := e.svc.Recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.refused(j.ID, 3*runs.MaxAttachFailures)
	gw.ConnectAgent()
	j = e.until(j.ID, func(j runs.Job) bool { return j.State.Final() })
	out, _ := e.svc.ReadOutput(j.ID, 0, 100)
	if j.State != runs.StatePassed || string(out) != "hello\nbye\n" {
		t.Errorf("the job ended as %+v with %q", j, out)
	}
	asked := server.asked()
	if len(asked) != 2 || !strings.HasSuffix(asked[1], " job-run --id "+j.ID+" --offset 6") {
		t.Errorf("the server was asked to run %q", asked)
	}
}
