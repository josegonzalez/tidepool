package jobrun

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// TestMain makes the test binary stand in for `tidepool job-run --mode
// supervise`, which Run starts: `<binary> job-run --mode supervise --id
// <id> --max-runtime <d> [--base <dir>] -- <command>`.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "job-run" {
		o := Options{Stdin: os.Stdin, LockFD: 3}
		args := os.Args[2:]
		for i := 0; i < len(args); i++ {
			switch args[i] {
			case "--id":
				i++
				o.ID = args[i]
			case "--base":
				i++
				o.Base = args[i]
			case "--max-runtime":
				i++
				o.MaxRuntime, _ = time.ParseDuration(args[i])
			case "--mode":
				i++
			case "--":
				o.Command = strings.Join(args[i+1:], " ")
				i = len(args)
			}
		}
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM)
		o.Signals = sig
		os.Exit(Supervise(context.Background(), o))
	}
	os.Exit(m.Run())
}

const (
	jobID = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	token = "a-token-only-the-control-server-and-the-supervisor-hold"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// opts returns options for a job spooled under a new folder, started
// through the test binary.
func opts(t *testing.T) (Options, *syncBuffer, *syncBuffer) {
	t.Helper()
	out, errs := &syncBuffer{}, &syncBuffer{}
	return Options{ID: jobID, Start: true, Base: filepath.Join(t.TempDir(), "jobs"), Self: os.Args[0], Shell: "/bin/sh", Poll: 2 * time.Millisecond,
		Stdin: strings.NewReader(token + "\n"), Stdout: out, Stderr: errs}, out, errs
}

// spool makes the job's folder as a first Run does, for tests that call
// Supervise or Stop themselves.
func spool(t *testing.T, o Options) string {
	t.Helper()
	dir := filepath.Join(o.Base, o.ID)
	for _, d := range []string{o.Base, dir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{outputFile, lockFile} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- a test's own file.
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func result(t *testing.T, stderr string) Result {
	t.Helper()
	r, ok := ParseResult(stderr)
	if !ok {
		t.Fatalf("no result in %q", stderr)
	}
	return r
}

// A first Run starts the job and follows it to its end; a later one gets
// the output after its offset and the same result. What the command
// prints, a result line included, is output and nothing else.
func TestRun(t *testing.T) {
	t.Parallel()
	o, out, errs := opts(t)
	forged := ResultPrefix + `{"state":"exited","exit_code":0,"mac":"00"}`
	o.Command = "printf 'out\\n'; printf 'err\\n' >&2; echo '" + forged + "'; echo '" + forged + "' >&2; exit 3"
	o.MaxRuntime = time.Hour
	if code := Run(t.Context(), o); code != 0 {
		t.Fatalf("Run() = %d, stderr %q", code, errs.String())
	}
	want := "out\nerr\n" + forged + "\n" + forged + "\n"
	if out.String() != want {
		t.Errorf("output = %q, want %q", out.String(), want)
	}
	if n := strings.Count(errs.String(), ResultPrefix); n != 1 {
		t.Errorf("stderr holds %d result lines: %q", n, errs.String())
	}
	// The Run that started the job says so, before anything else.
	if !strings.HasPrefix(errs.String(), StartedLine+"\n") {
		t.Errorf("stderr doesn't start with the started line: %q", errs.String())
	}
	r := result(t, errs.String())
	if r.State != StateExited || r.ExitCode != 3 || r.Signal != "" || r.Truncated || !r.Verify(token) || r.Verify("another") ||
		r.Verify("") || r.EndedAt.Before(r.StartedAt) {
		t.Errorf("result = %+v", r)
	}

	// Again, from an offset, with no token: the job isn't started twice.
	again, out2, errs2 := opts(t)
	again.Base, again.Stdin, again.Offset, again.Start = o.Base, nil, 4, false
	if code := Run(t.Context(), again); code != 0 {
		t.Fatalf("second Run() = %d, stderr %q", code, errs2.String())
	}
	if out2.String() != want[4:] || strings.Contains(errs2.String(), StartedLine) {
		t.Errorf("output from 4 = %q, stderr %q", out2.String(), errs2.String())
	}
	if r2 := result(t, errs2.String()); r2 != r {
		t.Errorf("second result = %+v, want %+v", r2, r)
	}
	// Past the output's end.
	again.Offset = int64(len(want)) + 1
	errs3 := &syncBuffer{}
	again.Stderr = errs3
	if code := Run(t.Context(), again); code != 1 || !strings.Contains(errs3.String(), "shorter than the offset") {
		t.Errorf("Run past the end = %d, %q", code, errs3.String())
	}
	// Stop has nothing left to end.
	if code := Stop(again); code != 0 {
		t.Errorf("Stop() = %d", code)
	}
}

// A result the command writes itself isn't signed with the job's token.
func TestForgedResultFile(t *testing.T) {
	t.Parallel()
	o, _, errs := opts(t)
	dir := spool(t, o)
	// The command writes a result and holds its supervisor's place, as if
	// the job had ended; the supervisor's own result replaces it.
	o.Command = `printf '{"state":"exited","exit_code":0,"mac":"00"}' > ` + filepath.Join(dir, resultFile) + `; exit 9`
	if code := Supervise(t.Context(), o); code != 0 {
		t.Fatalf("Supervise() = %d, %q", code, errs.String())
	}
	var r Result
	o.Stdin = nil
	if code := Run(t.Context(), o); code != 0 {
		t.Fatalf("Run() = %d, %q", code, errs.String())
	}
	if r = result(t, errs.String()); r.ExitCode != 9 || !r.Verify(token) {
		t.Errorf("result = %+v", r)
	}
	// One written after the supervisor ended doesn't verify.
	if err := os.WriteFile(filepath.Join(dir, resultFile), []byte(`{"state":"exited","exit_code":0,"mac":"00"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	errs2 := &syncBuffer{}
	o.Stderr = errs2
	if code := Run(t.Context(), o); code != 0 {
		t.Fatalf("Run() = %d", code)
	}
	if r = result(t, errs2.String()); r.Verify(token) {
		t.Errorf("a forged result verifies: %+v", r)
	}
}

func TestParseResult(t *testing.T) {
	t.Parallel()
	if _, ok := ParseResult("tidepool: nothing\n"); ok {
		t.Error("a result without a line")
	}
	if _, ok := ParseResult(ResultPrefix + "{not json\n"); ok {
		t.Error("a result that isn't JSON")
	}
	r, ok := ParseResult(ResultPrefix + `{"state":"exited","exit_code":1}` + "\r\nnoise\n" + ResultPrefix + `{"state":"timed_out","exit_code":143}` + "\n")
	if !ok || r.State != StateTimedOut || r.ExitCode != 143 {
		t.Errorf("ParseResult = %+v, %v", r, ok)
	}
	if BaseDir(1000) != "/tmp/tidepool-jobs-1000" {
		t.Errorf("BaseDir = %q", BaseDir(1000))
	}
}

// fifo makes a named pipe the command writes to once it is ready, and
// returns its path and a wait for that.
func fifo(t *testing.T) (string, func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ready")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, func() {
		t.Helper()
		// Opened for writing too, the open doesn't wait for the command to
		// open its end, which on macOS it could do for good; and the read
		// is given up on, so a command that never gets that far fails the
		// test rather than hanging it.
		f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- a test's own pipe.
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		ready := make(chan error, 1)
		go func() {
			_, err := bufio.NewReader(f).ReadString('\n')
			ready <- err
		}()
		select {
		case err := <-ready:
			if err != nil {
				t.Fatalf("the command never said it was ready: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("the command never said it was ready")
		}
	}
}

// supervise runs Supervise in the background and returns its result.
func supervise(t *testing.T, ctx context.Context, o Options) (string, <-chan Result) {
	t.Helper()
	dir := spool(t, o)
	done := make(chan Result, 1)
	go func() {
		Supervise(ctx, o)
		r, _ := o.result()
		done <- r
	}()
	return dir, done
}

func TestSuperviseTimesOut(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, trap, signal string
		code               int
	}{
		{"term", "", "terminated", 143},
		// A command that ignores the ask is killed after the grace.
		{"kill", "trap '' TERM; ", "killed", 137},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o, _, _ := opts(t)
			clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
			ready, wait := fifo(t)
			o.Clock, o.MaxRuntime, o.Grace = clk, time.Minute, 5*time.Second
			o.Command = c.trap + "echo ready > " + ready + "; exec sleep 300"
			_, done := supervise(t, t.Context(), o)
			wait()
			if err := clk.BlockUntil(t.Context(), 1); err != nil {
				t.Fatal(err)
			}
			clk.Advance(time.Minute)
			if c.trap != "" {
				// The grace's timer is set once the ask was sent.
				if err := clk.BlockUntil(t.Context(), 1); err != nil {
					t.Fatal(err)
				}
				clk.Advance(5 * time.Second)
			}
			r := <-done
			if r.State != StateTimedOut || r.ExitCode != c.code || r.Signal != c.signal || !r.Verify(token) ||
				r.EndedAt.Sub(r.StartedAt) < time.Minute {
				t.Errorf("result = %+v", r)
			}
		})
	}
}

func TestSuperviseCanceled(t *testing.T) {
	t.Parallel()
	t.Run("signal", func(t *testing.T) {
		t.Parallel()
		o, _, _ := opts(t)
		ready, wait := fifo(t)
		sig := make(chan os.Signal, 2)
		o.Signals = sig
		o.Command = "echo ready > " + ready + "; exec sleep 300"
		dir, done := supervise(t, t.Context(), o)
		wait()
		// Stop finds the supervisor by its pid file and lock; here the
		// supervisor is this process, so the signal is sent by hand.
		if pid := strings.TrimSpace(read(t, filepath.Join(dir, pidFile))); pid == "" {
			t.Error("no pid file")
		}
		sig <- syscall.SIGTERM
		// A second ask changes nothing.
		sig <- syscall.SIGTERM
		if r := <-done; r.State != StateCanceled || r.Signal != "terminated" {
			t.Errorf("result = %+v", r)
		}
	})
	t.Run("context", func(t *testing.T) {
		t.Parallel()
		o, _, _ := opts(t)
		ready, wait := fifo(t)
		o.Command = "echo ready > " + ready + "; exec sleep 300"
		ctx, cancel := context.WithCancel(t.Context())
		_, done := supervise(t, ctx, o)
		wait()
		cancel()
		if r := <-done; r.State != StateCanceled {
			t.Errorf("result = %+v", r)
		}
	})
}

func TestSuperviseOutputAndFailures(t *testing.T) {
	t.Parallel()
	t.Run("truncated", func(t *testing.T) {
		t.Parallel()
		o, _, _ := opts(t)
		o.MaxOutput = 10
		o.Command = "printf 0123456789abcdef; printf more"
		// A descriptor the command must not inherit.
		lock, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Close() }()
		o.LockFD = int(lock.Fd()) // #nosec G115 -- a file descriptor.
		dir, done := supervise(t, t.Context(), o)
		if r := <-done; !r.Truncated || r.ExitCode != 0 {
			t.Errorf("result = %+v", r)
		}
		if got := read(t, filepath.Join(dir, outputFile)); got != "0123456789" {
			t.Errorf("output = %q", got)
		}
	})
	t.Run("no shell", func(t *testing.T) {
		t.Parallel()
		o, _, _ := opts(t)
		o.Shell, o.Command = filepath.Join(t.TempDir(), "missing"), "true"
		dir, done := supervise(t, t.Context(), o)
		if r := <-done; r.ExitCode != 127 || r.State != StateExited {
			t.Errorf("result = %+v", r)
		}
		if got := read(t, filepath.Join(dir, outputFile)); !strings.Contains(got, "couldn't be started") {
			t.Errorf("output = %q", got)
		}
	})
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		for name, change := range map[string]func(o *Options, dir string){
			"id":     func(o *Options, _ string) { o.ID = "../x" },
			"folder": func(o *Options, dir string) { _ = os.RemoveAll(dir) },
			"token":  func(o *Options, _ string) { o.Stdin = strings.NewReader("\n") },
			"output": func(o *Options, dir string) { _ = os.Remove(filepath.Join(dir, outputFile)) },
		} {
			o, _, errs := opts(t)
			dir := spool(t, o)
			change(&o, dir)
			if code := Supervise(t.Context(), o); code != 1 || !strings.HasPrefix(errs.String(), "tidepool: ") {
				t.Errorf("%s: Supervise() = %d, %q", name, code, errs.String())
			}
		}
	})
	t.Run("result not written", func(t *testing.T) {
		t.Parallel()
		o, _, _ := opts(t)
		dir := spool(t, o)
		// The result's temporary file can't be made where a folder is.
		if err := os.Mkdir(filepath.Join(dir, resultFile+".tmp"), 0o700); err != nil {
			t.Fatal(err)
		}
		o.Command = "true"
		if code := Supervise(t.Context(), o); code != 1 {
			t.Errorf("Supervise() = %d", code)
		}
		// Nor moved onto one.
		if err := os.Remove(filepath.Join(dir, resultFile+".tmp")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, resultFile, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		o.Stdin = strings.NewReader(token + "\n")
		if code := Supervise(t.Context(), o); code != 1 {
			t.Errorf("Supervise() onto a folder = %d", code)
		}
	})
}

// The spool is the user's alone: a folder with another mode, or a
// symlink, is refused.
func TestRunRefusesFolders(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		prepare func(t *testing.T, o *Options)
		want    string
	}{
		"id":   {func(_ *testing.T, o *Options) { o.ID = "nope" }, "the job's id isn't one"},
		"base": {func(_ *testing.T, o *Options) { o.Base = filepath.Join(o.Base, "missing", "deeper") }, "the folder for job output can't be used"},
		"base mode": {func(t *testing.T, o *Options) {
			if err := os.Mkdir(o.Base, 0o755); err != nil { // #nosec G301 -- the mode the test is about.
				t.Fatal(err)
			}
		}, "has mode 0755, not 0700"},
		"base symlink": {func(t *testing.T, o *Options) {
			if err := os.Symlink(t.TempDir(), o.Base); err != nil {
				t.Fatal(err)
			}
		}, "isn't a folder"},
		"job symlink": {func(t *testing.T, o *Options) {
			if err := os.Mkdir(o.Base, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(t.TempDir(), filepath.Join(o.Base, o.ID)); err != nil {
				t.Fatal(err)
			}
		}, "the job's folder can't be used"},
		"no token":    {func(_ *testing.T, o *Options) { o.Stdin = nil }, "no token was given"},
		"empty token": {func(_ *testing.T, o *Options) { o.Stdin = strings.NewReader("") }, "no token was given"},
		"token read":  {func(_ *testing.T, o *Options) { o.Stdin = failing{} }, "the job couldn't be started"},
		"no binary":   {func(_ *testing.T, o *Options) { o.Self = filepath.Join(o.Base, "missing") }, "the job couldn't be started"},
		"no output": {func(t *testing.T, o *Options) {
			if err := os.MkdirAll(filepath.Join(o.Base, o.ID), 0o700); err != nil {
				t.Fatal(err)
			}
		}, "the job's output can't be read"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o, _, errs := opts(t)
			o.Command = "true"
			c.prepare(t, &o)
			if code := Run(t.Context(), o); code != 1 || !strings.Contains(errs.String(), c.want) {
				t.Errorf("Run() = %d, %q, want %q", code, errs.String(), c.want)
			}
			if name == "no token" {
				// Nothing started, so the next call may.
				if _, err := os.Stat(filepath.Join(o.Base, o.ID)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("the job's folder is left: %v", err)
				}
			}
		})
	}
}

type failing struct{}

func (failing) Read([]byte) (int, error)  { return 0, errors.New("injected") }
func (failing) Write([]byte) (int, error) { return 0, errors.New("injected") }

// hold takes the job's lock, as its supervisor holds it. It waits for a
// Run that looks at the lock just now.
func hold(t *testing.T, dir string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_RDWR, 0) // #nosec G304 -- a test's own file.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil { // #nosec G115 -- a file descriptor.
		t.Fatal(err)
	}
}

func TestAttach(t *testing.T) {
	t.Parallel()
	t.Run("lost", func(t *testing.T) {
		t.Parallel()
		// A spool without a supervisor or a result, as after a reboot
		// that kept /tmp.
		o, out, errs := opts(t)
		dir := spool(t, o)
		if err := os.WriteFile(filepath.Join(dir, outputFile), []byte("so far\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code := Run(t.Context(), o); code != 0 {
			t.Fatalf("Run() = %d, %q", code, errs.String())
		}
		if r := result(t, errs.String()); r.State != StateLost || out.String() != "so far\n" {
			t.Errorf("result = %+v, output %q", r, out.String())
		}
	})
	t.Run("follows until the caller leaves", func(t *testing.T) {
		t.Parallel()
		o, out, _ := opts(t)
		dir := spool(t, o)
		hold(t, dir)
		clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
		o.Clock = clk
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan int, 1)
		go func() { done <- Run(ctx, o) }()
		if err := clk.BlockUntil(ctx, 1); err != nil {
			t.Fatal(err)
		}
		// More output is printed at the next look.
		if err := os.WriteFile(filepath.Join(dir, outputFile), []byte("later\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		clk.Advance(o.Poll)
		for out.String() != "later\n" {
			if err := clk.BlockUntil(ctx, 1); err != nil {
				t.Fatal(err)
			}
			clk.Advance(o.Poll)
		}
		cancel()
		if code := <-done; code != 1 {
			t.Errorf("Run() = %d", code)
		}
	})
	t.Run("output not written", func(t *testing.T) {
		t.Parallel()
		o, _, errs := opts(t)
		dir := spool(t, o)
		if err := os.WriteFile(filepath.Join(dir, outputFile), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		o.Stdout = failing{}
		if code := Run(t.Context(), o); code != 1 || !strings.Contains(errs.String(), "couldn't be written") {
			t.Errorf("Run() = %d, %q", code, errs.String())
		}
	})
	t.Run("result unreadable", func(t *testing.T) {
		t.Parallel()
		o, _, errs := opts(t)
		dir := spool(t, o)
		if err := os.WriteFile(filepath.Join(dir, resultFile), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code := Run(t.Context(), o); code != 0 {
			t.Fatalf("Run() = %d", code)
		}
		if r := result(t, errs.String()); r.State != StateLost {
			t.Errorf("result = %+v", r)
		}
	})
}

func TestStop(t *testing.T) {
	t.Parallel()
	t.Run("ends the supervisor", func(t *testing.T) {
		t.Parallel()
		o, _, errs := opts(t)
		dir := spool(t, o)
		hold(t, dir)
		if code := Stop(o); code != 1 || !strings.Contains(errs.String(), "can't be found") {
			t.Errorf("Stop() without a pid = %d, %q", code, errs.String())
		}
		if err := os.WriteFile(filepath.Join(dir, pidFile), []byte("soon\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code := Stop(o); code != 1 {
			t.Errorf("Stop() with a pid that isn't one = %d", code)
		}
		// A process stands in for the supervisor.
		cmd := exec.Command("/bin/sh", "-c", "exec sleep 300")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, pidFile), []byte(strings.TrimSpace(itoa(cmd.Process.Pid))+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code := Stop(o); code != 0 {
			t.Errorf("Stop() = %d, %q", code, errs.String())
		}
		err := cmd.Wait()
		if ee, ok := errors.AsType[*exec.ExitError](err); !ok || ee.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
			t.Errorf("the supervisor ended with %v", err)
		}
		// It is gone now.
		errs2 := &syncBuffer{}
		o.Stderr = errs2
		if code := Stop(o); code != 1 || !strings.Contains(errs2.String(), "couldn't be told to stop") {
			t.Errorf("Stop() of a process that ended = %d, %q", code, errs2.String())
		}
	})
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		o, _, errs := opts(t)
		if code := Stop(o); code != 1 || !strings.Contains(errs.String(), "the job's folder can't be used") {
			t.Errorf("Stop() without a folder = %d, %q", code, errs.String())
		}
		o.ID = "nope"
		if code := Stop(o); code != 1 {
			t.Errorf("Stop() without an id = %d", code)
		}
	})
}

func itoa(n int) string {
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func TestSmallParts(t *testing.T) {
	t.Parallel()
	c := &capped{w: failing{}, left: 4}
	if _, err := c.Write([]byte("ab")); err == nil {
		t.Error("a failed write is no error")
	}
	if _, err := readToken(strings.NewReader(strings.Repeat("x", MaxToken+10))); err != nil {
		// A token cut at the bound is still one line's worth.
		t.Errorf("readToken = %v", err)
	}
	var o Options
	o.ID = jobID
	if err := o.defaults(); err != nil || o.Base != BaseDir(os.Geteuid()) || o.Poll != DefaultPoll || o.Grace != KillGrace ||
		o.MaxOutput != MaxOutput || o.Stdout == nil || o.Stderr == nil || o.Clock == nil {
		t.Errorf("defaults = %+v, %v", o, err)
	}
	// A folder that isn't the user's own mode, and a file where one
	// should be.
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ownDir(file); err == nil || !strings.Contains(err.Error(), "isn't a folder") {
		t.Errorf("ownDir(file) = %v", err)
	}
	if err := ownDir(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ownDir(missing) = %v", err)
	}
}
