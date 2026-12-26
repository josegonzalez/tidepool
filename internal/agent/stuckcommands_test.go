package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// TestRunWithin: a command that doesn't end once its context did is left
// after the wait, one that ends in time isn't, and one whose context goes
// on is waited for.
func TestRunWithin(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stuck := exec.CommandContext(ctx, "/bin/sh", "-c", "echo; exec sleep 600")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = r.Close(), w.Close() }()
	stuck.Stdout = w
	setProcessGroup(stuck)
	kill := stuck.Cancel
	// As of a killed process that can't be collected.
	stuck.Cancel = func() error { t.Cleanup(func() { _ = kill() }); return nil }
	ran := make(chan error, 1)
	go func() { ran <- runWithin(ctx, stuck.Run, 50*time.Millisecond) }()
	if _, err := r.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := within(t, "the stuck command", ran); !errors.Is(err, errStays) || !errors.Is(err, context.Canceled) {
		t.Errorf("the stuck command = %v", err)
	}
	if err := runWithin(t.Context(), exec.CommandContext(t.Context(), "/bin/sh", "-c", "exit 3").Run, 0); err == nil || errors.Is(err, errStays) {
		t.Errorf("a command that failed = %v", err)
	}
}

// TestRunFilesClosesAtTheEnd: the files of a command that was left stay open
// until it ends.
func TestRunFilesClosesAtTheEnd(t *testing.T) {
	t.Parallel()
	f, err := os.Create(filepath.Join(t.TempDir(), "out")) // #nosec G304 -- the test's own file.
	if err != nil {
		t.Fatal(err)
	}
	stuck := exec.Command("/bin/sh", "-c", "read line")
	stuck.Stdout = f
	in, err := stuck.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := runWithin(ctx, runFiles(stuck, f, nil), time.Millisecond); !errors.Is(err, errStays) {
		t.Fatalf("the command = %v", err)
	}
	if _, err := f.Stat(); err != nil {
		t.Errorf("the file of a command that still runs: %v", err)
	}
	_ = in.Close()
	eventually(t, "the file's close", func() bool {
		_, err := f.Stat()
		return errors.Is(err, os.ErrClosed)
	})
}

// TestStuckDotfilesRunLetsGo: a dotfiles run whose command doesn't end once
// a stop ended it lets go of what it holds: the next run starts, and an
// upgrade may.
func TestStuckDotfilesRunLetsGo(t *testing.T) {
	t.Parallel()
	a := newEnv(t, server.AgentLimits{}).newRunless(t)
	dir := t.TempDir()
	pid := func() int {
		b, _ := os.ReadFile(filepath.Join(dir, "pid"))
		n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		return n
	}
	// It is given up at once, before it would be killed.
	exe := execOwnerWait(t.TempDir(), forAsked(time.Hour), time.Millisecond)
	a.boot.steps.owner.run = func(ctx context.Context, acct gen.AgentAccount, c OwnerCommand, out io.Writer) error {
		acct.Uid, acct.Gid, c.Dir = os.Geteuid(), os.Getegid(), dir
		return exe(ctx, acct, c, out)
	}
	a.boot.steps.owner.fetch = func(_ context.Context, _ string, out any, _ int64) error {
		out.(*gen.AgentDotfiles).Script = "trap '' TERM; echo $$ > new && mv new pid; while :; do sleep 0.05; done"
		return nil
	}
	if ans := a.startDotfiles(t.Context(), tunnel.Header{Run: 1}); !ans.Started {
		t.Fatalf("the run = %+v", ans)
	}
	eventually(t, "the script", func() bool { return pid() > 0 })
	first := pid()
	t.Cleanup(func() { _ = syscall.Kill(-first, syscall.SIGKILL) })
	if ans := a.startDotfiles(t.Context(), tunnel.Header{Probe: true}); !ans.Busy || a.boot.claim() {
		t.Fatalf("while it runs = %+v, or an upgrade may start", ans)
	}
	go func() { a.beginFinalPush(t.Context())(errors.New("the push failed")) }()
	eventually(t, "an upgrade that may start", a.boot.claim)
	a.boot.release()
	if err := syscall.Kill(first, 0); err != nil {
		t.Errorf("the run waited for its command: %v", err)
	}
	a.boot.steps.owner.fetch = func(context.Context, string, any, int64) error { return nil }
	eventually(t, "the next run", func() bool { return a.startDotfiles(t.Context(), tunnel.Header{Run: 2}).Started })
	a.dots.Wait()
}

// TestDotfilesStepWaitsWithinItsLimit: the bootstrap's dotfiles step waits
// for a run the owner asked for only as long as the step may take. The
// home then still waits for its dotfiles.
func TestDotfilesStepWaitsWithinItsLimit(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.steps.owner = &ownerSteps{}
	if !b.steps.owner.mu.tryLock() {
		t.Fatal("the lock isn't free")
	}
	defer b.steps.owner.mu.unlock()
	late, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	step, _ := b.stepFunc(gen.StepDotfiles, testPlan("r1", gen.StepDotfiles))
	type answer struct {
		out string
		err error
	}
	try := func(ctx context.Context) answer {
		t.Helper()
		c := make(chan answer, 1)
		go func() {
			out, err := step(ctx)
			c <- answer{out.own, err}
		}()
		return within(t, "the step", c)
	}
	if got := try(late); got.err != nil || !strings.Contains(got.out, "hasn't ended in time") || !b.dotUnread.Load() {
		t.Errorf("out of time = %+v, unread %v", got, b.dotUnread.Load())
	}
	ended, end := context.WithCancel(t.Context())
	end()
	if got := try(ended); !errors.Is(got.err, context.Canceled) {
		t.Errorf("ended = %+v", got)
	}
}

// strayProcess has TestStrayProcess be a command that leaves its process
// group, so its killing misses it, and writes its pid to that file.
const strayProcess = "TIDEPOOL_TEST_STRAY"

// TestStrayProcess is the command of TestLeftCommands.
func TestStrayProcess(t *testing.T) { //nolint:paralleltest // a process of its own
	file := os.Getenv(strayProcess)
	if file == "" {
		t.Skip("started by TestLeftCommands")
	}
	group, err := syscall.Getpgid(os.Getppid())
	if err == nil {
		err = syscall.Setpgid(0, group)
	}
	if err == nil {
		err = os.WriteFile(file+".new", []byte(strconv.Itoa(os.Getpid())), 0o600)
	}
	if err == nil {
		err = os.Rename(file+".new", file)
	}
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Minute)
}

// TestLeftCommands: a command of the agent's own and a sync worker that
// don't end once they were killed are left, with a warning.
func TestLeftCommands(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func(ctx context.Context, log *slog.Logger, command string) error{
		"command": func(ctx context.Context, log *slog.Logger, command string) error {
			err := HostSystem{OutputDir: t.TempDir(), Log: log, stays: time.Millisecond}.Run(ctx, io.Discard, command)
			if !errors.Is(err, errStays) || !errors.Is(err, context.Canceled) {
				t.Errorf("the command = %v", err)
			}
			return err
		},
		"worker": func(ctx context.Context, log *slog.Logger, command string) error {
			_, err := ExecSyncRunner{Executable: command, Log: log, stays: time.Millisecond}.Run(ctx, homesync.Job{Root: "/"}, 0, 0, nil)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			command, file := filepath.Join(dir, "command"), filepath.Join(dir, "pid")
			exectest.Write(t, command, "#!/bin/sh\n"+strayProcess+"='"+file+"' exec '"+exe+"' -test.run '^TestStrayProcess$'\n")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			logs := &logtest.Buffer{}
			done := make(chan error, 1)
			go func() { done <- run(ctx, slog.New(slog.NewTextHandler(logs, nil)), command) }()
			pid := 0
			eventually(t, "the process", func() bool {
				b, _ := os.ReadFile(file) // #nosec G304 -- the test's own file.
				pid, _ = strconv.Atoi(string(b))
				return pid > 0
			})
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
			cancel()
			if err := within(t, "the end", done); err == nil {
				t.Error("it succeeded")
			}
			if err := syscall.Kill(pid, 0); err != nil {
				t.Errorf("the process was waited for: %v", err)
			}
			if !strings.Contains(logs.String(), "went on without a process that doesn't end") {
				t.Errorf("logged %q", logs.String())
			}
		})
	}
}

// TestAgentLogsWhatItLeaves: the agent logs a process of the owner's that
// it goes on without, whichever of its runners left it.
func TestAgentLogsWhatItLeaves(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	a, err := New(Options{URL: e.url + "/", CAPEM: e.pki.TLSCAPEM(), StateDir: t.TempDir(), JoinToken: e.joinToken, Clock: e.clock,
		Logger:   slog.New(slog.NewJSONHandler(e.agentLg, nil)),
		OwnerRun: func(context.Context, gen.AgentAccount, OwnerCommand, io.Writer) error { return &staysError{} }})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.boot.steps.owner.run(t.Context(), ada(false), OwnerCommand{Name: "git"}, io.Discard); !errors.Is(err, errStays) {
		t.Errorf("the command = %v", err)
	}
	if got := e.agentLg.String(); !strings.Contains(got, "went on without a process that doesn't end") || !strings.Contains(got, `"git"`) {
		t.Errorf("logged %q", got)
	}
}
