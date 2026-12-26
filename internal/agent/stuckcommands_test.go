package agent

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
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
	exe := execOwnerWait(t.TempDir(), time.Hour, time.Millisecond)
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
			c <- answer{out, err}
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
