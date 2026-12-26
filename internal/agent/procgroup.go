package agent

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// setProcessGroup runs cmd in a process group of its own, and kills the
// whole group when its context ends, so a script's children don't
// outlive its time limit.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

const (
	// askedWait is how long an owner's command has to end once it was
	// asked to, before it is killed.
	askedWait = 5 * time.Second
	// killedWait is how long the processes of a killed command are waited
	// for.
	killedWait = time.Second
)

// askFirst has cmd, which setProcessGroup set up, asked to end with
// SIGTERM when its context ends, and killed only when something of its
// group still runs once the channel that asked returns then has sent. The
// command's Wait returns after that, so nothing of the group runs then,
// only what left it, as a daemon in a session of its own.
func askFirst(cmd *exec.Cmd, asked func() <-chan time.Time) {
	kill := cmd.Cancel
	cmd.Cancel = func() error {
		group := cmd.Process.Pid
		_ = syscall.Kill(-group, syscall.SIGTERM)
		if groupEnds(group, asked()) {
			return nil
		}
		err := kill()
		groupEnds(group, time.After(killedWait))
		return err
	}
}

// errStays is a command that hasn't ended long after its context did: it
// was killed and can't be collected, as when another process of the
// owner's traces it. It runs nothing any more, but one stuck in a system
// call, as a write to a network filesystem, may still finish that call.
var errStays = errors.New("the process was killed and can't be collected; another process may be tracing it")

// staysError is errStays with why the command was killed, and what else
// it counts as, which its message leaves out.
type staysError struct{ also []error }

func (e *staysError) Error() string   { return errStays.Error() }
func (e *staysError) Unwrap() []error { return append([]error{errStays}, e.also...) }

// runWithin runs a command, the Run or Wait of a Cmd whose Cancel ends it
// with ctx, and returns errStays when it hasn't ended wait after ctx did:
// whoever waited for it would keep what they hold for as long as its
// tracer likes. Nothing that the command or its Cmd may still change is to
// be looked at then.
func runWithin(ctx context.Context, run func() error, wait time.Duration) error {
	ended := make(chan error, 1)
	go func() { ended <- run() }()
	select {
	case err := <-ended:
		return err
	case <-ctx.Done():
	}
	late := time.NewTimer(wait)
	defer late.Stop()
	select {
	case err := <-ended:
		return err
	case <-late.C:
		return &staysError{also: []error{ctx.Err()}}
	}
}

// runFiles is cmd's Run for runWithin, which closes the files the command
// was given once it ended. A command that is left may still be starting
// with them, so whoever started it doesn't close them.
func runFiles(cmd *exec.Cmd, files ...*os.File) func() error {
	return func() error {
		defer closeFiles(files...)
		return cmd.Run()
	}
}

// closeFiles closes the files that aren't nil.
func closeFiles(files ...*os.File) {
	for _, f := range files {
		if f != nil {
			_ = f.Close()
		}
	}
}

// warnLeft logs a command, what, that was left (errStays), and returns err.
func warnLeft(log *slog.Logger, what string, err error) error {
	if log != nil && errors.Is(err, errStays) {
		log.Warn("agent: went on without a process that doesn't end", slog.String("command", what), slog.String("error", err.Error()))
	}
	return err
}

// forAsked is an ended command's time to end by itself, for askFirst.
func forAsked(d time.Duration) func() <-chan time.Time {
	return func() <-chan time.Time { return time.After(d) }
}

// groupEnds waits until the process group has no process left, at most
// until late sends, and reports whether it has none.
func groupEnds(group int, late <-chan time.Time) bool {
	look := time.NewTicker(20 * time.Millisecond)
	defer look.Stop()
	for syscall.Kill(-group, 0) == nil {
		select {
		case <-late:
			return false
		case <-look.C:
		}
	}
	return true
}
