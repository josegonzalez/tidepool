package directsession

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/josegonzalez/tidepool/internal/devcontainer"
)

// stopWait is how long the docker CLI has to end once the session in the
// container was ended, before it is killed.
const stopWait = 2 * time.Second

// supervise runs a gateway session's docker exec as the login shell's
// child, on the shell's own descriptors, or without a terminal with its
// input copied after the plan's Lead, and returns its exit status.
// When the client goes away first, as sshd hanging up, ending the
// session (SIGTERM) or closing the session's output when the gateway
// closed its channel for a limit, a revocation or a recording that
// failed, what the session left running in the container is ended
// (devcontainer.Plan's Cleanup) and the docker CLI with it. A hang-up of
// the terminal reaches the docker CLI too, which may end of it first:
// one that ended by a signal, or as the client went, is cleaned up after
// the same.
func (w *wrapper) supervise(ctx context.Context, p *devcontainer.Plan) int {
	stdin, stdout, stderr := w.o.Stdin, w.o.Stdout, w.o.Stderr
	if stdin == nil {
		stdin = os.Stdin
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	envFile, err := envPipe(p)
	if err != nil {
		return w.fail("docker couldn't start to enter the devcontainer: " + err.Error())
	}
	input, copyInput, err := leadIn(p.Lead, stdin)
	if err != nil {
		_ = envFile.Close()
		return w.fail("docker couldn't start to enter the devcontainer: " + err.Error())
	}
	cmd := &exec.Cmd{Path: p.Path, Args: p.Argv, Env: p.Env, Stdin: input, Stdout: stdout, Stderr: stderr,
		ExtraFiles: []*os.File{envFile}}
	// A terminal's interrupt and quit reach the docker CLI, which puts
	// the terminal in raw mode; the shell itself only watches.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGPIPE)
	defer signal.Stop(sigs)
	err = cmd.Start()
	_ = envFile.Close()
	copyInput(err == nil)
	if err != nil {
		return w.fail("docker couldn't start to enter the devcontainer: " + err.Error())
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	gone, stopWatch := watchGone(stdout, stderr)
	defer stopWatch()
	end := func() int {
		w.cleanup(ctx, p)
		select {
		case err := <-done:
			status, _ := exitOf(err, cmd)
			return status
		case <-w.after(stopWait):
		}
		_ = cmd.Process.Kill()
		status, _ := exitOf(<-done, cmd)
		return status
	}
	for {
		select {
		case err := <-done:
			status, exit := exitOf(err, cmd)
			if exit.Signal != "" || ctx.Err() != nil || ending(sigs) || hungUp(stdout, stderr) {
				w.cleanup(ctx, p)
			}
			return status
		case s := <-sigs:
			if s == syscall.SIGHUP || s == syscall.SIGTERM {
				return end()
			}
		case <-gone:
			return end()
		case <-ctx.Done():
			return end()
		}
	}
}

// leadIn returns the descriptor docker reads lead and then stdin from:
// stdin itself when there is no lead. The caller calls start once docker
// was started, or with false when it couldn't be, which closes this
// side's copy. The copying goes on by itself until stdin ends or docker
// has ended: nothing waits for it, since the user may keep the input
// open after the command has ended, and it ends with the login shell.
func leadIn(lead []byte, stdin *os.File) (input *os.File, start func(bool), err error) {
	if len(lead) == 0 {
		return stdin, func(bool) {}, nil
	}
	r, to, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	return r, func(started bool) {
		_ = r.Close()
		if !started {
			_ = to.Close()
			return
		}
		go func() {
			defer func() { _ = to.Close() }()
			if _, err := to.Write(lead); err == nil {
				_, _ = io.Copy(to, stdin)
			}
		}()
	}, nil
}

// ending reports whether a signal that ends the session waits in sigs,
// and empties it.
func ending(sigs <-chan os.Signal) bool {
	found := false
	for {
		select {
		case s := <-sigs:
			found = found || s == syscall.SIGHUP || s == syscall.SIGTERM
		default:
			return found
		}
	}
}

// hungUp reports whether one of the files is hung up, or its reader went
// away, now.
func hungUp(files ...*os.File) bool {
	fds := pollFds(files)
	_, err := unix.Poll(fds, 0)
	return err == nil && anyGone(fds)
}

// pollFds are the files' descriptors, for unix.Poll to tell of a hang-up.
func pollFds(files []*os.File) []unix.PollFd {
	var fds []unix.PollFd
	for _, f := range files {
		if f != nil {
			fds = append(fds, unix.PollFd{Fd: int32(f.Fd())}) // #nosec G115 -- a descriptor fits.
		}
	}
	return fds
}

// anyGone reports whether unix.Poll found one of fds hung up, or its
// reader gone.
func anyGone(fds []unix.PollFd) bool {
	return slices.ContainsFunc(fds, func(fd unix.PollFd) bool {
		return fd.Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0
	})
}

// after is the wrapper's clock's After.
func (w *wrapper) after(d time.Duration) <-chan time.Time {
	if w.clk != nil {
		return w.clk.After(d)
	}
	return time.After(d)
}

// watchGone reports, by closing gone, when one of the files is hung up
// or its reader went away: sshd closed the session's descriptors. stop
// ends the watch.
func watchGone(files ...*os.File) (gone <-chan struct{}, stop func()) {
	ch := make(chan struct{})
	r, wake, err := os.Pipe()
	if err != nil {
		return ch, func() {}
	}
	// #nosec G115 -- a descriptor fits.
	fds := append([]unix.PollFd{{Fd: int32(r.Fd()), Events: unix.POLLIN}}, pollFds(files)...)
	go func() {
		defer func() { _ = r.Close() }()
		for {
			_, err := unix.Poll(fds, -1)
			if err != nil && !errors.Is(err, unix.EINTR) {
				return
			}
			if fds[0].Revents != 0 {
				return
			}
			if anyGone(fds[1:]) {
				close(ch)
				return
			}
		}
	}()
	return ch, func() { _ = wake.Close() }
}
