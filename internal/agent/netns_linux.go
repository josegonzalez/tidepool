package agent

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// netnsDial runs dial inside the network namespace of the process pid:
// it opens the namespace, runs check, and only then moves one locked
// thread into it for dial, and back. A socket stays in the namespace it
// was made in, so the connection is the container's while the agent's
// other threads never leave the server's own. A thread that can't move
// back is never used again: it ends with its goroutine, still locked.
//
// The goroutine owns the namespace's descriptor and closes it, so one
// that outlives ctx can't enter whatever takes its number next.
func netnsDial(ctx context.Context, pid int, check func() error, dial func() (net.Conn, error)) (net.Conn, error) {
	type result struct {
		c   net.Conn
		err error
	}
	done := make(chan result, 1)
	go func() {
		c, err := enterAndDial(pid, check, dial)
		done <- result{c, err}
	}()
	select {
	case r := <-done:
		return r.c, r.err
	case <-ctx.Done():
		go func() {
			if r := <-done; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// enterAndDial is netnsDial on a goroutine of its own, which ends right
// after it.
func enterAndDial(pid int, check func() error, dial func() (net.Conn, error)) (net.Conn, error) {
	ns, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		return nil, fmt.Errorf("its network can't be opened: %w", err)
	}
	defer func() { _ = ns.Close() }()
	// The process may have ended and its id been taken since docker
	// named it: the container must still be the owner's and run as that
	// process now the namespace is held.
	if err := check(); err != nil {
		return nil, err
	}
	var c net.Conn
	err = onNetns(ns, "its", func() (err error) {
		c, err = dial()
		return err
	})
	return c, err
}

// onNetns runs f on a thread in the network namespace ns, called whose in
// errors. It needs a goroutine of its own, as the thread may not get back.
func onNetns(ns *os.File, whose string, f func() error) error {
	return offMain(func() error { return switchNet(ns, whose, f) })
}

// offMain runs f on a thread other than the process's first, whose network
// is the one that /proc/self shows the rest of the agent.
func offMain(f func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if unix.Gettid() != unix.Getpid() {
		return f()
	}
	// Nothing else runs on this thread while it is held.
	done := make(chan error, 1)
	go func() { done <- f() }()
	return <-done
}

// switchNet is onNetns on this thread.
func switchNet(ns *os.File, whose string, f func() error) error {
	runtime.LockOSThread()
	self, err := os.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
	if err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("the agent's own network can't be opened: %w", err)
	}
	defer func() { _ = self.Close() }()
	if err := unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("%s network can't be entered: %w", whose, err)
	}
	err = f()
	if unix.Setns(int(self.Fd()), unix.CLONE_NEWNET) == nil {
		runtime.UnlockOSThread()
	}
	return err
}
