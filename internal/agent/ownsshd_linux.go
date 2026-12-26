package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// inNet implements sshdHost.
func (kernel) inNet(path string, f func() error) error {
	done := make(chan error, 1)
	go func() {
		ns, err := openNet(path)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = ns.Close() }()
		done <- onNetns(ns, "the gateway's", f)
	}()
	return <-done
}

// openNet opens the network namespace mounted at path. It is
// fs.ErrNotExist when none is there, also when the file is.
func openNet(path string) (*os.File, error) {
	f, err := os.Open(path) // #nosec G304 -- the agent's own path.
	if err != nil {
		return nil, err
	}
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &st); err != nil || st.Type != unix.NSFS_MAGIC {
		_ = f.Close()
		return nil, fmt.Errorf("%s is no network namespace: %w", path, fs.ErrNotExist)
	}
	return f, nil
}

// makeNet implements sshdHost.
func (kernel) makeNet(path string) error {
	if f, err := openNet(path); err == nil {
		return f.Close()
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- the agent's own path.
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- offMain(func() error { return newNet(path) }) }()
	return <-done
}

// newNet mounts a new network namespace, with its loopback up, over the
// file at path, on a goroutine of its own, as the thread may not get back.
func newNet(path string) error {
	runtime.LockOSThread()
	mine := fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid())
	self, err := os.Open(mine) // #nosec G304 -- the thread's own.
	if err != nil {
		runtime.UnlockOSThread()
		return err
	}
	defer func() { _ = self.Close() }()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		runtime.UnlockOSThread()
		return err
	}
	if err = loopbackUp(); err == nil {
		if err = unix.Mount(mine, path, "", unix.MS_BIND, ""); err != nil {
			err = fmt.Errorf("mounting it: %w", err)
		}
	}
	if unix.Setns(int(self.Fd()), unix.CLONE_NEWNET) == nil {
		runtime.UnlockOSThread()
	}
	return err
}

// loopbackUp turns the loopback on in the thread's network namespace.
func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	ifr.SetUint16(unix.IFF_UP | unix.IFF_RUNNING)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
		return fmt.Errorf("turning its loopback on: %w", err)
	}
	return nil
}
