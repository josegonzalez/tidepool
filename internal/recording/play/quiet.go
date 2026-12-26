//go:build linux || darwin

package play

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Quiet stops the terminal fd from showing what is typed, which would run in
// the shell afterwards, while the keys that send signals keep working. It
// returns what puts the terminal back and drops what was typed.
func Quiet(fd int) (restore func()) {
	settings := silence(fd)
	stop := discard(fd)
	return func() {
		stop()
		settings()
	}
}

// silence changes the terminal's settings for Quiet, and returns what puts
// them back, dropping what was typed and not read.
func silence(fd int) (restore func()) {
	before, err := unix.IoctlGetTermios(fd, getSettings)
	if err != nil {
		return func() {}
	}
	t := *before
	t.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.IEXTEN
	// NOFLSH keeps a signal key from dropping output, which could be a part
	// of a sequence.
	t.Lflag |= unix.ISIG | unix.NOFLSH
	// One typed character is enough for discard.
	t.Cc[unix.VMIN], t.Cc[unix.VTIME] = 1, 0
	_ = unix.IoctlSetTermios(fd, setSettings, &t)
	return func() { _ = unix.IoctlSetTermios(fd, setAndDiscard, before) }
}

// discard drops what is typed on the terminal as it comes, until stop. A
// terminal holds only a few KB: Linux keeps back what comes after that, as
// from a large paste, and gives it to whoever reads once there is room,
// which would be the shell. It takes no signal keys then either.
func discard(fd int) (stop func()) {
	r, w, err := os.Pipe()
	if err != nil {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}, {Fd: int32(r.Fd()), Events: unix.POLLIN}} //nolint:gosec // G115: file descriptors are small
		for {
			if _, err := unix.Poll(fds, -1); errors.Is(err, unix.EINTR) {
				continue
			}
			// Anything but input means that the terminal is gone.
			if fds[1].Revents != 0 || fds[0].Revents != unix.POLLIN || dropInput(fd) != nil {
				return
			}
		}
	}()
	return func() {
		_ = w.Close()
		<-done
		_ = r.Close()
	}
}
