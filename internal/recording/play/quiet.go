//go:build linux || darwin

package play

import "golang.org/x/sys/unix"

// Quiet stops the terminal fd from showing what is typed, which would run in
// the shell afterwards, while the keys that send signals keep working. It
// returns what puts the terminal back and drops what was typed.
func Quiet(fd int) (restore func()) {
	before, err := unix.IoctlGetTermios(fd, getSettings)
	if err != nil {
		return func() {}
	}
	t := *before
	t.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.IEXTEN
	// NOFLSH keeps a signal key from dropping output, which could be a part
	// of a sequence.
	t.Lflag |= unix.ISIG | unix.NOFLSH
	_ = unix.IoctlSetTermios(fd, setSettings, &t)
	return func() { _ = unix.IoctlSetTermios(fd, setAndDiscard, before) }
}
