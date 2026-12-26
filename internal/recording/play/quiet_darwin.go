package play

import "golang.org/x/sys/unix"

// The requests that read a terminal's settings, change them, and change them
// dropping what was typed and not read.
const (
	getSettings   = unix.TIOCGETA
	setSettings   = unix.TIOCSETA
	setAndDiscard = unix.TIOCSETAF
)
