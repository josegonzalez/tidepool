package play

import "golang.org/x/sys/unix"

// The requests that read a terminal's settings, change them, and change them
// dropping what was typed and not read.
const (
	getSettings   = unix.TCGETS
	setSettings   = unix.TCSETS
	setAndDiscard = unix.TCSETSF
)

// dropInput drops what was typed and not read.
func dropInput(fd int) error { return unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH) }
