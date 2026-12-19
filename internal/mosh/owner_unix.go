//go:build unix

package mosh

import (
	"os"
	"syscall"
)

// ownedBySelf reports whether fi is owned by this process's user.
func ownedBySelf(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}
