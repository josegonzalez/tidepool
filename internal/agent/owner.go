package agent

import (
	"io/fs"
	"os"
	"syscall"
)

// ownedByMe reports whether the agent's effective user owns fi.
func ownedByMe(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Geteuid())
}
