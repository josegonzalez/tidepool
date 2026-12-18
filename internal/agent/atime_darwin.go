package agent

import (
	"syscall"
	"time"
)

// accessTime is a file's access time.
func accessTime(st *syscall.Stat_t) time.Time { return time.Unix(st.Atimespec.Unix()) }
