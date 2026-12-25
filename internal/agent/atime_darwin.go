package agent

import (
	"syscall"
	"time"
)

// accessTime is a file's access time.
func accessTime(st *syscall.Stat_t) time.Time { return time.Unix(st.Atimespec.Unix()) }

// changeTime is when a file's inode last changed.
func changeTime(st *syscall.Stat_t) time.Time { return time.Unix(st.Ctimespec.Unix()) }
