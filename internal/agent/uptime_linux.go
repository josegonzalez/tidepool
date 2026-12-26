package agent

import (
	"time"

	"golang.org/x/sys/unix"
)

// sinceBoot is the time since the machine started, 0 when it can't be
// told. It is the clock a process's start time in /proc/<pid>/stat comes
// from. /proc/uptime isn't always: a container's can be its own.
func sinceBoot() time.Duration {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return 0
	}
	return time.Duration(ts.Nano())
}
