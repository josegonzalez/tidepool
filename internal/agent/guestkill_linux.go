package agent

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// hostKiller is the system's own.
var hostKiller = accountKiller{guests: hostGuests, setgroups: syscall.Setgroups, setresgid: syscall.Setresgid, setresuid: threadSetresuid,
	getuid: syscall.Getuid, geteuid: syscall.Geteuid, kill: syscall.Kill, scheduling: scheduling}

// threadSetresuid sets the uids of the calling thread alone.
// syscall.Setresuid has every thread of the process set them, and waits
// for each to get a CPU: beside a guest's busy processes that takes
// seconds.
func threadSetresuid(r, e, s int) error {
	if _, _, errno := syscall.RawSyscall(unix.SYS_SETRESUID, uintptr(r), uintptr(e), uintptr(s)); errno != 0 {
		return errno
	}
	return nil
}

// scheduling reads the calling thread's scheduling policy, nice value and
// CPUs, and returns what gives them to it again, from any thread. What it
// may not set stays as it is: without CAP_SYS_NICE that is a policy or
// nice value that was lowered.
func scheduling() func() {
	tid := unix.Gettid()
	attr, attrErr := unix.SchedGetAttr(0, 0)
	var cpus unix.CPUSet
	cpusErr := unix.SchedGetaffinity(0, &cpus)
	return func() {
		if cpusErr == nil {
			_ = unix.SchedSetaffinity(tid, &cpus)
		}
		if attrErr == nil {
			// SchedSetAttr writes to what it is given, and two threads call
			// this at once.
			own := *attr
			_ = unix.SchedSetAttr(tid, &own, 0)
		}
	}
}
