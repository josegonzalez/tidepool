package agent

import "syscall"

// hostKiller is the system's own.
var hostKiller = accountKiller{guests: hostGuests, setgroups: syscall.Setgroups, setresgid: syscall.Setresgid, setresuid: syscall.Setresuid,
	getuid: syscall.Getuid, geteuid: syscall.Geteuid, kill: syscall.Kill}
