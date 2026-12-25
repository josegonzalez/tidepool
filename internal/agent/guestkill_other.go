//go:build !linux

package agent

import "syscall"

// hostKiller is the system's own: the real and effective ids root sets
// set the saved ones too, so a run takes one uid and fails at a second.
// The agent runs on Linux.
var hostKiller = accountKiller{guests: hostGuests, setgroups: syscall.Setgroups, setresgid: setre(syscall.Setregid), setresuid: setre(syscall.Setreuid),
	getuid: syscall.Getuid, geteuid: syscall.Geteuid, kill: syscall.Kill,
	scheduling: func() func() { return func() {} }}

// setre sets the real and effective ids with fn.
func setre(fn func(r, e int) error) func(r, e, s int) error {
	return func(r, e, _ int) error { return fn(r, e) }
}
