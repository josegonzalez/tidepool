package script

import "syscall"

// sysProcAttr puts the script in a process group of its own, and has the
// kernel kill it if the server dies first.
func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}
