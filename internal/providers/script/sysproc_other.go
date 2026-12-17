//go:build !linux

package script

import "syscall"

// sysProcAttr puts the script in a process group of its own. Only Linux
// can have the kernel kill it if the server dies first.
func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}
