package agent

import (
	"os/exec"
	"syscall"
)

// setProcessGroup runs cmd in a process group of its own, and kills the
// whole group when its context ends, so a script's children don't
// outlive its time limit.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
