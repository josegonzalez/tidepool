package agent

import (
	"os/exec"
	"syscall"
	"time"
)

// setProcessGroup runs cmd in a process group of its own, and kills the
// whole group when its context ends, so a script's children don't
// outlive its time limit.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

const (
	// askedWait is how long an owner's command has to end once it was
	// asked to, before it is killed.
	askedWait = 5 * time.Second
	// killedWait is how long the processes of a killed command are waited
	// for.
	killedWait = time.Second
)

// askFirst has cmd, which setProcessGroup set up, asked to end with
// SIGTERM when its context ends, and killed only when something of its
// group still runs after wait. The command's Wait returns after that, so
// nothing of the group runs then, only what left it, as a daemon in a
// session of its own.
func askFirst(cmd *exec.Cmd, wait time.Duration) {
	kill := cmd.Cancel
	cmd.Cancel = func() error {
		group := cmd.Process.Pid
		_ = syscall.Kill(-group, syscall.SIGTERM)
		if groupEnds(group, wait) {
			return nil
		}
		err := kill()
		groupEnds(group, killedWait)
		return err
	}
}

// groupEnds waits until the process group has no process left, at most
// limit, and reports whether it does.
func groupEnds(group int, limit time.Duration) bool {
	late := time.NewTimer(limit)
	defer late.Stop()
	look := time.NewTicker(20 * time.Millisecond)
	defer look.Stop()
	for syscall.Kill(-group, 0) == nil {
		select {
		case <-late.C:
			return false
		case <-look.C:
		}
	}
	return true
}
