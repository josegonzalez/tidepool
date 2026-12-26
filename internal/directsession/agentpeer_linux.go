package directsession

import (
	"net"

	"golang.org/x/sys/unix"

	"github.com/josegonzalez/tidepool/internal/devcontainer"
)

// peerInCgroups reports whether the process that connected c runs in one
// of the groups. Where Linux gives a pidfd of it (6.5), the process is
// still there once its groups were read, so they aren't those of another
// that got its pid.
func peerInCgroups(c *net.UnixConn, groups []string) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	pid, pidfd := 0, -1
	var perr error
	if err := raw.Control(func(fd uintptr) {
		var u *unix.Ucred
		if u, perr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); perr != nil {
			return
		}
		pid = int(u.Pid)
		pidfd, perr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
		if perr == unix.ENOPROTOOPT {
			pidfd, perr = -1, nil
		}
	}); err != nil || perr != nil || pid <= 0 {
		return false
	}
	if pidfd >= 0 {
		defer func() { _ = unix.Close(pidfd) }()
	}
	b, err := readCgroup(pid)
	if err != nil || !devcontainer.InCgroups(b, groups) {
		return false
	}
	if pidfd < 0 {
		return true
	}
	// It is readable once the process ended.
	n, err := unix.Poll([]unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}, 0) //nolint:gosec // G115: a descriptor
	return err == nil && n == 0
}
