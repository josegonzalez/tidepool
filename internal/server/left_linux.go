package server

import "golang.org/x/sys/unix"

// socketEnded reports whether the connection was reset or timed out. It
// polls for POLLERR, as SO_ERROR also gives the temporary errors of a
// connection that goes on, such as an unreachable host's. POLLHUP comes with
// POLLERR then, but alone it says that both sides finished sending, when the
// client's last data may still wait to be read.
func socketEnded(fd uintptr) bool {
	fds := []unix.PollFd{{Fd: int32(fd)}} // #nosec G115 -- a file descriptor fits.
	n, err := unix.Poll(fds, 0)
	return err == nil && n > 0 && fds[0].Revents&unix.POLLERR != 0
}
