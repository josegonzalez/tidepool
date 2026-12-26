//go:build !linux

package server

import "syscall"

// socketEnded reports whether the connection was reset or timed out. macOS
// keeps the temporary errors of a connection that goes on, such as an
// unreachable host's, apart from SO_ERROR (t_softerror in its kernel's
// tcp_notify and tcp_output), and its poll has no POLLERR for this.
func socketEnded(fd uintptr) bool {
	v, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_ERROR)
	return err != nil || v != 0
}
