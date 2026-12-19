//go:build !linux && !darwin

package mosh

import (
	"errors"
	"net"
)

// peerUID can't read a socket peer's user here, so mosh-attach trusts
// no socket.
func peerUID(*net.UnixConn) (int, error) {
	return -1, errors.New("mosh: can't check who serves the socket on this system")
}
