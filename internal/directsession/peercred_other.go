//go:build !linux && !darwin

package directsession

import (
	"errors"
	"net"
)

// peerUID can't read a socket peer's user here, so the agent serves
// no wrapper.
func peerUID(*net.UnixConn) (int, error) {
	return -1, errors.New("directsession: can't check who connected to the socket on this system")
}
