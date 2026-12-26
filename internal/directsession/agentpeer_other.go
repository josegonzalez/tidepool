//go:build !linux

package directsession

import "net"

// peerInCgroups can't tell here, and devcontainers run on Linux.
func peerInCgroups(*net.UnixConn, []string) bool { return false }
