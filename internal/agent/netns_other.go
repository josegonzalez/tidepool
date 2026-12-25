//go:build !linux

package agent

import (
	"context"
	"errors"
	"net"
)

// netnsDial is Linux's alone: elsewhere there is no devcontainer's
// network to enter.
func netnsDial(context.Context, int, func() error, func() (net.Conn, error)) (net.Conn, error) {
	return nil, errors.New("its network can only be entered on Linux")
}
