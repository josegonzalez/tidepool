package previews

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// TunnelDialer is the Options.Dial that connects to a port on a
// server's loopback through its agent's tunnel (§7.6.2), naming the
// failures the proxy tells apart.
func TunnelDialer(tunnels *tunnel.Hub) func(ctx context.Context, vmID string, port int) (net.Conn, error) {
	return func(ctx context.Context, vmID string, port int) (net.Conn, error) {
		c, err := tunnel.DialAgent(ctx, tunnels, pki.Identity{Kind: pki.KindVM, ID: vmID}, port)
		return c, dialError(err)
	}
}

// dialError names a tunnel's failure as the proxy knows it.
func dialError(err error) error {
	switch {
	case errors.Is(err, tunnel.ErrNoTunnel):
		return ErrOffline
	case errors.Is(err, tunnel.ErrRefused):
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return err
}
