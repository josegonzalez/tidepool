package previews

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// TunnelDialer is the Options.Dial that connects to a port through a
// server's agent's tunnel (§7.6.2): in its owner's devcontainer while
// one runs, and on the server's own loopback when it doesn't or nothing
// answers there (§7.20.3), naming the failures the proxy tells apart.
func TunnelDialer(tunnels *tunnel.Hub) func(ctx context.Context, vmID string, port int, public bool) (net.Conn, error) {
	return func(ctx context.Context, vmID string, port int, public bool) (net.Conn, error) {
		c, err := tunnel.DialAgentPreview(ctx, tunnels, pki.Identity{Kind: pki.KindVM, ID: vmID}, port, public)
		return c, dialError(err)
	}
}

// dialError names a tunnel's failure as the proxy knows it.
func dialError(err error) error {
	refused, ok := errors.AsType[*tunnel.RefusedError](err)
	switch {
	case errors.Is(err, tunnel.ErrTooManyStreams), ok && refused.Full:
		return fmt.Errorf("%w: %w", errCrowded, err)
	case errors.Is(err, tunnel.ErrNoTunnel):
		return ErrOffline
	case errors.Is(err, tunnel.ErrRefused):
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return err
}
