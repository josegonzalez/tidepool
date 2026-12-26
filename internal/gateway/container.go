package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Port forwards into the devcontainer (§7.20.3). A local forward (-L)
// to localhost, 127.0.0.1 or ::1, as tidepool forward opens, reaches the
// port in the devcontainer its owner's sessions start in, through the
// agent's tunnel. When the agent answers that none is running, the
// forward goes through the server's sshd, as every other one does: to
// another address, on a connection to the server itself (Host) or a
// guest's or to a registered host, remote forwards (-R) and Unix sockets.

// ContainerDialer connects to port on host, a loopback address or
// localhost, in the devcontainer of the server t names:
// tunnel.ErrNoContainer when its owner has none running.
type ContainerDialer func(ctx context.Context, t Target, host string, port int) (net.Conn, error)

// TunnelContainerDialer is the ContainerDialer through the agents'
// tunnels.
func TunnelContainerDialer(hub *tunnel.Hub) ContainerDialer {
	return func(ctx context.Context, t Target, host string, port int) (net.Conn, error) {
		return tunnel.DialAgentForward(ctx, hub, t.Agent, host, port)
	}
}

// containerAddr is the address of a direct-tcpip channel that goes into
// the devcontainer of t, when one is running, ok false for one that
// goes through the server's sshd in any case.
func (ss *session) containerAddr(t Target, typ string, extra []byte) (host string, port int, ok bool) {
	if ss.srv.o.ContainerDial == nil || t.Guest || t.Host || t.registered() || typ != chanDirectTCPIP {
		return "", 0, false
	}
	var m struct {
		Addr     string
		Port     uint32
		OrigAddr string
		OrigPort uint32
	}
	if ssh.Unmarshal(extra, &m) != nil || m.Port < 1 || m.Port > 65535 {
		return "", 0, false
	}
	host, ok = loopbackHost(m.Addr)
	return host, int(m.Port), ok
}

// loopbackHost is localhost, 127.0.0.1 or ::1 when host is that one, in
// any spelling. The loopback's other addresses are the server's.
func loopbackHost(host string) (string, bool) {
	if strings.EqualFold(host, "localhost") {
		return "localhost", true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || (ip != netip.IPv6Loopback() && ip != netip.AddrFrom4([4]byte{127, 0, 0, 1})) {
		return "", false
	}
	return ip.String(), true
}

// openContainer opens the forward into the devcontainer as a channel,
// for proxyForward, which ends with the gateway's connection, ctx. It is
// tunnel.ErrNoContainer when the server has none running.
func (ss *session) openContainer(ctx context.Context, t Target, host string, port int) (ssh.Channel, <-chan *ssh.Request, error) {
	c, err := ss.srv.o.ContainerDial(ctx, t, host, port)
	if errors.Is(err, tunnel.ErrNoContainer) {
		return nil, nil, err
	}
	if err != nil {
		reason := ssh.ConnectionFailed
		var refused *tunnel.RefusedError
		msg := "the other side refused the connection"
		switch {
		case errors.As(err, &refused):
			msg = fmt.Sprintf("%s; a service on the server itself is reached through %s~host", printable(refused.Reason), t.Name)
		case errors.Is(err, tunnel.ErrNoTunnel):
			msg = fmt.Sprintf("server %q is not connected to Tidepool right now; try again in a moment", t.Name)
		case errors.Is(err, tunnel.ErrTooManyForwards):
			reason = ssh.ResourceShortage
			msg = fmt.Sprintf("at most %d forwarded connections into the devcontainer of server %q are allowed at once; close one and try again",
				tunnel.MaxContainerForwards, t.Name)
		case errors.Is(err, tunnel.ErrTooManyStreams):
			reason = ssh.ResourceShortage
			msg = fmt.Sprintf("server %q has too many connections open for another forward; close one of yours you don't need, or try again in a moment", t.Name)
		}
		return nil, nil, &ssh.OpenChannelError{Reason: reason, Message: msg}
	}
	reqs := make(chan *ssh.Request)
	close(reqs)
	return connChannel{c, context.AfterFunc(ctx, func() { _ = c.Close() })}, reqs, nil
}

// connChannel is a connection as the server side of a forwarded
// channel.
type connChannel struct {
	net.Conn
	// release forgets the connection's end with the gateway's.
	release func() bool
}

func (c connChannel) Close() error {
	c.release()
	return c.Conn.Close()
}

func (c connChannel) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	// A connection that can't end its writing alone ends whole, or the
	// relay would wait on it forever.
	return c.Close()
}

func (connChannel) SendRequest(string, bool, []byte) (bool, error) { return false, nil }

func (connChannel) Stderr() io.ReadWriter { return discardRW{} }

// discardRW is a stderr nothing is written to or read from.
type discardRW struct{}

func (discardRW) Read([]byte) (int, error)    { return 0, io.EOF }
func (discardRW) Write(p []byte) (int, error) { return len(p), nil }
