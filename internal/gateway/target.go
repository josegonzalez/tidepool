package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// SSHPort is the port of a server's sshd on its loopback, which the
// gateway reaches through the agent's tunnel.
const SSHPort = 22

// Target is the machine a connection reaches.
type Target struct {
	// Agent is the agent whose tunnel leads to it.
	Agent pki.Identity
	// Name is its name, as the user addressed it.
	Name string
	// Login is the account the hop logs in to (Login).
	Login string
}

// Resolver finds the target the SSH user name of a connection asks for,
// for the authenticated user. It returns a *Refusal when the user can't
// reach it, with the target when it found one. #43 adds the forms of §7.11.2 beyond a bare server name, the
// menu and connecting to stopped or missing servers.
type Resolver func(ctx context.Context, u auth.User, requested string) (Target, error)

// Dialer connects to a target's sshd.
type Dialer func(ctx context.Context, t Target) (net.Conn, error)

// Refusal is a connection the gateway refuses after authentication. Its
// message is shown to the user and its code is audited.
type Refusal struct {
	// Code is the audit entry's error code, such as no_server.
	Code string
	// Message is what the user sees, without a trailing newline.
	Message string
}

func (r *Refusal) Error() string { return "gateway: " + r.Message }

// Refusal codes.
const (
	CodeNoServer      = "no_server"
	CodeNotRunning    = "not_running"
	CodeAgentOffline  = "agent_offline"
	CodeTooMany       = "too_many_connections"
	CodeHopFailed     = "hop_failed"
	CodeUserDisabled  = "user_disabled"
	CodeNotAllowed    = "not_allowed"
	CodeAuthFailed    = "auth_failed"
	CodeNoServerNamed = "no_server_named"
	CodeProxyStale    = "proxy_sign_in_stale"
	// CodeConnectionClosed is a connection that closed after
	// authenticating and before its hop opened, such as by its client
	// leaving; nothing is shown, as no one is left to see it.
	CodeConnectionClosed = "connection_closed"
)

// maxShownName bounds a requested name repeated in a message.
const maxShownName = 64

// shown is a requested name safe to repeat to the user.
func shown(name string) string {
	if len(name) > maxShownName {
		name = name[:maxShownName] + "..."
	}
	return fmt.Sprintf("%q", name)
}

// Servers lists servers (vms.Service).
type Servers interface {
	List(ctx context.Context, f vms.Filter) ([]vms.VM, error)
}

// ServerResolver resolves a bare server name among the user's own
// servers that aren't terminated, and reaches only running ones.
func ServerResolver(svc Servers) Resolver {
	return func(ctx context.Context, u auth.User, requested string) (Target, error) {
		// ssh sends the local user name when none is given: name the
		// form to use rather than a server that doesn't exist.
		noServer := &Refusal{Code: CodeNoServerNamed, Message: "name a server to connect to, as in ssh <server>@<gateway>"}
		if requested != "" && requested != u.Username && requested != vms.Login(u.Username, u.UID) {
			noServer = &Refusal{Code: CodeNoServer, Message: "you have no server named " + shown(requested)}
		}
		if !vms.ValidName(requested) {
			return Target{}, noServer
		}
		list, err := svc.List(ctx, vms.Filter{OwnerID: u.ID, Name: requested, Limit: 1})
		if err != nil {
			return Target{}, err
		}
		if len(list) == 0 {
			return Target{}, noServer
		}
		v := list[0]
		t := Target{Agent: pki.Identity{Kind: pki.KindVM, ID: v.ID}, Name: v.Name, Login: vms.Login(u.Username, u.UID)}
		if v.State != vms.StateRunning {
			return t, &Refusal{Code: CodeNotRunning,
				Message: fmt.Sprintf("server %q is %s; it must be running to connect", v.Name, v.State)}
		}
		return t, nil
	}
}

// RequireProxySignIn refuses the accounts stale reports, accounts the
// auth proxy made that haven't signed in through it recently
// (auth.Service.ProxySignInStale), for Options.Allow.
func RequireProxySignIn(stale func(auth.User) bool) func(context.Context, auth.User) error {
	return func(_ context.Context, u auth.User) error {
		if stale(u) {
			return &Refusal{Code: CodeProxyStale,
				Message: "your account hasn't signed in through the auth proxy recently; sign in to Tidepool through it again, then reconnect"}
		}
		return nil
	}
}

// TunnelDialer dials a target's sshd at port through its agent's tunnel.
func TunnelDialer(hub *tunnel.Hub, port int) Dialer {
	return func(ctx context.Context, t Target) (net.Conn, error) {
		c, err := tunnel.DialAgent(ctx, hub, t.Agent, port)
		if errors.Is(err, tunnel.ErrNoTunnel) {
			return nil, &Refusal{Code: CodeAgentOffline,
				Message: fmt.Sprintf("server %q is not connected to Tidepool right now; try again in a moment", t.Name)}
		}
		return c, err
	}
}
