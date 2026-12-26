package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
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
	// Guest is set when the target is a server shared with the user
	// (§7.17.1) and not their own: the hop logs in to an account of
	// their own there, which Options.Guest makes first. Owner is then
	// the username of the server's owner.
	Guest bool
	Owner string
	// Host is set for a connection to the server itself rather than its
	// devcontainer (§7.20.3): the hop's certificate carries
	// devcontainer.HostExtension, which keeps its sessions out of the
	// container.
	Host bool
	// Action is what connecting did before the hop, audited in
	// gateway.connect: "" for a server that was running, or one of
	// ActionStart, ActionCreate, ActionWait and ActionMenu.
	Action string
	// SharedHint, for a registered host, tells how to reach the server
	// shared with the user that has the host's name, when there is one.
	SharedHint string
}

// Connect actions.
const (
	ActionStart  = "start"
	ActionCreate = "create"
	ActionWait   = "wait"
	ActionMenu   = "menu"
)

// Route is where a connection goes: a target to hop to at once, or a
// flow to run on the client's first session (a menu, a confirmation, or
// waiting for a server to start or be created) that returns the target.
type Route struct {
	// Target is the target, or the server the flow is about.
	Target Target
	// Connect, when set, runs on the client's first session once it
	// asks for a shell, a command or a subsystem, and returns the target
	// to hop to or a *Refusal. Its context ends when the connection
	// closes.
	Connect func(ctx context.Context, t *Term) (Target, error)
	// logins are the user's logins on a registered host the address named
	// without one, for a ProxyJump whose SSH user name is one of them.
	logins []string
	// userNamed is set for a registered host that a user other than an
	// admin enrolled, and so named.
	userNamed bool
}

// Resolver finds the route the SSH user name of a connection asks for,
// for the authenticated user (§7.11.2). It returns a *Refusal when the
// user can't reach it, with the route's target when it found one.
type Resolver func(ctx context.Context, u auth.User, requested string) (Route, error)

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
	CodeNoServer     = "no_server"
	CodeNotRunning   = "not_running"
	CodeAgentOffline = "agent_offline"
	CodeTooMany      = "too_many_connections"
	CodeHopFailed    = "hop_failed"
	// CodeTurnedAway is an sshd that closed the connection before SSH
	// started, as it does for a while after failed logins.
	CodeTurnedAway    = "sshd_turned_away"
	CodeUserDisabled  = "user_disabled"
	CodeNotAllowed    = "not_allowed"
	CodeAuthFailed    = "auth_failed"
	CodeNoServerNamed = "no_server_named"
	CodeProxyStale    = "proxy_sign_in_stale"
	// CodeUnavailable is a web terminal opened while the gateway stops.
	CodeUnavailable = "gateway_unavailable"
	// CodeConnectionClosed is a connection that closed after
	// authenticating and before its hop opened, such as by its client
	// leaving; nothing is shown, as no one is left to see it.
	CodeConnectionClosed = "connection_closed"
	// CodeNoSession is a connection that needed a session for its
	// menu, confirmation or progress and didn't open one in time.
	CodeNoSession = "no_session"
	// CodeNeedsTerminal is a connection that needed to ask the user
	// something and has no PTY to ask on.
	CodeNeedsTerminal = "needs_terminal"
	// CodeCanceled is a user who quit the menu, said no or stopped
	// waiting, and CodeIdle one who answered nothing in time.
	CodeCanceled = "canceled"
	CodeIdle     = "idle_timeout"
	// CodeNoTemplate is a create on connect with no template the user
	// may use.
	CodeNoTemplate = "no_template"
	// CodeCreateFailed and CodeStartFailed are a create or a start on
	// connect that the server refused.
	CodeCreateFailed = "create_failed"
	CodeStartFailed  = "start_failed"
	// CodeQuotaExceeded is a create or start on connect that one of the
	// user's quotas refused (§7.21.1).
	CodeQuotaExceeded = "quota_exceeded"
	// CodeServerFailed is a server that failed, and CodeWaitTimeout one
	// that wasn't running in time, while the connection waited for it.
	CodeServerFailed = "server_failed"
	CodeWaitTimeout  = "wait_timeout"
	// CodeHostKeyUnknown is a server that presented an SSH host key
	// when none is pinned for it, and CodeHostKeyChanged one whose key
	// doesn't match the pinned ones (§7.11.7).
	CodeHostKeyUnknown = "host_key_unknown"
	CodeHostKeyChanged = "host_key_changed"
)

// hostKeyRefusal is the refusal for a host key check's error: a
// *hostkeys.Mismatch tells the user what happened and what to do; any
// other error is the check failing, refused as a failed hop.
func hostKeyRefusal(t Target, err error) error {
	m := &hostkeys.Mismatch{}
	switch {
	case err == nil:
		return nil
	case !errors.As(err, &m):
		return err
	case m.Pending && t.registered():
		return &Refusal{Code: CodeHostKeyUnknown, Message: fmt.Sprintf("host %q presented an SSH host key Tidepool hasn't pinned (%s), "+
			"so the gateway didn't connect. Ask an admin to review the key on Needs attention", t.Name, m.Fingerprint)}
	case t.registered():
		return &Refusal{Code: CodeHostKeyChanged, Message: fmt.Sprintf("host %q presented an SSH host key that doesn't match "+
			"the keys Tidepool pinned for it (%s), so the gateway didn't connect, in case it isn't the host. Ask an admin to "+
			"review the key on Needs attention", t.Name, m.Fingerprint)}
	case m.Pending:
		return &Refusal{Code: CodeHostKeyUnknown, Message: fmt.Sprintf("server %q presented an SSH host key Tidepool hasn't pinned (%s), "+
			"so the gateway didn't connect: its agent hasn't reported its keys yet. Try again in a minute, or ask an admin to "+
			"check the key on Needs attention", t.Name, m.Fingerprint)}
	default:
		return &Refusal{Code: CodeHostKeyChanged, Message: fmt.Sprintf("server %q presented an SSH host key that doesn't match "+
			"the keys Tidepool pinned for it (%s), so the gateway didn't connect, in case it isn't the server. Ask an admin to "+
			"review the key on Needs attention", t.Name, m.Fingerprint)}
	}
}

// maxShownName bounds a requested name repeated in a message.
const maxShownName = 64

// shown is a requested name safe to repeat to the user.
func shown(name string) string {
	if len(name) > maxShownName {
		name = name[:maxShownName] + "..."
	}
	return fmt.Sprintf("%q", name)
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

// dialUser is the key of the id of the user a target is dialed for.
type dialUser struct{}

// withAccount is the key set when the user's own account is asked for over
// the target's tunnel once the connection is open, and accountConn that of
// the connection then (tunnel.GuestRequest.Conn).
type (
	withAccount struct{}
	accountConn struct{}
)

// crowded reports whether err is that of a tunnel with no stream left for
// what was asked.
func crowded(err error) bool {
	refused, ok := errors.AsType[*tunnel.RefusedError](err)
	return errors.Is(err, tunnel.ErrTooManyStreams) || ok && refused.Full
}

// tooCrowded refuses a connection to a target whose tunnel is crowded.
func tooCrowded(t Target) *Refusal {
	return &Refusal{Code: CodeTooMany, Message: fmt.Sprintf(
		"%s %q has too many connections open; close one of yours you don't need, or try again in a moment", t.kind(), t.Name)}
}

// TunnelDialer dials a target's sshd at port through its agent's tunnel,
// for the user the hop is for, whose share of its streams is limited
// (tunnel.Tunnel.DialUser).
func TunnelDialer(hub *tunnel.Hub, port int) Dialer {
	return func(ctx context.Context, t Target) (net.Conn, error) {
		user, _ := ctx.Value(dialUser{}).(string)
		c, err := tunnel.DialAgent(ctx, hub, t.Agent, user, port, ctx.Value(withAccount{}) != nil)
		if crowded(err) {
			return nil, tooCrowded(t)
		}
		if errors.Is(err, tunnel.ErrNoTunnel) {
			return nil, &Refusal{Code: CodeAgentOffline,
				Message: fmt.Sprintf("%s %q is not connected to Tidepool right now; try again in a moment", t.kind(), t.Name)}
		}
		return c, err
	}
}
