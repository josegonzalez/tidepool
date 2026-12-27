package tunnel

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// TypeDirect gives a registered host's agent the logins that users may use
// directly, past the gateway (PRD §7.35.4): it answers, reads the DirectSet
// the control server then writes, has sshd let in just those, and writes a
// DirectResult before closing the stream. An agent of a version without it
// refuses it.
const TypeDirect = "direct"

// MaxDirect bounds a DirectSet, which has at most MaxDirectLogins logins and
// MaxDirectEnded ended ones.
const (
	MaxDirect       = 96 << 10
	MaxDirectLogins = 256
	// MaxDirectEnded is the most leases a set says have ended.
	MaxDirectEnded = 1024
	// maxRefused bounds a DirectResult's Refused.
	maxRefused = 32
)

// DirectSet is every login of a host that users may use directly now. The
// host's plan has it too.
type DirectSet struct {
	// Revision goes up with each change to the host's logins, so that a set
	// that was read before another, and comes after it, changes nothing.
	Revision int64         `json:"revision"`
	Logins   []DirectLogin `json:"logins"`
	// Ended are the leases whose users lost the login, for the agent to end
	// their open sessions. One that only expired isn't among them.
	Ended []string `json:"ended,omitempty"`
}

// DirectLogin is a login that a user may use directly, under the lease the
// control server gave them.
type DirectLogin struct {
	Lease           string `json:"lease"`
	Login           string `json:"login"`
	AgentForwarding bool   `json:"agent_forwarding"`
	// Recording is how the lease's sessions are recorded: off, output or
	// output_input.
	Recording string `json:"recording"`
}

// DirectResult is what the agent answers a DirectSet with.
type DirectResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Refused are the set's logins of accounts with root's uid that sshd
	// lets in for no shell (PermitRootLogin), which got no line. The others
	// are in place.
	Refused []string `json:"refused,omitempty"`
}

// ErrDirectFailed is a set the agent took and couldn't put in place; its
// message is the agent's, cut.
var ErrDirectFailed = errors.New("tunnel: the agent couldn't let in the direct logins")

// ReadDirectSet reads a direct stream's set, on the agent's side.
func ReadDirectSet(s *Stream) (DirectSet, error) {
	var d DirectSet
	err := readFrame(s.Conn, &d, MaxDirect)
	return d, err
}

// WriteDirectResult answers a direct stream, on the agent's side.
func WriteDirectResult(s *Stream, r DirectResult) error {
	r.Error = strings.ToValidUTF8(clipTo(r.Error, MaxHeader/2), "")
	r.Refused = r.Refused[:min(len(r.Refused), maxRefused)]
	return writeFrame(s.Conn, r, MaxHeader)
}

// Direct has the agent let in the logins of the set and no others, and
// returns those it can't (DirectResult.Refused).
func (t *Tunnel) Direct(ctx context.Context, d DirectSet) (refused []string, err error) {
	c, err := t.open(ctx, Header{Type: TypeDirect})
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	// open's streams are slotConns, whose expire is safe after Close.
	stop := context.AfterFunc(ctx, c.(*slotConn).expire)
	defer stop()
	var r DirectResult
	err = writeFrame(c, d, MaxDirect)
	if err == nil {
		err = readFrame(c, &r, MaxHeader)
	}
	switch {
	case err != nil && ctx.Err() != nil:
		return nil, ctx.Err()
	case err != nil:
		return nil, fmt.Errorf("tunnel: giving the agent the direct logins: %w", err)
	case !r.OK:
		return nil, fmt.Errorf("%w: %s", ErrDirectFailed, strings.ToValidUTF8(r.Error, ""))
	}
	return r.Refused, nil
}

// DirectAgent is Direct for the agent's open tunnel, ErrNoTunnel when it
// has none.
func DirectAgent(ctx context.Context, h *Hub, agent pki.Identity, d DirectSet) (refused []string, err error) {
	t, ok := h.Get(agent)
	if !ok {
		return nil, ErrNoTunnel
	}
	return t.Direct(ctx, d)
}
