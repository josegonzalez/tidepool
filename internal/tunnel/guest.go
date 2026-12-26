package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// TypeGuest asks the agent to make, or to end, the account of a user
// the server is shared with (PRD §7.17.1), or a user's own on a
// registered host (§7.35.3): it answers, reads the
// GuestRequest the control server then writes, does it, and writes a
// GuestResult before closing the stream. An agent of a version without
// it refuses it.
const TypeGuest = "guest"

// GuestRequest is what the control server writes on a guest stream once
// the agent answered. At most MaxHeader bytes.
type GuestRequest struct {
	// Login, UID and GID are the user's account on servers (§7.9.2),
	// and Principal the certificate principal that logs in to it here
	// (§7.11.3).
	Login     string `json:"login"`
	UID       int    `json:"uid"`
	GID       int    `json:"gid"`
	Principal string `json:"principal,omitempty"`
	// Sudo gives the account sudo, and without it any it has is taken
	// away. Only a registered host's agent gives it.
	Sudo bool `json:"sudo,omitempty"`
	// Remove ends the account instead of making it: its principal is
	// removed, so no certificate logs in to it, and its processes are
	// killed. The account and its home stay.
	Remove bool `json:"remove,omitempty"`
	// User is the id of the user whose connection waits for the account,
	// which the request then counts for as one of theirs (DialUser). It is
	// "" for the control server's own requests, as those that take
	// something away, which may use every stream. The agent isn't told.
	User string `json:"-"`
	// Conn is that connection when it was opened before the account is
	// asked for, with a stream kept for this (DialUser).
	Conn net.Conn `json:"-"`
}

// GuestResult is what a guest stream's agent writes once it is done.
// At most MaxHeader bytes.
type GuestResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Killed is how many processes a removal killed.
	Killed int `json:"killed,omitempty"`
	// The rest are a registered host's. Made says that the host has the
	// account and that its agent made it, Sudo that the account has the
	// sudo asked for, and Refused, on a failure, that the request changed
	// nothing or left the account ended.
	Made    bool `json:"made,omitempty"`
	Sudo    bool `json:"sudo,omitempty"`
	Refused bool `json:"refused,omitempty"`
}

// ErrGuestFailed is a guest request the agent took and that failed; its
// message is the agent's, cut.
var ErrGuestFailed = errors.New("tunnel: the agent couldn't set up the account")

// ReadGuestRequest reads a guest stream's request, on the agent's side.
func ReadGuestRequest(s *Stream) (GuestRequest, error) {
	var r GuestRequest
	err := readFrame(s.Conn, &r, MaxHeader)
	return r, err
}

// WriteGuestResult writes a guest stream's result, on the agent's side.
func WriteGuestResult(s *Stream, r GuestResult) error {
	r.Error = strings.ToValidUTF8(clipTo(r.Error, MaxHeader/2), "")
	return writeFrame(s.Conn, r, MaxHeader)
}

// Guest asks the agent to make or end a guest account and returns what
// it did. A request the agent failed answers ErrGuestFailed with its
// error, and the result it wrote; an agent without guest streams answers
// ErrRefused.
func (t *Tunnel) Guest(ctx context.Context, req GuestRequest) (GuestResult, error) {
	var c net.Conn
	var err error
	if req.User != "" {
		c, err = t.openAccount(ctx, req.User, req.Conn)
	} else {
		c, err = t.open(ctx, Header{Type: TypeGuest})
	}
	if err != nil {
		return GuestResult{}, err
	}
	defer func() { _ = c.Close() }()
	// open's streams are slotConns, whose expire is safe after Close.
	stop := context.AfterFunc(ctx, c.(*slotConn).expire)
	defer stop()
	var r GuestResult
	err = writeFrame(c, req, MaxHeader)
	if err == nil {
		err = readFrame(c, &r, MaxHeader)
	}
	switch {
	case err != nil && ctx.Err() != nil:
		return GuestResult{}, ctx.Err()
	case err != nil:
		return GuestResult{}, fmt.Errorf("tunnel: asking for a guest account: %w", err)
	case !r.OK:
		return r, fmt.Errorf("%w: %s", ErrGuestFailed, strings.ToValidUTF8(r.Error, ""))
	}
	return r, nil
}

// GuestAgent is Guest for the agent's open tunnel, ErrNoTunnel when it
// has none.
func GuestAgent(ctx context.Context, h *Hub, agent pki.Identity, req GuestRequest) (GuestResult, error) {
	t, ok := h.Get(agent)
	if !ok {
		return GuestResult{}, ErrNoTunnel
	}
	return t.Guest(ctx, req)
}
