package gateway

import (
	"context"
	"errors"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/hosts"
)

// HostGuests is the GuestStore of registered hosts (PRD §7.35.3): the
// accounts their agents make for the users who may have one there.
type HostGuests struct {
	*hosts.Service
	// Open, when set, are the grants of the user's own account that their
	// open connections to a host were let in with (Server.GrantsInUse).
	Open func(userID, hostID string) []string
}

// GuestAccess implements GuestStore. Whoever can't see the host, and who
// is gone or disabled, has no account on it.
func (h HostGuests) GuestAccess(ctx context.Context, userID, hostID string) (GuestAccess, error) {
	a, err := h.Access(ctx, userID, hostID)
	if errors.Is(err, hosts.ErrNotFound) {
		return GuestAccess{}, nil
	}
	if err != nil {
		return GuestAccess{}, err
	}
	out := GuestAccess{Connect: a.Own != "", Sudo: a.Sudo}
	if h.Open == nil || a.Own != "" {
		return out, nil
	}
	// An account whose grant ended stays while its sessions go on, without
	// sudo.
	for _, g := range h.Open(userID, hostID) {
		if a.Lasts(g) {
			return GuestAccess{Connect: true}, nil
		}
	}
	return out, nil
}

// RecordGuest implements GuestStore.
func (h HostGuests) RecordGuest(ctx context.Context, g auth.Guest) error {
	return h.RecordAccount(ctx, hosts.Account{HostID: g.VMID, UserID: g.UserID, Login: g.Login, UID: g.UID, GID: g.GID, Sudo: g.Sudo})
}

// GuestMade implements GuestStore.
func (h HostGuests) GuestMade(ctx context.Context, hostID, userID string, sudo bool) error {
	return h.MadeAccount(ctx, hostID, userID, sudo)
}

// GuestFailed implements GuestStore.
func (h HostGuests) GuestFailed(ctx context.Context, hostID, userID string, sudo bool) error {
	return h.FailedAccount(ctx, hostID, userID, sudo)
}

// GuestUnserved implements GuestStore.
func (h HostGuests) GuestUnserved(ctx context.Context, hostID, userID string) error {
	return h.UnmadeAccount(ctx, hostID, userID)
}

// GuestRefused implements GuestStore.
func (h HostGuests) GuestRefused(ctx context.Context, hostID, userID string, made bool) error {
	return h.RefusedAccount(ctx, hostID, userID, made)
}

// Guests implements GuestStore: with revoked, also those that lost sudo or
// that the agent was asked for.
func (h HostGuests) Guests(ctx context.Context, hostID, userID string, revoked bool) ([]auth.Guest, error) {
	list, err := h.Accounts(ctx, hostID, userID, revoked)
	out := make([]auth.Guest, len(list))
	for i, a := range list {
		out[i] = auth.Guest{VMID: a.HostID, UserID: a.UserID, Login: a.Login, UID: a.UID, GID: a.GID, Sudo: a.Sudo, Asked: a.Asked, RevokedAt: a.RevokedAt}
	}
	return out, err
}

// RevokeGuest implements GuestStore.
func (h HostGuests) RevokeGuest(ctx context.Context, hostID, userID string) error {
	return h.RevokeAccount(ctx, hostID, userID)
}

// ForgetGuest implements GuestStore. The account stays the user's there.
func (h HostGuests) ForgetGuest(ctx context.Context, hostID, userID string, made bool) error {
	return h.EndedAccount(ctx, hostID, userID, made)
}

// ForgetTerminated implements GuestStore.
func (h HostGuests) ForgetTerminated(ctx context.Context) error { return h.ForgetAccounts(ctx) }

// LoseSudo implements GuestStore.
func (h HostGuests) LoseSudo(ctx context.Context, hostID, userID string) error {
	return h.LoseAccountSudo(ctx, hostID, userID)
}
