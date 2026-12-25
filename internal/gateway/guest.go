package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Guest accounts (PRD §7.17.1): a user a server is shared with logs in
// to an account of their own there, which the server's agent makes
// before their hop opens, and ends once they may no longer connect:
// its principal is removed, it is locked and its processes are killed.

// GuestStore keeps which servers have an account for which user, and
// reads what a user may do on a shared server (auth.Service).
type GuestStore interface {
	ServerAccess(ctx context.Context, userID, vmID string) (auth.ServerAccess, error)
	RecordGuest(ctx context.Context, g auth.Guest) error
	Guests(ctx context.Context, vmID, userID string, revoked bool) ([]auth.Guest, error)
	RevokeGuest(ctx context.Context, vmID, userID string) error
	ForgetGuest(ctx context.Context, vmID, userID string) error
	ForgetTerminated(ctx context.Context) error
}

// GuestOptions configures a GuestAccounts.
type GuestOptions struct {
	// Store is auth.Service. Required.
	Store GuestStore
	// Agent asks a server's agent to make or end an account, as
	// tunnel.GuestAgent does. Required.
	Agent func(ctx context.Context, vmID string, req tunnel.GuestRequest) (int, error)
	// Timeout bounds ending an account; a minute when zero.
	Timeout time.Duration
	// Clock times Run's sweeps; the real clock when nil.
	Clock  clock.Clock
	Logger *slog.Logger
}

// GuestAccounts makes and ends the accounts of the users servers are
// shared with.
type GuestAccounts struct {
	o  GuestOptions
	wg sync.WaitGroup
	// locks are the accounts' locks (lock), under mu.
	mu    sync.Mutex
	locks map[string]*accountLock
}

// NewGuestAccounts returns a GuestAccounts.
func NewGuestAccounts(o GuestOptions) *GuestAccounts {
	if o.Timeout <= 0 {
		o.Timeout = time.Minute
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	return &GuestAccounts{o: o, locks: map[string]*accountLock{}}
}

// TunnelGuests is GuestOptions.Agent through the agents' tunnels.
func TunnelGuests(hub *tunnel.Hub) func(ctx context.Context, vmID string, req tunnel.GuestRequest) (int, error) {
	return func(ctx context.Context, vmID string, req tunnel.GuestRequest) (int, error) {
		return tunnel.GuestAgent(ctx, hub, pki.Identity{Kind: pki.KindVM, ID: vmID}, req)
	}
}

// Ensure is Options.Guest: it checks that the server is shared with the
// user with connect, and has the server's agent make their account. It
// returns a *Refusal when they may not connect or the account can't be
// made, and ctx's error when the account's lock isn't free in time.
func (g *GuestAccounts) Ensure(ctx context.Context, u auth.User, t Target) error {
	// The account is made under its lock, so an end under way is over
	// first, and the access is read once the lock is held, as end reads
	// it: a grant taken away while this waited makes no account.
	unlock, err := g.lock(ctx, t.Agent.ID, u.ID)
	if err != nil {
		return err
	}
	defer unlock()
	acc, err := g.o.Store.ServerAccess(ctx, u.ID, t.Agent.ID)
	if err != nil {
		return err
	}
	if !acc.Can(permissions.ServerConnect) {
		return &Refusal{Code: CodeNotAllowed, Message: fmt.Sprintf("server %q of %s is no longer shared with you to connect to", t.Name, t.Owner)}
	}
	// The account is recorded before it is made, so access taken away
	// meanwhile finds it to end.
	if err := g.o.Store.RecordGuest(ctx, auth.Guest{VMID: t.Agent.ID, UserID: u.ID, Login: t.Login, UID: u.UID}); err != nil {
		return err
	}
	_, err = g.o.Agent(ctx, t.Agent.ID, tunnel.GuestRequest{Login: t.Login, UID: u.UID, GID: u.GID,
		Principal: vms.Principal(t.Agent.ID, t.Login)})
	switch {
	case errors.Is(err, tunnel.ErrNoTunnel):
		return &Refusal{Code: CodeAgentOffline,
			Message: fmt.Sprintf("server %q is not connected to Tidepool right now; try again in a moment", t.Name)}
	case errors.Is(err, tunnel.ErrRefused):
		return &Refusal{Code: CodeHopFailed, Message: fmt.Sprintf(
			"server %q runs an agent from before servers could be shared; ask %s to restart it", t.Name, t.Owner)}
	case errors.Is(err, tunnel.ErrGuestFailed):
		g.o.Logger.Warn("gateway: a server couldn't make a guest's account", slog.String("server", t.Agent.ID),
			slog.String("user_id", u.ID), slog.String("error", err.Error()))
		return &Refusal{Code: CodeHopFailed, Message: fmt.Sprintf(
			"server %q couldn't make your account %s; ask %s to look at an account or group there with that name or your ids (uid %d, gid %d)",
			t.Name, t.Login, t.Owner, u.UID, u.GID)}
	}
	return err
}

// lock takes the account's lock, and returns what releases it: making
// it, and ending it, never run at once, so each reads the access the
// other left. It waits until ctx ends, as a hop's time limit does.
func (g *GuestAccounts) lock(ctx context.Context, vmID, userID string) (func(), error) {
	key := vmID + "\x00" + userID
	g.mu.Lock()
	l := g.locks[key]
	if l == nil {
		l = &accountLock{held: make(chan struct{}, 1)}
		g.locks[key] = l
	}
	l.holders++
	g.mu.Unlock()
	leave := func() {
		g.mu.Lock()
		if l.holders--; l.holders == 0 {
			delete(g.locks, key)
		}
		g.mu.Unlock()
	}
	select {
	case l.held <- struct{}{}:
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
	return func() {
		<-l.held
		leave()
	}, nil
}

// accountLock is one account's lock, kept while it has holders, those
// waiting for it included: held holds a value while it is taken.
type accountLock struct {
	held    chan struct{}
	holders int
}

// AccessChanged is for auth.Service.OnAccessChanged, after the
// gateway's own: the accounts of the users on servers they may no
// longer connect to are ended, in the background (Wait).
func (g *GuestAccounts) AccessChanged(userIDs []string) {
	g.wg.Go(func() {
		var all []auth.Guest
		for _, id := range userIDs {
			list, err := g.guests("", id, false)
			if err != nil {
				continue
			}
			all = append(all, list...)
		}
		g.reconcile(all)
	})
}

// TunnelOpened checks every account of the server again, in the
// background (Wait): the ones revoked while its agent wasn't connected
// are ended, and the ones whose users lost connect unseen.
func (g *GuestAccounts) TunnelOpened(vmID string) {
	g.wg.Go(func() {
		if list, err := g.guests(vmID, "", false); err == nil {
			g.reconcile(list)
		}
	})
}

// SweepInterval is how often Run tries again the accounts that are
// revoked and not yet ended.
const SweepInterval = time.Minute

// Run checks every account against its user's access once, as the
// server starts, and then every SweepInterval tries again the accounts
// that are revoked and not yet ended, and forgets the grants and
// accounts of terminated servers, until ctx ends.
func (g *GuestAccounts) Run(ctx context.Context) {
	t := g.o.Clock.NewTicker(SweepInterval)
	defer t.Stop()
	revokedOnly := false
	for {
		ectx, cancel := context.WithTimeout(ctx, g.o.Timeout)
		if err := g.o.Store.ForgetTerminated(ectx); err != nil && ctx.Err() == nil {
			g.o.Logger.Error("gateway: forgetting terminated servers' grants", slog.String("error", err.Error()))
		}
		cancel()
		if list, err := g.guests("", "", revokedOnly); err == nil {
			g.reconcile(list)
		}
		revokedOnly = true
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		}
	}
}

// guests reads guest accounts, logging a failure.
func (g *GuestAccounts) guests(vmID, userID string, revoked bool) ([]auth.Guest, error) {
	ctx, cancel := context.WithTimeout(context.Background(), g.o.Timeout)
	defer cancel()
	list, err := g.o.Store.Guests(ctx, vmID, userID, revoked)
	if err != nil {
		g.o.Logger.Error("gateway: reading guest accounts", slog.String("error", err.Error()))
	}
	return list, err
}

// Wait waits for the accounts being ended.
func (g *GuestAccounts) Wait() { g.wg.Wait() }

// reconcile ends the accounts whose users may no longer connect to
// their servers. Every one of them is marked revoked first, so an agent
// that is slow to end one doesn't leave the others unmarked, for the
// next sweep; each is then ended with a timeout of its own.
func (g *GuestAccounts) reconcile(list []auth.Guest) {
	var revoked []auth.Guest
	for _, a := range list {
		if a.RevokedAt.IsZero() {
			ctx, cancel := context.WithTimeout(context.Background(), g.o.Timeout)
			lost := g.revokeIfLost(ctx, a)
			cancel()
			if !lost {
				continue
			}
		}
		revoked = append(revoked, a)
	}
	for _, a := range revoked {
		ctx, cancel := context.WithTimeout(context.Background(), g.o.Timeout)
		g.end(ctx, a)
		cancel()
	}
}

// revokeIfLost marks the account revoked when its user may no longer
// connect to its server, and reports whether it is.
func (g *GuestAccounts) revokeIfLost(ctx context.Context, a auth.Guest) bool {
	log := g.o.Logger.With(slog.String("server", a.VMID), slog.String("user_id", a.UserID), slog.String("login", a.Login))
	acc, err := g.o.Store.ServerAccess(ctx, a.UserID, a.VMID)
	if err != nil {
		log.Error("gateway: reading a guest's access", slog.String("error", err.Error()))
		return false
	}
	if acc.Can(permissions.ServerConnect) {
		return false
	}
	if err := g.o.Store.RevokeGuest(ctx, a.VMID, a.UserID); err != nil {
		log.Error("gateway: marking a guest account revoked", slog.String("error", err.Error()))
		return false
	}
	return true
}

// end ends a revoked account: under its lock, with the user's access
// read again, the agent removes its principal, locks it and kills its
// processes, and it is then forgotten. A user the server is shared with
// again keeps the account, unmarked. With the agent away, or failing,
// it stays revoked, for TunnelOpened and Run's next sweep.
func (g *GuestAccounts) end(ctx context.Context, a auth.Guest) {
	log := g.o.Logger.With(slog.String("server", a.VMID), slog.String("user_id", a.UserID), slog.String("login", a.Login))
	unlock, err := g.lock(ctx, a.VMID, a.UserID)
	if err != nil {
		log.Warn("gateway: a guest account was busy for too long to end; trying again", slog.String("error", err.Error()))
		return
	}
	defer unlock()
	acc, err := g.o.Store.ServerAccess(ctx, a.UserID, a.VMID)
	if err != nil {
		log.Error("gateway: reading a guest's access", slog.String("error", err.Error()))
		return
	}
	if acc.Can(permissions.ServerConnect) {
		if err := g.o.Store.RecordGuest(ctx, a); err != nil {
			log.Error("gateway: keeping a guest account shared again", slog.String("error", err.Error()))
		}
		return
	}
	killed, err := g.o.Agent(ctx, a.VMID, tunnel.GuestRequest{Login: a.Login, UID: a.UID, GID: a.GID, Remove: true})
	switch {
	case errors.Is(err, tunnel.ErrNoTunnel):
		log.Info("gateway: a guest account is ended when its server's agent next connects")
		return
	case errors.Is(err, tunnel.ErrRefused):
		// An agent without guest accounts made none.
	case err != nil:
		log.Warn("gateway: ending a guest account failed; trying again", slog.String("error", err.Error()))
		return
	}
	if err := g.o.Store.ForgetGuest(ctx, a.VMID, a.UserID); err != nil {
		log.Error("gateway: forgetting a guest account", slog.String("error", err.Error()))
		return
	}
	log.Info("gateway: ended a guest account", slog.Int("killed", killed))
}
