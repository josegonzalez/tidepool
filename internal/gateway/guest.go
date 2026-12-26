package gateway

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Guest accounts (PRD §7.17.1): a user a server is shared with logs in
// to an account of their own there, which the server's agent makes
// before their hop opens, and ends once they may no longer connect:
// its principal is removed, it is locked and its processes are killed. The
// accounts of a registered host's users (§7.35.3) are made and ended the
// same way (HostGuests), and may have sudo there.

// GuestAccess is what a user may do now on what an account is for: log in
// to it, and use sudo with it.
type GuestAccess struct{ Connect, Sudo bool }

// GuestStore keeps which servers have an account for which user, and
// reads what a user may do on a shared server (ServerGuests), or the same
// for registered hosts (HostGuests).
type GuestStore interface {
	GuestAccess(ctx context.Context, userID, vmID string) (GuestAccess, error)
	RecordGuest(ctx context.Context, g auth.Guest) error
	// GuestMade records that the agent made the account, and whether it
	// has sudo. GuestFailed records that the host has the account, though
	// the agent failed to bring it in line: it has sudo if the agent says
	// so, or if it had. GuestRefused records that the agent refused to
	// make it and changed nothing, where made says that the host has one
	// it made before, and GuestUnserved that the agent is from before it
	// could make any, so the host has none it isn't known to have.
	GuestMade(ctx context.Context, vmID, userID string, sudo bool) error
	GuestFailed(ctx context.Context, vmID, userID string, sudo bool) error
	GuestUnserved(ctx context.Context, vmID, userID string) error
	GuestRefused(ctx context.Context, vmID, userID string, made bool) error
	Guests(ctx context.Context, vmID, userID string, revoked bool) ([]auth.Guest, error)
	RevokeGuest(ctx context.Context, vmID, userID string) error
	ForgetGuest(ctx context.Context, vmID, userID string, made bool) error
	ForgetTerminated(ctx context.Context) error
	// LoseSudo marks an account's sudo as lost, until GuestMade says that
	// the agent took it away.
	LoseSudo(ctx context.Context, vmID, userID string) error
}

// ServerGuests is the GuestStore of shared servers, whose accounts have no
// sudo.
type ServerGuests struct{ *auth.Service }

// GuestAccess implements GuestStore.
func (s ServerGuests) GuestAccess(ctx context.Context, userID, vmID string) (GuestAccess, error) {
	acc, err := s.ServerAccess(ctx, userID, vmID)
	return GuestAccess{Connect: acc.Can(permissions.ServerConnect)}, err
}

// LoseSudo implements GuestStore.
func (ServerGuests) LoseSudo(context.Context, string, string) error { return nil }

// GuestMade implements GuestStore.
func (ServerGuests) GuestMade(context.Context, string, string, bool) error { return nil }

// GuestFailed implements GuestStore.
func (ServerGuests) GuestFailed(context.Context, string, string, bool) error { return nil }

// GuestUnserved implements GuestStore: a server's agent from before guest
// accounts has none to end.
func (s ServerGuests) GuestUnserved(ctx context.Context, vmID, userID string) error {
	return s.Service.ForgetGuest(ctx, vmID, userID)
}

// GuestRefused implements GuestStore.
func (ServerGuests) GuestRefused(context.Context, string, string, bool) error { return nil }

// ForgetGuest implements GuestStore.
func (s ServerGuests) ForgetGuest(ctx context.Context, vmID, userID string, _ bool) error {
	return s.Service.ForgetGuest(ctx, vmID, userID)
}

// GuestOptions configures a GuestAccounts.
type GuestOptions struct {
	// Store is a ServerGuests or HostGuests. Required.
	Store GuestStore
	// Agent asks a server's agent to make or end an account, as
	// tunnel.GuestAgent does. Required.
	Agent func(ctx context.Context, vmID string, req tunnel.GuestRequest) (tunnel.GuestResult, error)
	// Timeout bounds ending the accounts of one server or host at a time;
	// a minute when zero.
	Timeout time.Duration
	// FullEvery is how many of Run's sweeps there are to each that checks
	// every account against its user's access again; only the first does
	// when zero.
	FullEvery int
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
	// sweeping are the servers and hosts a sweep still works on, and slow
	// the user behind whom each goes on that ran out of time (work), both
	// under mu.
	sweeping map[string]bool
	slow     map[string]string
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
	return &GuestAccounts{o: o, locks: map[string]*accountLock{}, sweeping: map[string]bool{}, slow: map[string]string{}}
}

// TunnelGuests is GuestOptions.Agent through the tunnels of the agents of
// a kind, pki.KindVM or pki.KindHost.
func TunnelGuests(hub *tunnel.Hub, kind string) func(ctx context.Context, id string, req tunnel.GuestRequest) (tunnel.GuestResult, error) {
	return func(ctx context.Context, id string, req tunnel.GuestRequest) (tunnel.GuestResult, error) {
		return tunnel.GuestAgent(ctx, hub, pki.Identity{Kind: kind, ID: id}, req)
	}
}

// Ensure is Options.Guest: it checks that the server is shared with the
// user with connect, and has its agent make the account. It returns a
// *Refusal when they may not connect or the account can't be made, and
// ctx's error when the account's lock isn't free in time.
func (g *GuestAccounts) Ensure(ctx context.Context, u auth.User, t Target) error {
	_, err := g.EnsureHost(ctx, u, t)
	return err
}

// EnsureHost is Options.HostAccount, and does the same for a user's own
// account on a registered host, bringing its sudo in line: it reports
// whether the account has it.
func (g *GuestAccounts) EnsureHost(ctx context.Context, u auth.User, t Target) (sudo bool, err error) {
	// The account is made under its lock, so an end under way is over
	// first, and the access is read once the lock is held, as end reads
	// it: a grant taken away while this waited makes no account.
	unlock, err := g.lock(ctx, t.Agent.ID, u.ID)
	if err != nil {
		return false, err
	}
	defer unlock()
	acc, err := g.o.Store.GuestAccess(ctx, u.ID, t.Agent.ID)
	if err != nil {
		return false, err
	}
	if !acc.Connect {
		return false, g.notAllowed(t)
	}
	// The account is recorded before it is made, and the access read again
	// then, so access taken away meanwhile finds it to end or is seen here.
	a := auth.Guest{VMID: t.Agent.ID, UserID: u.ID, Login: t.Login, UID: u.UID, GID: u.GID, Sudo: acc.Sudo}
	err = g.o.Store.RecordGuest(ctx, a)
	if errors.Is(err, hosts.ErrAccountTaken) {
		return false, &Refusal{Code: CodeHopFailed, Message: fmt.Sprintf(
			"host %q has an account %s that Tidepool made for someone else, or yours there has another name; ask an admin", t.Name, t.Login)}
	}
	if err != nil {
		return false, err
	}
	if acc, err = g.o.Store.GuestAccess(ctx, u.ID, t.Agent.ID); err != nil {
		return false, err
	}
	if !acc.Connect {
		g.Check(t.Agent.ID)
		return false, g.notAllowed(t)
	}
	a.Sudo = a.Sudo && acc.Sudo
	req := g.request(a)
	req.User = u.ID
	req.Conn, _ = ctx.Value(accountConn{}).(net.Conn)
	r, err := g.o.Agent(ctx, t.Agent.ID, req)
	switch {
	case err == nil:
		err = g.o.Store.GuestMade(ctx, a.VMID, a.UserID, r.Sudo)
	case unserved(err) && g.hosts():
		err = errors.Join(err, g.o.Store.GuestUnserved(ctx, a.VMID, a.UserID))
	case r.Made && !r.Refused:
		err = errors.Join(err, g.o.Store.GuestFailed(ctx, a.VMID, a.UserID, r.Sudo))
	case r.Refused:
		err = errors.Join(err, g.o.Store.GuestRefused(ctx, a.VMID, a.UserID, r.Made))
	}
	if err == nil {
		// What changed since the agent was asked is put right at once.
		if acc, err = g.o.Store.GuestAccess(ctx, u.ID, t.Agent.ID); err != nil {
			return false, err
		}
		if !acc.Connect || r.Sudo && !acc.Sudo {
			g.Check(t.Agent.ID)
			return false, &Refusal{Code: CodeNotAllowed, Message: fmt.Sprintf("your access to %s %q changed just now; try again", t.kind(), t.Name)}
		}
		return r.Sudo, nil
	}
	return false, g.failed(u, t, err)
}

// unserved reports whether err is that of an agent from before it could
// make accounts. One that has as many streams open as it may is not.
func unserved(err error) bool {
	return errors.Is(err, tunnel.ErrRefused) && !crowded(err)
}

// notAllowed refuses an account the user may not have.
func (g *GuestAccounts) notAllowed(t Target) error {
	msg := fmt.Sprintf("server %q of %s is no longer shared with you to connect to", t.Name, t.Owner)
	if t.registered() {
		msg = fmt.Sprintf("you no longer have an account of your own on host %q", t.Name)
	}
	return &Refusal{Code: CodeNotAllowed, Message: msg}
}

// failed is what the user is told when the agent couldn't make their
// account.
func (g *GuestAccounts) failed(u auth.User, t Target, err error) error {
	switch {
	case errors.Is(err, tunnel.ErrNoTunnel):
		return &Refusal{Code: CodeAgentOffline,
			Message: fmt.Sprintf("%s %q is not connected to Tidepool right now; try again in a moment", t.kind(), t.Name)}
	case crowded(err):
		return tooCrowded(t)
	case errors.Is(err, tunnel.ErrRefused) && t.registered():
		return &Refusal{Code: CodeHopFailed, Message: fmt.Sprintf(
			"host %q runs an agent from before it could make accounts; ask an admin to upgrade it", t.Name)}
	case errors.Is(err, tunnel.ErrRefused):
		return &Refusal{Code: CodeHopFailed, Message: fmt.Sprintf(
			"server %q runs an agent from before servers could be shared; ask %s to restart it", t.Name, t.Owner)}
	case errors.Is(err, tunnel.ErrGuestFailed):
		g.o.Logger.Warn("gateway: an agent couldn't make a user's account", slog.String(t.kind(), t.Agent.ID),
			slog.String("user_id", u.ID), slog.String("error", err.Error()))
		if t.registered() && u.Role == auth.RoleAdmin {
			return &Refusal{Code: CodeHopFailed, Message: fmt.Sprintf("host %q couldn't make your account %s or set its sudo: %s",
				t.Name, t.Login, printable(strings.TrimPrefix(err.Error(), tunnel.ErrGuestFailed.Error()+": ")))}
		}
		if t.registered() {
			return &Refusal{Code: CodeHopFailed, Message: fmt.Sprintf(
				"host %q couldn't make your account %s or set its sudo; ask an admin to look at the server's log, and there for an "+
					"account, group or home with that name, or your ids (uid %d, gid %d), that Tidepool didn't make", t.Name, t.Login, u.UID, u.GID)}
		}
		return &Refusal{Code: CodeHopFailed, Message: fmt.Sprintf(
			"server %q couldn't make your account %s; ask %s to look at an account or group there with that name or your ids (uid %d, gid %d)",
			t.Name, t.Login, t.Owner, u.UID, u.GID)}
	}
	return err
}

// request asks the agent for the account as it is to be. A server's sshd
// takes the principal for that account alone; a registered host's names
// its accounts itself (hosts.CertPrefix) and uses none from here.
func (g *GuestAccounts) request(a auth.Guest) tunnel.GuestRequest {
	r := tunnel.GuestRequest{Login: a.Login, UID: a.UID, GID: a.GID, Principal: vms.Principal(a.VMID, a.Login), Sudo: a.Sudo}
	if g.hosts() {
		r.Principal = a.Login
	}
	return r
}

// hosts reports whether the accounts are registered hosts'.
func (g *GuestAccounts) hosts() bool {
	_, ok := g.o.Store.(HostGuests)
	return ok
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
func (g *GuestAccounts) TunnelOpened(vmID string) { g.Check(vmID) }

// Check checks the accounts of the server or host with the id, or every
// one for "", against their users' access, in the background (Wait).
func (g *GuestAccounts) Check(vmID string) {
	g.wg.Go(func() {
		if list, err := g.guests(vmID, "", false); err == nil {
			g.reconcile(list)
		}
	})
}

// SweepInterval is how often Run tries again the accounts that are
// revoked and not yet ended, or whose sudo is still to be taken away.
const SweepInterval = time.Minute

// Run checks every account against its user's access once, as the
// server starts, and then every SweepInterval tries again the accounts
// that are revoked and not yet ended, and forgets the grants and
// accounts of terminated servers, until ctx ends.
func (g *GuestAccounts) Run(ctx context.Context) {
	t := g.o.Clock.NewTicker(SweepInterval)
	defer t.Stop()
	for n := 0; ; n++ {
		revokedOnly := n > 0 && (g.o.FullEvery == 0 || n%g.o.FullEvery != 0)
		ectx, cancel := context.WithTimeout(ctx, g.o.Timeout)
		if err := g.o.Store.ForgetTerminated(ectx); err != nil && ctx.Err() == nil {
			g.o.Logger.Error("gateway: forgetting terminated servers' grants", slog.String("error", err.Error()))
		}
		cancel()
		if list, err := g.guests("", "", revokedOnly); err == nil {
			g.sweep(list)
		}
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
// their servers, and takes sudo from those that have lost it. Every one of
// them is marked first, so an agent that is slow with one doesn't leave
// the others unmarked, for the next sweep; each is then ended, or its sudo
// taken. Those of one server or host take
// turns (work), and maxEnding of them are worked through at once.
func (g *GuestAccounts) reconcile(list []auth.Guest) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, maxEnding)
	for id, as := range g.lost(list) {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			g.work(id, as)
		})
	}
	wg.Wait()
}

// sweep is reconcile in the background (Wait), without the servers and
// hosts that an earlier sweep still works on: one that hangs delays no
// other's.
func (g *GuestAccounts) sweep(list []auth.Guest) {
	slots := make(chan struct{}, maxEnding)
	for id, as := range g.lost(list) {
		g.mu.Lock()
		busy := g.sweeping[id]
		g.sweeping[id] = true
		g.mu.Unlock()
		if busy {
			continue
		}
		g.wg.Go(func() {
			slots <- struct{}{}
			g.work(id, as)
			<-slots
			g.mu.Lock()
			delete(g.sweeping, id)
			g.mu.Unlock()
		})
	}
}

// work ends the accounts of one server or host, or takes their sudo, in
// turn and by user, for Options.Timeout in all. What it has no time for is
// left for the next sweep, which goes on there, or behind an account that
// took all the time by itself, so that one can't keep the others waiting
// for good.
func (g *GuestAccounts) work(id string, as []auth.Guest) {
	g.mu.Lock()
	slow := g.slow[id]
	delete(g.slow, id)
	g.mu.Unlock()
	slices.SortStableFunc(as, func(a, b auth.Guest) int {
		return cmp.Or(cmp.Compare(b2i(a.UserID <= slow), b2i(b.UserID <= slow)), strings.Compare(a.UserID, b.UserID))
	})
	ctx, cancel := context.WithTimeout(context.Background(), g.o.Timeout)
	defer cancel()
	for i, a := range as {
		g.end(ctx, a)
		if ctx.Err() != nil {
			g.mu.Lock()
			g.slow[id] = as[max(i-1, 0)].UserID
			g.mu.Unlock()
			return
		}
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// lost marks the accounts of list whose users lost them or their sudo, and
// returns those to work on, by server or host.
func (g *GuestAccounts) lost(list []auth.Guest) map[string][]auth.Guest {
	byHost := map[string][]auth.Guest{}
	for _, a := range list {
		if a.RevokedAt.IsZero() && !a.Asked {
			ctx, cancel := context.WithTimeout(context.Background(), g.o.Timeout)
			lost := g.markLost(ctx, a)
			cancel()
			if !lost {
				continue
			}
		}
		byHost[a.VMID] = append(byHost[a.VMID], a)
	}
	return byHost
}

// maxEnding is how many servers' or hosts' agents reconcile asks at once.
const maxEnding = 16

// markLost marks the account revoked when its user may no longer connect
// to its server, or its sudo as lost, and reports whether either is.
func (g *GuestAccounts) markLost(ctx context.Context, a auth.Guest) bool {
	log := g.o.Logger.With(slog.String("server", a.VMID), slog.String("user_id", a.UserID), slog.String("login", a.Login))
	acc, err := g.o.Store.GuestAccess(ctx, a.UserID, a.VMID)
	if err != nil {
		log.Error("gateway: reading a guest's access", slog.String("error", err.Error()))
		return false
	}
	if acc.Connect {
		if !a.Sudo || acc.Sudo {
			return false
		}
		if err := g.o.Store.LoseSudo(ctx, a.VMID, a.UserID); err != nil {
			log.Error("gateway: marking an account's sudo lost", slog.String("error", err.Error()))
			return false
		}
		return true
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
// again keeps the account, unmarked, and one who only lost sudo loses that
// alone. One the agent was asked for without an answer is ended too, which
// tells whether it is there. With the agent away, or failing,
// it stays revoked, for TunnelOpened and Run's next sweep.
func (g *GuestAccounts) end(ctx context.Context, a auth.Guest) {
	log := g.o.Logger.With(slog.String("server", a.VMID), slog.String("user_id", a.UserID), slog.String("login", a.Login))
	unlock, err := g.lock(ctx, a.VMID, a.UserID)
	if err != nil {
		log.Warn("gateway: a guest account was busy for too long to end; trying again", slog.String("error", err.Error()))
		return
	}
	defer unlock()
	// Another sweep may have ended it since the list was read, and a
	// connection may have learned what became of it.
	list, err := g.guests(a.VMID, a.UserID, false)
	if err != nil || len(list) == 0 {
		return
	}
	a = list[0]
	acc, err := g.o.Store.GuestAccess(ctx, a.UserID, a.VMID)
	if err != nil {
		log.Error("gateway: reading a guest's access", slog.String("error", err.Error()))
		return
	}
	if acc.Connect && !a.Asked {
		had := a.Sudo
		a.Sudo = acc.Sudo
		if had && !acc.Sudo {
			// Marked until it is gone, so the next sweep tries again.
			if err := g.o.Store.LoseSudo(ctx, a.VMID, a.UserID); err != nil {
				log.Error("gateway: marking an account's sudo lost", slog.String("error", err.Error()))
				return
			}
		}
		if err := g.o.Store.RecordGuest(ctx, a); err != nil {
			log.Error("gateway: keeping a guest account shared again", slog.String("error", err.Error()))
			return
		}
		if had && !acc.Sudo {
			g.takeSudo(ctx, a, log)
		}
		return
	}
	r, err := g.o.Agent(ctx, a.VMID, tunnel.GuestRequest{Login: a.Login, UID: a.UID, GID: a.GID, Remove: true})
	switch {
	case errors.Is(err, tunnel.ErrNoTunnel):
		log.Info("gateway: a guest account is ended when its server's agent next connects")
		return
	case unserved(err):
		// An agent without guest accounts made none. One a newer agent
		// is known to have made stays to be ended.
		if serr := g.o.Store.GuestUnserved(ctx, a.VMID, a.UserID); serr != nil {
			log.Error("gateway: forgetting a guest account", slog.String("error", serr.Error()))
		}
		return
	case err != nil:
		log.Warn("gateway: ending a guest account failed; trying again", slog.String("error", err.Error()))
		return
	}
	if err := g.o.Store.ForgetGuest(ctx, a.VMID, a.UserID, r.Made); err != nil {
		log.Error("gateway: forgetting a guest account", slog.String("error", err.Error()))
		return
	}
	log.Info("gateway: ended a guest account", slog.Int("killed", r.Killed))
}

// takeSudo has the agent take the account's sudo away. While it can't, the
// account's sudo stays marked as lost, for TunnelOpened and Run's next
// sweep.
func (g *GuestAccounts) takeSudo(ctx context.Context, a auth.Guest, log *slog.Logger) {
	r, err := g.o.Agent(ctx, a.VMID, g.request(a))
	if errors.Is(err, tunnel.ErrNoTunnel) {
		log.Info("gateway: an account loses its sudo when its host's agent next connects")
		return
	}
	// The agent takes it away before anything else, and says whether the
	// account still has it when a later step fails.
	if err == nil || (r.Made || r.Refused) && !r.Sudo {
		if err != nil {
			log.Warn("gateway: an account lost its sudo, but bringing it in line failed", slog.String("error", err.Error()))
		}
		err = g.o.Store.GuestMade(ctx, a.VMID, a.UserID, false)
	}
	if err != nil {
		log.Warn("gateway: taking an account's sudo away failed; trying again", slog.String("error", err.Error()))
		return
	}
	log.Info("gateway: took an account's sudo away")
}
