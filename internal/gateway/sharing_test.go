package gateway

import (
	"context"
	"errors"
	"log/slog"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// fakeGuestAgent stands in for the servers' agents: it records the
// guest accounts it was asked to make and end.
type fakeGuestAgent struct {
	mu   sync.Mutex
	reqs []string
	last tunnel.GuestRequest
	err  error
	// failed is the result with err, and noSudo a host without sudo.
	failed tunnel.GuestResult
	noSudo bool
	// hook, when set (hold), is called for each request once it is
	// recorded, and its error is the request's.
	hook func(ctx context.Context, what string) error
}

func (f *fakeGuestAgent) do(ctx context.Context, vmID string, req tunnel.GuestRequest) (tunnel.GuestResult, error) {
	what := "make "
	if req.Remove {
		what = "end "
	}
	what += req.Login + " on " + vmID
	if req.Sudo {
		what += " with sudo"
	}
	f.mu.Lock()
	f.last = req
	f.reqs = append(f.reqs, what)
	err, hook, failed, sudo := f.err, f.hook, f.failed, req.Sudo && !f.noSudo
	f.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, what); err != nil {
			return tunnel.GuestResult{}, err
		}
	}
	if err != nil {
		return failed, err
	}
	return tunnel.GuestResult{OK: true, Killed: 2, Made: true, Sudo: sudo}, nil
}

func (f *fakeGuestAgent) hold(hook func(ctx context.Context, what string) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hook = hook
}

func (f *fakeGuestAgent) fail(err error) { f.failWith(tunnel.GuestResult{}, err) }

// failWith fails with what the agent says of the account.
func (f *fakeGuestAgent) failWith(r tunnel.GuestResult, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failed, f.err = r, err
}

// withoutSudo makes it a host without sudo.
func (f *fakeGuestAgent) withoutSudo() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.noSudo = true
}

func (f *fakeGuestAgent) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

// otherID is a second server's id.
const otherID = "bbbbbbbbbbbbbbbbbbbbbbbbbb"

// sharedServer adds a server of the owner's, to the store too, where
// the grants on it are read.
func (e *env) sharedServer(owner auth.User, id, name string, state vms.State) audit.Target {
	e.t.Helper()
	e.serverID(owner, id, name, state)
	e.storeServer(owner, id, name, state)
	return audit.Target{Type: "vm", ID: id, Name: name}
}

// storeServer writes the server to the store, over the row its pinned
// host keys came with.
func (e *env) storeServer(owner auth.User, id, name string, state vms.State) {
	e.t.Helper()
	var seq int
	if err := e.st.DB().QueryRow(`SELECT COALESCE(MAX(seq), 0) + 1 FROM vms`).Scan(&seq); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id, region, arch, state,
		created_at, updated_at) VALUES (?, ?, ?, ?, 't1', 1, 'config:docker', 'local', 'amd64', ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET owner_id = excluded.owner_id, name = excluded.name, state = excluded.state`,
		id, seq, owner.ID, name, string(state), start, start); err != nil {
		e.t.Fatal(err)
	}
}

// set makes a permission set with the server actions.
func (e *env) set(name string, actions ...string) auth.PermissionSet {
	e.t.Helper()
	p := permissions.Permissions{Server: actions}
	ps, err := e.auth.CreatePermissionSet(e.ctx, auth.PermissionSetInput{Name: &name, Permissions: &p})
	if err != nil {
		e.t.Fatal(err)
	}
	return ps
}

// share grants the set on the server to the user or group.
func (e *env) share(srv audit.Target, owner auth.User, kind, subject, set string) {
	e.t.Helper()
	if _, err := e.auth.SetGrant(e.ctx, auth.GrantRequest{Server: srv, OwnerID: owner.ID, Kind: kind, Subject: subject, Set: set,
		GranterID: owner.ID, Any: true}); err != nil {
		e.t.Fatal(err)
	}
}

// sharingEnv is an env that hears of access changes, with olga's running
// server brave-otter shared with gus under the pairing set, which holds
// the actions.
type sharingEnv struct {
	*env
	olga, gus auth.User
	gusKey    ssh.Signer
	srv       audit.Target
	pairing   auth.PermissionSet
	// sharingOff is the template's sharing: false, read by the filter
	// the service was given before it was used.
	sharingOff atomic.Bool
}

func newSharingEnv(t *testing.T, state vms.State, actions []string, mods ...func(*envConfig)) *sharingEnv {
	t.Helper()
	e := accessEnv(t, mods...)
	e.auth.OnAccessChanged(e.guests.AccessChanged)
	e.auth.OnUserDisabled(func(id string) { e.guests.AccessChanged([]string{id}) })
	s := &sharingEnv{env: e}
	e.auth.SetSharingFilter(func(_ context.Context, ids []string) (map[string]bool, error) {
		ok := map[string]bool{}
		for _, id := range ids {
			ok[id] = !s.sharingOff.Load()
		}
		return ok, nil
	})
	s.olga, s.gus = e.user("olga", auth.RoleDeveloper), e.user("gus", auth.RoleDeveloper)
	s.gusKey = e.key(s.gus)
	s.srv = e.sharedServer(s.olga, vmID, "brave-otter", state)
	s.pairing = e.set("pairing", actions...)
	e.share(s.srv, s.olga, auth.SubjectUser, s.gus.ID, s.pairing.ID)
	return s
}

// refused dials as login and returns the refusal its session gets.
func (e *env) refused(login string, key ssh.Signer) string {
	e.t.Helper()
	msg, status := whoami(e.t, e, login, key)
	if status == 0 {
		e.t.Errorf("%s wasn't refused", login)
	}
	return msg
}

func TestSharedServerConnect(t *testing.T) {
	t.Parallel()
	s := newSharingEnv(t, vms.StateRunning, []string{permissions.ServerConnect})
	// By the owner's name, by the bare name while it is the only one,
	// and by id: gus logs in to his own account there, which the agent
	// makes first.
	for _, login := range []string{"olga+brave-otter", "brave-otter", vmID, "olga+" + vmID, "gus+brave-otter"} {
		tm := command(t, s.mustDial(login, s.gusKey), "whoami")
		tm.expect("gus\n")
		if st := tm.status(); st != 0 {
			t.Errorf("%s: status %d: %s", login, st, tm.err.String())
		}
	}
	if got := s.guestAgent.asked(); len(got) != 5 || got[0] != "make gus on "+vmID {
		t.Errorf("the agent was asked %v", got)
	}
	if d := s.connectDetails(); len(d) != 5 || !strings.Contains(d[0], `"shared":true`) || !strings.Contains(d[0], `"owner":"olga"`) ||
		!strings.Contains(d[0], `"login":"gus"`) {
		t.Errorf("gateway.connect details %q", d)
	}
	if list, err := s.auth.Guests(s.ctx, vmID, "", false); err != nil || len(list) != 1 || list[0].UserID != s.gus.ID || list[0].Login != "gus" ||
		list[0].UID != s.gus.UID {
		t.Errorf("guest accounts = %+v, %v", list, err)
	}
	// The owner still reaches it as their own, with no account made.
	tm := command(t, s.mustDial("brave-otter", s.key(s.olga)), "whoami")
	tm.expect("olga\n")
	tm.status()
	if got := s.guestAgent.asked(); len(got) != 5 {
		t.Errorf("the owner's connection asked the agent: %v", got)
	}

	// Addresses that name no server gus reaches are refused in the same
	// words, whether the server exists or not.
	s.sharedServer(s.olga, otherID, "calm-heron", vms.StateRunning)
	for _, login := range []string{"olga+calm-heron", "olga+nothing", "nobody+brave-otter", "olga+" + otherID, "nobody+" + vmID} {
		if msg := s.refused(login, s.gusKey); !strings.Contains(msg, `no server "`+login+`" that you can reach`) {
			t.Errorf("%s: %q", login, msg)
		}
	}
	if msg := s.refused(otherID, s.gusKey); strings.Contains(msg, "calm-heron") {
		t.Errorf("an unshared server by id: %q", msg)
	}

	// His own server of the name comes first; the shared one is then
	// reached with its owner's name.
	s.serverID(s.gus, "cccccccccccccccccccccccccc", "brave-otter", vms.StateStopped)
	s.setConnect("", "refuse")
	if msg := s.refused("brave-otter", s.gusKey); !strings.Contains(msg, `server "brave-otter" is stopped`) {
		t.Errorf("his own first: %q", msg)
	}
	tm = command(t, s.mustDial("olga+brave-otter", s.gusKey), "whoami")
	tm.expect("gus\n")
	tm.status()
}

func TestSharedServerNamesShared(t *testing.T) {
	t.Parallel()
	s := newSharingEnv(t, vms.StateRunning, []string{permissions.ServerConnect})
	// Two users share a server of the same name: the bare name names
	// neither, and the refusal lists both.
	omar := s.user("omar", auth.RoleDeveloper)
	other := s.sharedServer(omar, otherID, "brave-otter", vms.StateRunning)
	s.share(other, omar, auth.SubjectUser, "gus", "pairing")
	msg := s.refused("brave-otter", s.gusKey)
	if !strings.Contains(msg, `several servers shared with you are named "brave-otter"; connect to one as "olga+brave-otter" or "omar+brave-otter"`) {
		t.Errorf("an ambiguous name: %q", msg)
	}
	tm := command(t, s.mustDial("olga+brave-otter", s.gusKey), "whoami")
	tm.expect("gus\n")
	tm.status()

	// The menu lists them with their owners, and takes that name.
	menu := shell(t, s.mustDial("gus", s.gusKey))
	menu.expect("olga+brave-otter")
	menu.expect("omar+brave-otter")
	menu.expect("> ")
	menu.send("olga+brave-otter\r")
	menu.expect("tidepool: server")
	// The proxied shell echoes what is typed now.
	menu.send("hello\r")
	menu.expect("hello")
	_ = menu.in.Close()
	if status := menu.status(); status != 0 {
		t.Errorf("the menu's pick ended with status %d", status)
	}

	// A jump reaches a shared server by <owner>+<server>, and the
	// ambiguous bare name reaches none.
	c := s.mustDial("gus", s.gusKey)
	nested := s.mustJump(c, "olga+brave-otter:22", s.gusKey)
	out, _, _ := run(t, nested, "whoami")
	if out != "gus\n" {
		t.Errorf("through a jump: %q", out)
	}
	if _, err := s.jumpTo(c, "brave-otter:22", s.gusKey); err == nil {
		t.Error("a jump to an ambiguous name went through")
	}
	if _, err := s.jumpTo(c, "olga+Not.A.Name:22", s.gusKey); err == nil {
		t.Error("a jump to a bad name went through")
	}
}

func TestSharedServerNeedsConnectAndStop(t *testing.T) {
	t.Parallel()
	s := newSharingEnv(t, vms.StateStopped, []string{permissions.ServerViewSessions})
	if msg := s.refused("olga+brave-otter", s.gusKey); !strings.Contains(msg, `server "brave-otter" of olga is shared with you without the connect permission`) {
		t.Errorf("without connect: %q", msg)
	}
	// With connect, a stopped server still takes stop to start.
	p := permissions.Permissions{Server: []string{permissions.ServerConnect}}
	if _, err := s.auth.UpdatePermissionSet(s.ctx, s.pairing.ID, auth.PermissionSetInput{Permissions: &p}); err != nil {
		t.Fatal(err)
	}
	if msg := s.refused("olga+brave-otter", s.gusKey); !strings.Contains(msg, "it is shared with you without the stop permission") ||
		!strings.Contains(msg, "ask olga to start it") {
		t.Errorf("without stop: %q", msg)
	}
	if started, _ := s.servers.recorded(); len(started) != 0 {
		t.Errorf("started %v", started)
	}
	p.Server = append(p.Server, permissions.ServerStop)
	if _, err := s.auth.UpdatePermissionSet(s.ctx, s.pairing.ID, auth.PermissionSetInput{Permissions: &p}); err != nil {
		t.Fatal(err)
	}
	s.setConnect("", "start")
	s.servers.set(func(f *fakeFleet) {
		f.onStart = func(v vms.VM) {
			go func() {
				f.line(v.ID, vms.Event{Kind: "step", Step: vms.StepSecrets, Status: vms.StatusSucceeded, Detail: "skipped npm (store vault): HTTP 403"})
				f.boot(v.ID)
			}()
		}
	})
	tm := command(t, s.mustDial("olga+brave-otter", s.gusKey), "whoami")
	tm.expect("gus\n")
	tm.status()
	// The names of olga's secrets and stores aren't his to see.
	if got := tm.err.String(); !strings.Contains(got, "secrets succeeded") || strings.Contains(got, "npm") {
		t.Errorf("the progress log = %q", got)
	}
	if started, _ := s.servers.recorded(); !slices.Equal(started, []string{vmID}) {
		t.Errorf("started %v", started)
	}
}

// Every way gus loses connect on the server closes his open connection
// to it, and has the agent end his account there.
func TestLosingASharedServerCloses(t *testing.T) {
	t.Parallel()
	for name, lose := range map[string]func(s *sharingEnv){
		"the grant is removed": func(s *sharingEnv) {
			if err := s.auth.RemoveGrant(s.ctx, s.srv, auth.SubjectUser, "gus"); err != nil {
				s.t.Fatal(err)
			}
		},
		"the set loses connect": func(s *sharingEnv) {
			p := permissions.Permissions{Server: []string{permissions.ServerViewSessions}}
			if _, err := s.auth.UpdatePermissionSet(s.ctx, s.pairing.ID, auth.PermissionSetInput{Permissions: &p}); err != nil {
				s.t.Fatal(err)
			}
		},
		"the set is deleted": func(s *sharingEnv) {
			if err := s.auth.DeletePermissionSet(s.ctx, s.pairing.ID); err != nil {
				s.t.Fatal(err)
			}
		},
		"the user is disabled": func(s *sharingEnv) {
			if _, err := s.auth.SetDisabled(s.ctx, &auth.Principal{User: s.admin, Role: auth.RoleAdmin}, s.gus.ID, true); err != nil {
				s.t.Fatal(err)
			}
		},
		"the template turns sharing off": func(s *sharingEnv) {
			s.sharingOff.Store(true)
			s.auth.SharingChanged(s.ctx)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSharingEnv(t, vms.StateRunning, []string{permissions.ServerConnect})
			c := s.mustDial("olga+brave-otter", s.gusKey)
			tm := command(t, c, "hang")
			// A change that keeps connect keeps the connection.
			desc := "still pairing"
			if _, err := s.auth.UpdatePermissionSet(s.ctx, s.pairing.ID, auth.PermissionSetInput{Description: &desc}); err != nil {
				t.Fatal(err)
			}
			if out, _, status := run(t, c, "whoami"); out != "gus\n" || status != 0 {
				t.Fatalf("after a change that keeps connect: %q, %d", out, status)
			}
			lose(s)
			waitClosed(t, c)
			_ = tm
			s.guests.Wait()
			if got := s.guestAgent.asked(); !slices.Contains(got, "end gus on "+vmID) {
				t.Errorf("the agent was asked %v", got)
			}
			if list, err := s.auth.Guests(s.ctx, vmID, "", false); err != nil || len(list) != 0 {
				t.Errorf("guest accounts left: %+v, %v", list, err)
			}
			if !strings.Contains(s.logs.String(), "the server is no longer shared with the user to connect to") {
				t.Error("the close wasn't logged")
			}
			// A disabled user doesn't get as far as a server.
			if name == "the user is disabled" {
				return
			}
			if msg, status := whoami(t, s.env, "olga+brave-otter", s.gusKey); status == 0 {
				t.Errorf("connected again: %q", msg)
			}
		})
	}
}

// Leaving the group a server is shared with closes the member's
// connection, and not the one of a member who stays.
func TestLeavingTheGroupCloses(t *testing.T) {
	t.Parallel()
	s := newSharingEnv(t, vms.StateRunning, nil)
	mia := s.user("mia", auth.RoleDeveloper)
	team, err := s.auth.CreateGroup(s.ctx, auth.GroupInput{Name: new("team")})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []auth.User{s.gus, mia} {
		if err := s.auth.SetMember(s.ctx, team.ID, u.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	s.set("connecting", permissions.ServerConnect)
	s.share(s.srv, s.olga, auth.SubjectGroup, "team", "connecting")
	gus := s.mustDial("olga+brave-otter", s.gusKey)
	run(t, gus, "whoami")
	stays := s.mustDial("olga+brave-otter", s.key(mia))
	run(t, stays, "whoami")
	if err := s.auth.SetMember(s.ctx, team.ID, s.gus.ID, false); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, gus)
	if out, _, status := run(t, stays, "whoami"); out != "mia\n" || status != 0 {
		t.Errorf("the member who stays: %q, %d", out, status)
	}
	s.guests.Wait()
	if got := s.guestAgent.asked(); !slices.Contains(got, "end gus on "+vmID) || slices.Contains(got, "end mia on "+vmID) {
		t.Errorf("the agent was asked %v", got)
	}
}

func TestGuestAccountFailures(t *testing.T) {
	t.Parallel()
	s := newSharingEnv(t, vms.StateRunning, []string{permissions.ServerConnect})
	for _, tc := range []struct {
		err  error
		want string
	}{
		{tunnel.ErrNoTunnel, "is not connected to Tidepool right now"},
		{tunnel.ErrRefused, "runs an agent from before servers could be shared; ask olga to restart it"},
		{tunnel.ErrGuestFailed, "couldn't make your account gus; ask olga"},
		{tunnel.ErrTooManyStreams, `server "brave-otter" has too many connections open; close one of yours`},
		{&tunnel.RefusedError{Reason: "busy", Full: true}, `server "brave-otter" has too many connections open; close one of yours`},
		{errors.New("boom"), "the gateway"},
	} {
		s.guestAgent.fail(tc.err)
		if msg := s.refused("olga+brave-otter", s.gusKey); !strings.Contains(msg, tc.want) {
			t.Errorf("%v: %q", tc.err, msg)
		}
	}
	// The request counts for the guest, and one that ends the account for
	// nobody.
	s.guestAgent.mu.Lock()
	user := s.guestAgent.last.User
	s.guestAgent.mu.Unlock()
	if user != s.gus.ID {
		t.Errorf("the account was asked for as %q", user)
	}
	if !strings.Contains(s.logs.String(), "couldn't make a user's account") {
		t.Error("the failure wasn't logged")
	}
	// A gateway that makes no accounts lets no guest in.
	none := newSharingEnv(t, vms.StateRunning, []string{permissions.ServerConnect}, func(c *envConfig) { c.noGuests = true })
	if msg := none.refused("olga+brave-otter", none.gusKey); !strings.Contains(msg, `server "brave-otter" isn't yours to connect to`) {
		t.Errorf("without guest accounts: %q", msg)
	}
}

// guestStore fails the reads and writes named.
type guestStore struct {
	GuestStore
	fail map[string]bool
}

var errStore = errors.New("database is locked")

func (g guestStore) GuestAccess(ctx context.Context, userID, vmID string) (GuestAccess, error) {
	if g.fail["access"] {
		return GuestAccess{}, errStore
	}
	return g.GuestStore.GuestAccess(ctx, userID, vmID)
}

func (g guestStore) RecordGuest(ctx context.Context, a auth.Guest) error {
	if g.fail["record"] {
		return errStore
	}
	return g.GuestStore.RecordGuest(ctx, a)
}

func (g guestStore) Guests(ctx context.Context, vmID, userID string, revoked bool) ([]auth.Guest, error) {
	if g.fail["guests"] {
		return nil, errStore
	}
	return g.GuestStore.Guests(ctx, vmID, userID, revoked)
}

func (g guestStore) RevokeGuest(ctx context.Context, vmID, userID string) error {
	if g.fail["revoke"] {
		return errStore
	}
	return g.GuestStore.RevokeGuest(ctx, vmID, userID)
}

func (g guestStore) ForgetGuest(ctx context.Context, vmID, userID string, made bool) error {
	if g.fail["forget"] {
		return errStore
	}
	return g.GuestStore.ForgetGuest(ctx, vmID, userID, made)
}

func (g guestStore) ForgetTerminated(ctx context.Context) error {
	if g.fail["terminated"] {
		return errStore
	}
	return g.GuestStore.ForgetTerminated(ctx)
}

func TestGuestAccountsEnd(t *testing.T) {
	t.Parallel()
	s := newSharingEnv(t, vms.StateRunning, []string{permissions.ServerConnect})
	agent := &fakeGuestAgent{}
	fail := map[string]bool{}
	g := NewGuestAccounts(GuestOptions{Store: guestStore{GuestStore: ServerGuests{s.auth}, fail: fail}, Agent: agent.do})
	tgt := Target{Agent: pki.Identity{Kind: pki.KindVM, ID: vmID}, Name: "brave-otter", Login: "gus", Guest: true, Owner: "olga"}
	left := func() []auth.Guest {
		t.Helper()
		list, err := s.auth.Guests(s.ctx, vmID, "", false)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}

	// Making the account: the store's failures are the gateway's, and a
	// user the server isn't shared with is refused.
	for _, what := range []string{"access", "record"} {
		fail[what] = true
		if err := g.Ensure(s.ctx, s.gus, tgt); !errors.Is(err, errStore) {
			t.Errorf("%s failing = %v", what, err)
		}
		delete(fail, what)
	}
	r := &Refusal{}
	if err := g.Ensure(s.ctx, s.olga, tgt); !errors.As(err, &r) || r.Code != CodeNotAllowed {
		t.Errorf("a user it isn't shared with = %v", err)
	}
	if err := g.Ensure(s.ctx, s.gus, tgt); err != nil {
		t.Fatal(err)
	}

	// While gus keeps connect, nothing is ended.
	g.AccessChanged([]string{s.gus.ID, "nobody"})
	g.Wait()
	if got := agent.asked(); len(got) != 1 || len(left()) != 1 {
		t.Errorf("ended while shared: %v", got)
	}
	if err := s.auth.RemoveGrant(s.ctx, s.srv, auth.SubjectUser, "gus"); err != nil {
		t.Fatal(err)
	}
	// The gateway's own accounts ended it; it is there again for g, as
	// when the gateway restarted meanwhile.
	s.guests.Wait()
	if err := s.auth.RecordGuest(s.ctx, auth.Guest{VMID: vmID, UserID: s.gus.ID, Login: "gus", UID: s.gus.UID}); err != nil {
		t.Fatal(err)
	}
	// Each failure leaves the account for the next try.
	for _, what := range []string{"guests", "access", "revoke"} {
		fail[what] = true
		g.AccessChanged([]string{s.gus.ID})
		g.TunnelOpened(vmID)
		g.Wait()
		if list := left(); len(list) != 1 || !list[0].RevokedAt.IsZero() {
			t.Errorf("%s failing: %+v", what, list)
		}
		delete(fail, what)
	}
	// The agent away: the account stays revoked, and ends when its
	// tunnel opens; an agent's failure leaves it too.
	for _, err := range []error{tunnel.ErrNoTunnel, tunnel.ErrGuestFailed} {
		agent.fail(err)
		g.AccessChanged([]string{s.gus.ID})
		g.Wait()
		if list := left(); len(list) != 1 || list[0].RevokedAt.IsZero() {
			t.Errorf("%v: %+v", err, list)
		}
	}
	fail["forget"] = true
	agent.fail(nil)
	g.TunnelOpened(vmID)
	g.Wait()
	if len(left()) != 1 {
		t.Error("a failed forget lost the account")
	}
	delete(fail, "forget")
	// An agent from before guest accounts made none: it is forgotten.
	agent.fail(tunnel.ErrRefused)
	g.TunnelOpened(vmID)
	g.Wait()
	if list := left(); len(list) != 0 {
		t.Errorf("accounts left: %+v", list)
	}
	if got := agent.asked(); got[len(got)-1] != "end gus on "+vmID {
		t.Errorf("the agent was asked %v", got)
	}
	// A server with none revoked asks nothing.
	n := len(agent.asked())
	g.TunnelOpened(otherID)
	g.Wait()
	if len(agent.asked()) != n {
		t.Error("a server with no revoked account asked its agent")
	}
	// With the grant gone, no account is made.
	if err := g.Ensure(s.ctx, s.gus, tgt); !errors.As(err, &r) {
		t.Errorf("after the grant went = %v", err)
	}
	if o := NewGuestAccounts(GuestOptions{Store: ServerGuests{s.auth}, Agent: agent.do, Timeout: time.Second}); o.o.Timeout != time.Second || o.o.Logger == nil {
		t.Errorf("options = %+v", o.o)
	}
	if TunnelGuests(s.hub, pki.KindVM) == nil {
		t.Error("no tunnel guests")
	}
	if _, err := TunnelGuests(s.hub, pki.KindVM)(s.ctx, otherID, tunnel.GuestRequest{Login: "gus"}); !errors.Is(err, tunnel.ErrNoTunnel) {
		t.Errorf("a server with no tunnel = %v", err)
	}
}

// A user a server is shared with who holds view_sessions sees its live
// sessions, and joins them with join_read from the same grant; without
// view_sessions the session is no session to them.
func TestSharedLiveSessions(t *testing.T) {
	t.Parallel()
	l := newLiveEnvWith(t, func(l *liveEnv) {
		l.gw.o.Permissions = l.auth.Permissions
		l.auth.OnAccessChanged(l.gw.AccessChanged)
	})
	gus := l.user("gus", auth.RoleDeveloper)
	key := l.key(gus)
	l.storeServer(l.vera, vmID, "brave-otter", vms.StateRunning)
	srv := audit.Target{Type: "vm", ID: vmID, Name: "brave-otter"}
	refusal := func(write bool) string {
		t.Helper()
		_, err := l.gw.Join(l.ctx, JoinRequest{SessionID: l.id, User: gus, Write: write})
		r := &Refusal{}
		if !errors.As(err, &r) {
			t.Fatalf("join = %v", err)
		}
		return r.Code
	}
	if code := refusal(false); code != CodeNoLiveSession {
		t.Errorf("not shared: %s", code)
	}
	set := l.set("watchers", permissions.ServerConnect)
	l.share(srv, l.vera, auth.SubjectUser, gus.ID, set.ID)
	if code := refusal(false); code != CodeNoLiveSession {
		t.Errorf("without view_sessions: %s", code)
	}
	p := permissions.Permissions{Server: []string{permissions.ServerViewSessions}}
	if _, err := l.auth.UpdatePermissionSet(l.ctx, set.ID, auth.PermissionSetInput{Permissions: &p}); err != nil {
		t.Fatal(err)
	}
	if code := refusal(false); code != CodeJoinNotAllowed {
		t.Errorf("without join_read: %s", code)
	}
	p.Server = append(p.Server, permissions.ServerJoinRead)
	if _, err := l.auth.UpdatePermissionSet(l.ctx, set.ID, auth.PermissionSetInput{Permissions: &p}); err != nil {
		t.Fatal(err)
	}
	if code := refusal(true); code != CodeJoinNotAllowed {
		t.Errorf("to write without join_write: %s", code)
	}
	// The watch asks the session's user, and ends with the grant.
	j := l.joinSSH(key, l.id, false)
	asks := l.waitAsks(1)
	if err := l.gw.Answer(l.vera.ID, l.id, asks[0].ID, true); err != nil {
		t.Fatal(err)
	}
	l.owner.expect("tidepool: gus joined this session (view-only)")
	if err := l.auth.RemoveGrant(l.ctx, srv, auth.SubjectUser, gus.ID); err != nil {
		t.Fatal(err)
	}
	waitEnd(j)
}

// TestGuestAccountsReconcile: every account whose user lost connect is
// marked revoked before any agent is asked, each agent call has a
// deadline of its own, and what an agent didn't end is tried again by
// the sweep, when its tunnel opens and when the server starts.
func TestGuestAccountsReconcile(t *testing.T) {
	t.Parallel()
	s := newSharingEnv(t, vms.StateRunning, []string{permissions.ServerConnect})
	mia := s.user("mia", auth.RoleDeveloper)
	s.share(s.srv, s.olga, auth.SubjectUser, mia.ID, s.pairing.ID)
	target := func(u auth.User) Target {
		return Target{Agent: pki.Identity{Kind: pki.KindVM, ID: vmID}, Name: "brave-otter", Login: u.Username, Guest: true, Owner: "olga"}
	}
	for _, u := range []auth.User{s.gus, mia} {
		if err := s.guests.Ensure(s.ctx, u, target(u)); err != nil {
			t.Fatal(err)
		}
	}
	guests := func(revoked bool) []string {
		t.Helper()
		list, err := s.auth.Guests(s.ctx, "", "", revoked)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, g := range list {
			out = append(out, g.Login+" on "+g.VMID)
		}
		slices.Sort(out)
		return out
	}
	both := []string{"gus on " + vmID, "mia on " + vmID}

	// The checks the grants themselves set off are over before any
	// account is ended.
	s.guests.Wait()

	// The first end waits on its agent: both accounts are marked by
	// then. That end fails and stays for the next try, and each end
	// has a deadline of its own.
	var mu sync.Mutex
	deadlines := map[string]time.Time{}
	held := ""
	waiting, proceed := make(chan struct{}), make(chan struct{})
	s.guestAgent.hold(func(ctx context.Context, what string) error {
		if !strings.HasPrefix(what, "end ") {
			return nil
		}
		mu.Lock()
		if _, ok := deadlines[what]; !ok {
			deadlines[what], _ = ctx.Deadline()
		}
		if held == "" {
			held = what
			close(waiting)
		}
		mine := held == what
		mu.Unlock()
		if !mine {
			return nil
		}
		<-proceed
		return tunnel.ErrGuestFailed
	})
	if err := s.auth.DeletePermissionSet(s.ctx, s.pairing.ID); err != nil {
		t.Fatal(err)
	}
	<-waiting
	if got := guests(true); !slices.Equal(got, both) {
		t.Errorf("revoked while the first end waits = %v", got)
	}
	close(proceed)
	s.guests.Wait()
	mu.Lock()
	first := deadlines[held]
	delete(deadlines, held)
	var second time.Time
	for _, at := range deadlines {
		second = at
	}
	mu.Unlock()
	if left := guests(false); len(left) != 1 || "end "+left[0] != held {
		t.Fatalf("after the end %q failed = %v", held, left)
	}
	if first.IsZero() || second.IsZero() || !second.Equal(first) {
		t.Errorf("the ends' deadlines = %v, %v", first, second)
	}
	// From here each end waits for the test's answer.
	entered, release := make(chan struct{}, 8), make(chan error)
	s.guestAgent.hold(func(_ context.Context, what string) error {
		if !strings.HasPrefix(what, "end ") {
			return nil
		}
		entered <- struct{}{}
		return <-release
	})

	// The sweep: at its start every account is checked, a minute later
	// the revoked ones again, and the accounts of servers that are
	// terminated or gone are forgotten.
	omar := s.user("omar", auth.RoleDeveloper)
	for _, g := range []auth.Guest{{VMID: vmID, UserID: omar.ID, Login: "omar", UID: omar.UID}, {VMID: "gone", UserID: omar.ID, Login: "omar", UID: omar.UID}} {
		if err := s.auth.RecordGuest(s.ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	logs := slog.New(slog.NewJSONHandler(s.logs, nil))
	run := func(g *GuestAccounts) (stop func()) {
		ctx, cancel := context.WithCancel(s.ctx)
		done := make(chan struct{})
		go func() { g.Run(ctx); close(done) }()
		return func() { cancel(); <-done; g.Wait() }
	}
	// With the forgetting failing, omar's account on a server that is
	// gone is ended as any other; omar never had a grant, so his
	// accounts are found at the start. The ends fail, and stay.
	stop := run(NewGuestAccounts(GuestOptions{Store: guestStore{GuestStore: ServerGuests{s.auth}, fail: map[string]bool{"terminated": true}},
		Agent: s.guestAgent.do, Clock: s.clock, Logger: logs}))
	for range 3 {
		<-entered
		release <- errors.New("boom")
	}
	stop()
	if got := guests(true); len(got) != 3 || !strings.Contains(s.logs.String(), "forgetting terminated servers' grants") {
		t.Errorf("revoked after the start = %v", got)
	}
	g := NewGuestAccounts(GuestOptions{Store: ServerGuests{s.auth}, Agent: s.guestAgent.do, Clock: s.clock, Logger: logs})
	stop = run(g)
	for range 2 {
		<-entered
		release <- errors.New("boom")
	}
	if got := guests(true); len(got) != 2 || slices.Contains(got, "omar on gone") {
		t.Errorf("revoked after the second start = %v", got)
	}
	// A sweep passes over a server that the last one still works on.
	g.Wait()
	s.clock.Advance(SweepInterval)
	for range 2 {
		<-entered
		release <- nil
	}
	eventually(t, "the sweep to end the accounts", func() bool { return len(guests(false)) == 0 })
	stop()

	// A tunnel's opening checks the server's accounts that aren't
	// marked too.
	if err := s.auth.RecordGuest(s.ctx, auth.Guest{VMID: vmID, UserID: omar.ID, Login: "omar", UID: omar.UID}); err != nil {
		t.Fatal(err)
	}
	g.TunnelOpened(vmID)
	<-entered
	release <- nil
	g.Wait()
	if got := guests(false); len(got) != 0 {
		t.Errorf("after the tunnel opened = %v", got)
	}
}

// TestGuestAccountEndAndNewGrant: an account's end and its making take
// turns, and an end reads the user's access again before it removes
// anything, so a grant made meanwhile keeps the account.
func TestGuestAccountEndAndNewGrant(t *testing.T) {
	t.Parallel()
	s := newSharingEnv(t, vms.StateRunning, []string{permissions.ServerConnect})
	tgt := Target{Agent: pki.Identity{Kind: pki.KindVM, ID: vmID}, Name: "brave-otter", Login: "gus", Guest: true, Owner: "olga"}
	if err := s.guests.Ensure(s.ctx, s.gus, tgt); err != nil {
		t.Fatal(err)
	}
	// Marked revoked, and shared again before the end ran: the account
	// is kept and unmarked, and the agent isn't asked.
	if err := s.auth.RevokeGuest(s.ctx, vmID, s.gus.ID); err != nil {
		t.Fatal(err)
	}
	s.guests.TunnelOpened(vmID)
	s.guests.Wait()
	if list, err := s.auth.Guests(s.ctx, vmID, "", false); err != nil || len(list) != 1 || !list[0].RevokedAt.IsZero() {
		t.Errorf("after an end with the grant back = %+v, %v", list, err)
	}
	if got := s.guestAgent.asked(); !slices.Equal(got, []string{"make gus on " + vmID}) {
		t.Errorf("the agent was asked %v", got)
	}

	// An end under way holds the account: a grant and a connection
	// made meanwhile make it again once the end is over.
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	s.guestAgent.hold(func(_ context.Context, what string) error {
		if strings.HasPrefix(what, "end ") {
			once.Do(func() { close(entered) })
			<-release
		}
		return nil
	})
	if err := s.auth.RemoveGrant(s.ctx, s.srv, auth.SubjectUser, s.gus.ID); err != nil {
		t.Fatal(err)
	}
	<-entered
	s.share(s.srv, s.olga, auth.SubjectUser, s.gus.ID, s.pairing.ID)
	made := make(chan error, 1)
	go func() { made <- s.guests.Ensure(s.ctx, s.gus, tgt) }()
	select {
	case err := <-made:
		t.Fatalf("the account was made during its end: %v", err)
	default:
	}
	close(release)
	if err := <-made; err != nil {
		t.Fatal(err)
	}
	s.guests.Wait()
	if got := s.guestAgent.asked(); !slices.Equal(got, []string{"make gus on " + vmID, "end gus on " + vmID, "make gus on " + vmID}) {
		t.Errorf("the agent was asked %v", got)
	}
	if list, err := s.auth.Guests(s.ctx, vmID, "", false); err != nil || len(list) != 1 || !list[0].RevokedAt.IsZero() {
		t.Errorf("the account after both = %+v, %v", list, err)
	}
	// A failing write leaves a kept account marked, for the next try.
	fail := map[string]bool{"record": true}
	g := NewGuestAccounts(GuestOptions{Store: guestStore{GuestStore: ServerGuests{s.auth}, fail: fail}, Agent: s.guestAgent.do})
	if err := s.auth.RevokeGuest(s.ctx, vmID, s.gus.ID); err != nil {
		t.Fatal(err)
	}
	g.TunnelOpened(vmID)
	g.Wait()
	if list, err := s.auth.Guests(s.ctx, vmID, "", true); err != nil || len(list) != 1 {
		t.Errorf("with the unmarking failing = %+v, %v", list, err)
	}
}

// TestGuestAccountLock: making and ending an account wait for its lock
// no longer than their own time allows, and a connection that waited
// reads the user's access once it holds it, so a grant taken away
// meanwhile makes no account.
func TestGuestAccountLock(t *testing.T) {
	t.Parallel()
	s := newSharingEnv(t, vms.StateRunning, []string{permissions.ServerConnect})
	tgt := Target{Agent: pki.Identity{Kind: pki.KindVM, ID: vmID}, Name: "brave-otter", Login: "gus", Guest: true, Owner: "olga"}
	unlock, err := s.guests.lock(s.ctx, vmID, s.gus.ID)
	if err != nil {
		t.Fatal(err)
	}
	over, cancel := context.WithCancel(s.ctx)
	cancel()
	if err := s.guests.Ensure(over, s.gus, tgt); !errors.Is(err, context.Canceled) {
		t.Errorf("making a busy account = %v", err)
	}
	s.guests.end(over, auth.Guest{VMID: vmID, UserID: s.gus.ID, Login: "gus", UID: s.gus.UID})
	if got := s.guestAgent.asked(); len(got) != 0 {
		t.Errorf("the agent was asked %v for a busy account", got)
	}
	// A connection waits for the account; the grant is taken away
	// before it gets it.
	made := make(chan error, 1)
	go func() { made <- s.guests.Ensure(s.ctx, s.gus, tgt) }()
	for {
		s.guests.mu.Lock()
		l := s.guests.locks[vmID+"\x00"+s.gus.ID]
		waiting := l != nil && l.holders == 2
		s.guests.mu.Unlock()
		if waiting {
			break
		}
		runtime.Gosched()
	}
	if err := s.auth.RemoveGrant(s.ctx, s.srv, auth.SubjectUser, s.gus.ID); err != nil {
		t.Fatal(err)
	}
	unlock()
	var ref *Refusal
	if err := <-made; !errors.As(err, &ref) || ref.Code != CodeNotAllowed {
		t.Errorf("an account made after its grant was taken away = %v", err)
	}
	s.guests.Wait()
	if got := s.guestAgent.asked(); len(got) != 0 {
		t.Errorf("the agent was asked %v", got)
	}
	s.guests.mu.Lock()
	left := len(s.guests.locks)
	s.guests.mu.Unlock()
	if left != 0 {
		t.Errorf("%d locks are left", left)
	}
}

// TestGuestForwarding: on a shared server a guest forwards ports when a
// granted set has port_forwarding, whatever their own sets allow, and
// never their agent. Taking it from the granted set closes the
// connections that had it.
func TestGuestForwarding(t *testing.T) {
	t.Parallel()
	s := newSharingEnv(t, vms.StateRunning, []string{permissions.ServerConnect})
	name := "forwarders"
	p := permissions.Permissions{AgentForwarding: true, PortForwarding: true}
	ps, err := s.auth.CreatePermissionSet(s.ctx, auth.PermissionSetInput{Name: &name, Permissions: &p})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.auth.SetAssigned(s.ctx, auth.SubjectUser, s.gus.ID, ps.ID, true); err != nil {
		t.Fatal(err)
	}
	// extensions are those of the certificate of a new connection's
	// hop.
	extensions := func() map[string]string {
		t.Helper()
		tm := command(t, s.mustDial("olga+brave-otter", s.gusKey), "whoami")
		tm.expect("gus\n")
		tm.status()
		certs, _, _ := s.sshd.recorded()
		if len(certs) == 0 {
			t.Fatal("no certificate")
		}
		return certs[len(certs)-1].Extensions
	}
	ext := extensions()
	if _, ok := ext["permit-agent-forwarding"]; ok {
		t.Errorf("a guest's certificate forwards agents: %v", ext)
	}
	if _, ok := ext["permit-port-forwarding"]; ok {
		t.Errorf("a guest's certificate forwards ports by their own sets: %v", ext)
	}
	c := s.mustDial("olga+brave-otter", s.gusKey)
	if conn, err := c.Dial("tcp", "127.0.0.1:80"); err == nil {
		_ = conn.Close()
		t.Error("a guest forwarded a port by their own sets")
	}
	_ = c.Close()

	// The granted set gives it.
	granted := permissions.Permissions{Server: []string{permissions.ServerConnect}, AgentForwarding: true, PortForwarding: true}
	if _, err := s.auth.UpdatePermissionSet(s.ctx, s.pairing.ID, auth.PermissionSetInput{Permissions: &granted}); err != nil {
		t.Fatal(err)
	}
	ext = extensions()
	if _, ok := ext["permit-agent-forwarding"]; ok {
		t.Errorf("a guest's certificate forwards agents by the granted set: %v", ext)
	}
	if _, ok := ext["permit-port-forwarding"]; !ok {
		t.Errorf("a guest's certificate doesn't forward the ports the granted set gives: %v", ext)
	}
	c = s.mustDial("olga+brave-otter", s.gusKey)
	conn, err := c.Dial("tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, conn, "through")
	// A change that keeps it keeps the connection; one that takes it
	// away closes it.
	desc := "still forwarding"
	if _, err := s.auth.UpdatePermissionSet(s.ctx, s.pairing.ID, auth.PermissionSetInput{Description: &desc}); err != nil {
		t.Fatal(err)
	}
	echo(t, conn, "still")
	granted.PortForwarding = false
	if _, err := s.auth.UpdatePermissionSet(s.ctx, s.pairing.ID, auth.PermissionSetInput{Permissions: &granted}); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, c)
}
