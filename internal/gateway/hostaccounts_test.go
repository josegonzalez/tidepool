package gateway

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// ownLogins grants the logins on hosts with env=prod, with sudo or not.
func ownLogins(sudo bool, logins ...string) permissions.Permissions {
	p := prodLogins(logins...)
	p.HostLogins[0].Sudo = sudo
	return p
}

// newAccountEnv is a hostEnv whose host has an agent and allows both kinds
// of login and sudo, where ivy may have her own account.
func newAccountEnv(t *testing.T, sudo bool, mods ...func(*envConfig)) *hostEnv {
	t.Helper()
	h := newHostEnv(t, mods...)
	h.enroll()
	h.publish(`{"login_mode": "both", "sudo": true}`)
	h.allow(ownLogins(sudo, permissions.Self))
	// The changes above have the accounts checked in the background.
	h.accounts.Wait()
	return h
}

// want waits for the accounts to be brought in line and checks what the
// agent was asked since, with the host's id left out.
func (h *hostEnv) want(when string, want ...string) {
	h.t.Helper()
	h.accounts.Wait()
	h.agent.mu.Lock()
	defer h.agent.mu.Unlock()
	for i, r := range h.agent.reqs {
		h.agent.reqs[i] = strings.Replace(r, " on "+h.host.ID, "", 1)
	}
	if !slices.Equal(h.agent.reqs, want) {
		h.t.Errorf("%s: the agent was asked %q, want %q", when, h.agent.reqs, want)
	}
	h.agent.reqs = nil
}

func TestOwnHostAccount(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, true)
	for _, a := range []string{"db-1", "ivy+db-1"} {
		h.as(a, h.key, "ivy")
		h.want(a, "make ivy with sudo")
	}
	if r := h.agent.last; r.Principal != "ivy" || r.UID != h.ivy.UID || r.GID != h.ivy.GID || r.Remove {
		t.Errorf("asked for %+v", r)
	}
	if d := h.connectDetails(); !strings.Contains(d[0], `"own_account":true`) || !strings.Contains(d[0], `"sudo":true`) {
		t.Errorf("details %q", d)
	}
	// Beside a mapped login, which gets no sudo and no account.
	h.allow(ownLogins(true, permissions.Self, "deploy"))
	h.want("a login more")
	h.as("deploy+db-1", h.key, "deploy")
	h.want("a mapped login")
	if d := h.connectDetails(); strings.Contains(d[len(d)-1], "own_account") {
		t.Errorf("a mapped login's details %q", d[len(d)-1])
	}
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, "(deploy, ivy)") {
		t.Errorf("two logins: %q", msg)
	}
	if msg := h.refused("@self+db-1", h.key); !strings.Contains(msg, `you don't have the login "@self"`) {
		t.Errorf("@self as a login: %q", msg)
	}

	// Nobody else gets in as her, by a rule or as an admin; an admin has
	// an account of their own.
	eve := h.user("eve", auth.RoleDeveloper)
	eveKey := h.env.key(eve)
	h.permissionSet("eves", prodLogins("ivy", "deploy"), eve)
	if msg := h.refused("ivy+db-1", eveKey); !strings.Contains(msg, `you don't have the login "ivy"`) || !strings.HasSuffix(strings.TrimSpace(msg), "yours there: deploy") {
		t.Errorf("eve as ivy: %q", msg)
	}
	ada := h.env.key(h.admin)
	if msg := h.refused("ivy+db-1", ada); !strings.Contains(msg, `you don't have the login "ivy"`) {
		t.Errorf("an admin as ivy: %q", msg)
	}
	login := vms.Login(h.admin.Username, h.admin.UID)
	if msg := h.refused("db-1", ada); !strings.Contains(msg, "your own account there is "+login) {
		t.Errorf("an admin's plain address: %q", msg)
	}
	h.as(login+"+db-1", ada, login)
	h.want("an admin", "make "+login+" with sudo")
}

// A name that can't be a login names the user's own account all the same.
func TestOwnHostAccountByName(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, false)
	u := h.user("Al.Smith", auth.RoleDeveloper)
	key := h.env.key(u)
	h.permissionSet("al", ownLogins(false, permissions.Self), u)
	login := vms.Login(u.Username, u.UID)
	h.as("al.smith+db-1", key, login)
	h.want("by name", "make "+login)
}

// Losing the account closes the connection and ends it, and losing sudo
// closes the connection and takes it away.
func TestLosingOwnHostAccount(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		lose func(h *hostEnv)
		want string
	}{
		"the rule goes":               {func(h *hostEnv) { h.allow(prodLogins("deploy")) }, "end ivy"},
		"the rule loses sudo":         {func(h *hostEnv) { h.allow(ownLogins(false, permissions.Self)) }, "make ivy"},
		"the profile makes no sudo":   {func(h *hostEnv) { h.publish(`{"login_mode": "both", "sudo": false}`) }, "make ivy"},
		"the profile makes no logins": {func(h *hostEnv) { h.publish(`{"login_mode": "mapped", "sudo": true}`) }, "end ivy"},
		"no standing access":          {func(h *hostEnv) { h.publish(`{"login_mode": "both", "sudo": true, "standing_access": false}`) }, "end ivy"},
		// A mapped login of her name isn't the account it was.
		"a mapped login of the name": {func(h *hostEnv) { h.allow(prodLogins("ivy")) }, "end ivy"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newAccountEnv(t, true)
			c := h.mustDial("db-1", h.key)
			_ = command(t, c, "hang")
			h.want("connecting", "make ivy with sudo")
			tc.lose(h)
			waitClosed(t, c)
			h.want(name, tc.want)
			// Once is enough.
			h.accounts.Check("")
			h.want("again")
		})
	}
}

// Gaining sudo closes nothing, and the next connection has it.
func TestGainingSudoOnAHost(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, false)
	c := h.mustDial("db-1", h.key)
	_, _, _ = run(t, c, "whoami")
	h.want("connecting", "make ivy")
	h.allow(ownLogins(true, permissions.Self))
	h.want("gaining sudo")
	if out, _, status := run(t, c, "whoami"); out != "ivy\n" || status != 0 {
		t.Errorf("the open connection: %q, %d", out, status)
	}
	h.as("db-1", h.key, "ivy")
	h.want("connecting again", "make ivy with sudo")
}

// No account is made on a host the hop doesn't go to, and none that can't
// be made is logged in to.
func TestOwnHostAccountRefused(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, true)
	for _, tc := range []struct {
		err  error
		want string
	}{
		{tunnel.ErrNoTunnel, "is not connected to Tidepool right now"},
		{tunnel.ErrRefused, "runs an agent from before it could make"},
		// The last leaves an account to end, as it isn't known to be none.
		{tunnel.ErrGuestFailed, "couldn't make your account ivy or set its"},
	} {
		h.agent.fail(tc.err)
		if msg := h.refused("db-1", h.key); !strings.Contains(msg, tc.want) {
			t.Errorf("%v: %q", tc.err, msg)
		}
	}
	h.agent.fail(nil)
	if certs, _, _ := h.sshd.recorded(); len(certs) != 0 {
		t.Error("a certificate was offered without an account")
	}
	h.want("refusals", "make ivy with sudo", "make ivy with sudo", "make ivy with sudo")

	h.gw.o.HostAccount = nil
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, "makes no accounts on registered hosts") {
		t.Errorf("a gateway without accounts: %q", msg)
	}
	h.gw.o.HostAccount = h.accounts.EnsureHost

	_, other := newSigner(t)
	h.sshd.setHostKeys(other)
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, "doesn't match") {
		t.Errorf("another host key: %q", msg)
	}
	h.want("another host key")

	// The access is read again as the account is made.
	h.allow(prodLogins("deploy"))
	h.want("losing it", "end ivy")
	tgt := Target{Agent: pki.Identity{Kind: pki.KindHost, ID: h.host.ID}, Name: "db-1", Login: "ivy"}
	var r *Refusal
	if err := h.accounts.Ensure(h.ctx, h.ivy, tgt); !errors.As(err, &r) || r.Code != CodeNotAllowed {
		t.Errorf("Ensure without the account = %v", err)
	}
	h.want("without the account")
}

// What the agent couldn't do is done when it connects, or by the sweep.
func TestHostAccountsAgentAway(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, true)
	h.as("db-1", h.key, "ivy")
	h.want("connecting", "make ivy with sudo")
	for _, err := range []error{tunnel.ErrNoTunnel, tunnel.ErrGuestFailed} {
		h.agent.fail(err)
		h.allow(ownLogins(false, permissions.Self))
		h.want("losing sudo", "make ivy")
		h.accounts.TunnelOpened(h.host.ID)
		h.want("still failing", "make ivy")
		h.agent.fail(nil)
		h.accounts.TunnelOpened(h.host.ID)
		h.want("the agent is back", "make ivy")
		h.accounts.TunnelOpened(h.host.ID)
		h.want("it lost sudo")
		h.allow(ownLogins(true, permissions.Self))
		h.as("db-1", h.key, "ivy")
		h.want("sudo again", "make ivy with sudo")
	}
	// An agent that doesn't know the request can't have ended it.
	h.agent.fail(tunnel.ErrRefused)
	h.allow(permissions.Permissions{})
	h.want("an old agent", "end ivy")
	h.agent.fail(nil)
	ctx, stop := context.WithCancel(h.ctx)
	done := make(chan struct{})
	go func() { h.accounts.Run(ctx); close(done) }()
	eventually(t, "the sweep", func() bool { return len(h.agent.asked()) == 1 })
	h.want("the sweep", "end ivy")
	// A change nobody told of is found by the next full sweep.
	h.allow(ownLogins(true, permissions.Self))
	h.as("db-1", h.key, "ivy")
	h.want("back", "make ivy with sudo")
	if _, err := h.st.DB().Exec(`DELETE FROM host_labels`); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the full sweep", func() bool { h.clock.Advance(SweepInterval); return len(h.agent.asked()) == 1 })
	stop()
	<-done
	h.want("the full sweep", "end ivy")
}

// A sweep that read the accounts before another one ended them asks the
// agent for nothing.
func TestSweepWithAnOldList(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, true)
	h.as("db-1", h.key, "ivy")
	h.want("connecting", "make ivy with sudo")
	old, err := h.accounts.guests(h.host.ID, "", false)
	if err != nil || len(old) != 1 {
		t.Fatalf("accounts = %+v, %v", old, err)
	}
	h.allow(permissions.Permissions{})
	h.want("losing the account", "end ivy")
	h.accounts.sweep(old)
	h.want("the old list")
}

// A connection that fails leaves the account the sudo it had, so losing it
// is still put right.
func TestFailedConnectionKeepsSudoKnown(t *testing.T) {
	t.Parallel()
	for name, says := range map[string]bool{"the agent sees it": true, "the agent doesn't": false} {
		h := newAccountEnv(t, true)
		h.as("db-1", h.key, "ivy")
		h.agent.failWith(tunnel.GuestResult{Made: true, Sudo: says}, tunnel.ErrGuestFailed)
		_ = h.refused("db-1", h.key)
		h.want("connecting", "make ivy with sudo", "make ivy with sudo")
		h.agent.failWith(tunnel.GuestResult{Made: true, Sudo: true}, tunnel.ErrGuestFailed)
		h.allow(ownLogins(false, permissions.Self))
		h.want(name, "make ivy")
		// Failing again without sudo changes nothing of that, nor does a
		// refusal while the line is there.
		_ = h.refused("db-1", h.key)
		h.want(name+", refused", "make ivy")
		h.agent.failWith(tunnel.GuestResult{Made: true, Refused: true, Sudo: true}, tunnel.ErrGuestFailed)
		h.accounts.TunnelOpened(h.host.ID)
		h.want(name+", still there", "make ivy")
		// The line is gone, though a later step fails.
		h.agent.failWith(tunnel.GuestResult{Made: true}, tunnel.ErrGuestFailed)
		h.accounts.TunnelOpened(h.host.ID)
		h.want(name+", taken", "make ivy")
		h.accounts.TunnelOpened(h.host.ID)
		h.want(name + ", once")
	}
}

// An agent from before it could make accounts is asked once a try, and
// one that is only busy again.
func TestHostAgentWithoutAccounts(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, false)
	h.agent.fail(&tunnel.RefusedError{Reason: "busy", Full: true})
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, `host "db-1" has too many connections open`) {
		t.Errorf("a busy host: %q", msg)
	}
	h.agent.mu.Lock()
	kept := h.agent.last.Conn
	h.agent.mu.Unlock()
	if kept == nil {
		t.Error("the account wasn't asked for with its connection")
	}
	h.accounts.TunnelOpened(h.host.ID)
	h.accounts.Wait()
	h.agent.mu.Lock()
	user := h.agent.last.User
	h.agent.mu.Unlock()
	if user != "" {
		t.Errorf("ending an account counts for %q", user)
	}
	h.accounts.TunnelOpened(h.host.ID)
	h.want("busy", "make ivy", "end ivy", "end ivy")
	h.agent.fail(&tunnel.RefusedError{Reason: "no guest streams"})
	h.accounts.TunnelOpened(h.host.ID)
	h.accounts.Wait()
	h.accounts.TunnelOpened(h.host.ID)
	h.want("an old agent, asked for before", "end ivy")
	_ = h.refused("db-1", h.key)
	h.accounts.TunnelOpened(h.host.ID)
	h.want("an old agent", "make ivy")
}

// failingSudo fails the writes of sudo.
type failingSudo struct{ GuestStore }

func (failingSudo) LoseSudo(context.Context, string, string) error { return errStore }

func TestHostAccountStoreFailures(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, true)
	h.as("db-1", h.key, "ivy")
	h.accounts.Wait()
	agent := &fakeGuestAgent{}
	g := NewGuestAccounts(GuestOptions{Store: failingSudo{HostGuests{Service: h.svc}}, Agent: agent.do})
	if _, err := h.st.DB().Exec(`UPDATE host_profile_versions SET spec = '{"login_mode": "both", "sudo": false}'`); err != nil {
		t.Fatal(err)
	}
	g.Check(h.host.ID)
	g.Wait()
	if got := agent.asked(); len(got) != 0 {
		t.Errorf("asked %q", got)
	}
	if err := (ServerGuests{}).GuestMade(h.ctx, vmID, h.ivy.ID, false); err != nil {
		t.Error(err)
	}
	if err := (ServerGuests{}).LoseSudo(h.ctx, vmID, h.ivy.ID); err != nil {
		t.Error(err)
	}
	if acc, err := (HostGuests{Service: h.svc}).GuestAccess(h.ctx, h.ivy.ID, "gone"); err != nil || acc != (GuestAccess{}) {
		t.Errorf("a host that is gone = %+v, %v", acc, err)
	}
	h.setUnreadable(true)
	if _, err := (HostGuests{Service: h.svc}).GuestAccess(h.ctx, h.ivy.ID, h.host.ID); err == nil {
		t.Error("an unreadable user has an access")
	}
	h.setUnreadable(false)
}

// A user whose account the host's agent refused, or may not have made,
// takes the login from no one who has it there.
func TestRefusedHostAccountReservesNothing(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, false)
	eve := h.user("eve", auth.RoleDeveloper)
	eveKey := h.env.key(eve)
	h.permissionSet("eves", prodLogins("ivy"), eve)
	rows := func() string {
		t.Helper()
		var made, asked int
		if err := h.st.DB().QueryRow(`SELECT count(made_at), count(asked_at) FROM host_accounts`).Scan(&made, &asked); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%d made, %d asked", made, asked)
	}
	// The host has an ivy of its own.
	h.agent.failWith(tunnel.GuestResult{Refused: true}, tunnel.ErrGuestFailed)
	_ = h.refused("db-1", h.key)
	h.as("ivy+db-1", eveKey, "ivy")
	h.want("refused", "make ivy")
	if got := rows(); got != "0 made, 0 asked" {
		t.Errorf("after a refusal: %s", got)
	}
	// No answer says nothing, until the sweep's end has one.
	h.agent.fail(context.DeadlineExceeded)
	_ = h.refused("db-1", h.key)
	h.as("ivy+db-1", eveKey, "ivy")
	h.accounts.TunnelOpened(h.host.ID)
	h.want("no answer", "make ivy", "end ivy")
	if got := rows(); got != "0 made, 1 asked" {
		t.Errorf("without an answer: %s", got)
	}
	h.agent.hold(func(context.Context, string) error { return nil })
	h.agent.fail(nil)
	h.accounts.TunnelOpened(h.host.ID)
	h.want("an answer", "end ivy")
	// It was made: it is ivy's now, and opens again for her.
	if got := rows(); got != "1 made, 0 asked" {
		t.Errorf("with an answer: %s", got)
	}
	if msg := h.refused("ivy+db-1", eveKey); !strings.Contains(msg, "you don't have the login") {
		t.Errorf("eve as ivy: %q", msg)
	}
	h.as("db-1", h.key, "ivy")
	h.want("back", "make ivy")

	// An account that failed after it was made is there.
	if _, err := h.st.DB().Exec(`DELETE FROM host_accounts`); err != nil {
		t.Fatal(err)
	}
	h.agent.failWith(tunnel.GuestResult{Made: true}, fmt.Errorf("%w: visudo\x1b failed", tunnel.ErrGuestFailed))
	if msg := h.refused("db-1", h.key); strings.Contains(msg, "visudo") {
		t.Errorf("ivy is told %q", msg)
	}
	if got := rows(); got != "1 made, 0 asked" {
		t.Errorf("a failure after it was made: %s", got)
	}
	login := vms.Login(h.admin.Username, h.admin.UID)
	if msg := h.refused(login+"+db-1", h.env.key(h.admin)); !strings.Contains(msg, "set its sudo: visudo") || strings.Contains(msg, "\x1b") {
		t.Errorf("an admin is told %q", msg)
	}

	// Her uid's account there has another name.
	if _, err := h.st.DB().Exec(`UPDATE host_accounts SET login = 'ivy2' WHERE user_id = ?`, h.ivy.ID); err != nil {
		t.Fatal(err)
	}
	h.agent.fail(nil)
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, "or yours there has another name") {
		t.Errorf("another name: %q", msg)
	}
}

// changingStore calls a function before it records an account.
type changingStore struct {
	GuestStore
	before func()
}

func (s changingStore) RecordGuest(ctx context.Context, g auth.Guest) error {
	if s.before != nil {
		s.before()
	}
	return s.GuestStore.RecordGuest(ctx, g)
}

// Access taken away while the account is made leaves it neither open nor
// with sudo, also when nobody tells of the change.
func TestAccessChangesDuringHostAccount(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, true)
	set := func(spec string) {
		t.Helper()
		if _, err := h.st.DB().Exec(`UPDATE host_profile_versions SET spec = ?`, spec); err != nil {
			t.Fatal(err)
		}
	}
	const with, without, none = `{"login_mode": "both", "sudo": true}`, `{"login_mode": "both"}`, `{"login_mode": "mapped"}`
	tgt := Target{Agent: pki.Identity{Kind: pki.KindHost, ID: h.host.ID}, Name: "db-1", Login: "ivy"}
	var before func()
	h.accounts.o.Store = changingStore{h.accounts.o.Store, func() { before() }}
	for _, tc := range []struct {
		when, to string
		during   bool
		ok       bool
		want     []string
	}{
		{"sudo before the agent is asked", without, false, true, []string{"make ivy"}},
		{"sudo as it is made", without, true, false, []string{"make ivy with sudo", "make ivy"}},
		{"the account before the agent is asked", none, false, false, []string{"end ivy"}},
		{"the account as it is made", none, true, false, []string{"make ivy with sudo", "end ivy"}},
	} {
		set(with)
		before = func() {
			if !tc.during {
				set(tc.to)
			}
		}
		h.agent.hold(func(_ context.Context, what string) error {
			if tc.during && strings.HasSuffix(what, "with sudo") {
				set(tc.to)
			}
			return nil
		})
		sudo, err := h.accounts.EnsureHost(h.ctx, h.ivy, tgt)
		if (err == nil) != tc.ok || sudo {
			t.Errorf("%s: %v, %v", tc.when, sudo, err)
		}
		h.want(tc.when, tc.want...)
		h.accounts.Check("")
		h.want(tc.when + ", again")
	}
	before = func() {}
	h.agent.hold(nil)

	// One revoked, and given back without sudo before it was ended, loses
	// its sudo, however long the agent takes.
	set(with)
	if _, err := h.accounts.EnsureHost(h.ctx, h.ivy, tgt); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.RevokeAccount(h.ctx, h.host.ID, h.ivy.ID); err != nil {
		t.Fatal(err)
	}
	set(without)
	h.agent.fail(tunnel.ErrNoTunnel)
	h.accounts.Check("")
	h.want("given back", "make ivy with sudo", "make ivy")
	if due, err := h.svc.Accounts(h.ctx, "", "", true); err != nil || len(due) != 1 {
		t.Errorf("due = %+v, %v", due, err)
	}
}

// A host without sudo gives none, which the audit and the user are told.
func TestHostWithoutSudo(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, true)
	h.agent.withoutSudo()
	c := h.mustDial("db-1", h.key)
	// The notice goes out beside the command, which has to be there still.
	tm := command(t, c, "hang")
	eventually(t, "the notice", func() bool { return strings.Contains(tm.err.String(), "sudo isn't installed there") })
	if d := h.connectDetails(); !strings.Contains(d[0], `"sudo":false`) {
		t.Errorf("details %q", d)
	}
	h.accounts.Wait()
	if list, err := h.svc.Accounts(h.ctx, "", "", false); err != nil || len(list) != 1 || list[0].Sudo {
		t.Errorf("accounts = %+v, %v", list, err)
	}
}

// An admin's own account is named wherever they are refused, also on a
// host that has no other logins.
func TestAdminsOwnAccountIsNamed(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, false)
	h.publish(`{"login_mode": "created"}`)
	ada := h.env.key(h.admin)
	for _, a := range []string{"db-1", "root+db-1"} {
		if msg := h.refused(a, ada); !strings.Contains(msg, "your own account there is "+vms.Login(h.admin.Username, h.admin.UID)) {
			t.Errorf("%s: %q", a, msg)
		}
	}
}

// stuckStore has the revoked accounts of its list, and any one account it
// is asked for.
type stuckStore struct {
	GuestStore
	list []auth.Guest
}

func (s stuckStore) Guests(_ context.Context, host, user string, _ bool) ([]auth.Guest, error) {
	if user != "" {
		return []auth.Guest{{VMID: host, UserID: user, Login: user, RevokedAt: time.Now()}}, nil
	}
	return s.list, nil
}

func (stuckStore) GuestAccess(context.Context, string, string) (GuestAccess, error) {
	return GuestAccess{}, nil
}
func (stuckStore) ForgetGuest(context.Context, string, string, bool) error { return nil }

// A host that hangs holds up its own accounts alone.
func TestHostsAreReconciledAtOnce(t *testing.T) {
	t.Parallel()
	s := stuckStore{}
	for _, a := range []string{"h1/u1", "h1/u2", "h2/u1", "h3/u1"} {
		host, user, _ := strings.Cut(a, "/")
		s.list = append(s.list, auth.Guest{VMID: host, UserID: user, Login: user, RevokedAt: time.Now()})
	}
	release, others := make(chan struct{}), make(chan string, 4)
	agent := &fakeGuestAgent{}
	agent.hold(func(_ context.Context, what string) error {
		if strings.HasSuffix(what, "on h1") {
			<-release
		}
		others <- what
		return nil
	})
	g := NewGuestAccounts(GuestOptions{Store: s, Agent: agent.do})
	g.Check("")
	got := []string{<-others, <-others}
	slices.Sort(got)
	if !slices.Equal(got, []string{"end u1 on h2", "end u1 on h3"}) {
		t.Errorf("while h1 hangs: %q", got)
	}
	eventually(t, "the hanging host", func() bool { return len(agent.asked()) == 3 })
	close(release)
	g.Wait()
	if len(agent.asked()) != 4 {
		t.Errorf("asked %q", agent.asked())
	}
}

// A sweep waits for no host, and none gets more than its time in one: what
// is left goes on in the next, and one account that always takes all of it
// doesn't keep the others waiting.
func TestSweepsWaitForNoHost(t *testing.T) {
	t.Parallel()
	due := func(names ...string) (out []auth.Guest) {
		for _, a := range names {
			host, user, _ := strings.Cut(a, "/")
			out = append(out, auth.Guest{VMID: host, UserID: user, Login: user, RevokedAt: time.Now()})
		}
		return out
	}
	agent, release := &fakeGuestAgent{}, make(chan struct{})
	agent.hold(func(ctx context.Context, what string) error {
		if what != "end u1 on h1" {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return nil
		}
	})
	g := NewGuestAccounts(GuestOptions{Store: stuckStore{}, Agent: agent.do, Timeout: time.Hour})
	g.sweep(due("h1/u1", "h1/u2"))
	// A sweep works in the background, so h2 could be asked before h1.
	eventually(t, "the hanging host", func() bool { return slices.Contains(agent.asked(), "end u1 on h1") })
	g.sweep(due("h1/u1", "h1/u2", "h2/u1"))
	eventually(t, "the other host", func() bool { return slices.Contains(agent.asked(), "end u1 on h2") })
	if got := agent.asked(); len(got) != 2 {
		t.Errorf("asked %q", got)
	}
	close(release)
	g.Wait()

	hang := &fakeGuestAgent{}
	hang.hold(func(ctx context.Context, what string) error {
		if what == "end u2 on h1" {
			<-ctx.Done()
		}
		return ctx.Err()
	})
	g = NewGuestAccounts(GuestOptions{Store: stuckStore{}, Agent: hang.do, Timeout: 500 * time.Millisecond})
	for _, left := range [][]string{{"h1/u3", "h1/u2", "h1/u1"}, {"h1/u2", "h1/u3"}, {"h1/u2", "h1/u3"}} {
		g.sweep(due(left...))
		g.Wait()
	}
	if want := []string{"end u1 on h1", "end u2 on h1", "end u2 on h1", "end u3 on h1", "end u2 on h1"}; !slices.Equal(hang.asked(), want) {
		t.Errorf("asked %q, want %q", hang.asked(), want)
	}
}
