package gateway

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// grant gives ivy a grant for the login on db-1, for that long.
func (h *hostEnv) grant(id, login string, sudo bool, lasts time.Duration) {
	h.t.Helper()
	now := h.clock.Now().UTC()
	if _, err := h.st.DB().Exec(`INSERT INTO access_grants (id, user_id, login, sudo, source, starts_at, expires_at) VALUES (?, ?, ?, ?, 'jit', ?, ?)`,
		id, h.ivy.ID, login, sudo, now, now.Add(lasts)); err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.st.DB().Exec(`INSERT INTO access_grant_hosts (grant_id, host_id) VALUES (?, ?)`, id, h.host.ID); err != nil {
		h.t.Fatal(err)
	}
	h.gw.HostChanged(h.host.ID)
	h.accounts.Check(h.host.ID)
	h.accounts.Wait()
}

// mayAskForSudo lets ivy ask for her own account with sudo.
func (h *hostEnv) mayAskForSudo(p permissions.Permissions) {
	h.t.Helper()
	p.RequestAccess = []permissions.HostLogin{{Labels: permissions.Labels{"env": "prod"}, Logins: []string{"@self"}, Sudo: true}}
	h.allow(p)
	h.accounts.Wait()
}

// dependsOnSudo checks that ivy's open connections have sudo by the grant:
// one that gives nothing would leave nothing to end.
func (h *hostEnv) dependsOnSudo(grant string) {
	h.t.Helper()
	conns := h.gw.userConns(h.ivy.ID, "")
	if len(conns) == 0 {
		h.t.Fatal("no open connection")
	}
	for _, c := range conns {
		if r, ok := c.hostOf(); !ok || !r.sudo || r.grant.sudo != grant {
			h.t.Fatalf("a connection has sudo %v by grant %q, want %q", r.sudo, r.grant.sudo, grant)
		}
	}
}

// newWhoami runs whoami in a new session, and reports whether it could.
func newWhoami(c *ssh.Client) bool {
	s, err := c.NewSession()
	if err != nil {
		return false
	}
	defer func() { _ = s.Close() }()
	return s.Run("whoami") == nil
}

// TestGrantEnds checks that a grant lets its user in, and that the
// sessions are warned and end with it.
func TestGrantEnds(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.publish(`{"standing_access": false}`)
	if msg := h.refused("deploy+db-1", h.key); !strings.Contains(msg, "allows no standing access") {
		t.Fatalf("without a grant: %q", msg)
	}
	h.grant("g1", "deploy", false, time.Hour)
	if msg := h.refused("root+db-1", h.key); !strings.Contains(msg, `you don't have the login "root"`) {
		t.Errorf("another login: %q", msg)
	}
	c := h.mustDial("db-1", h.key)
	tm := command(t, c, "hang")
	if d := h.connectDetails(); !strings.Contains(d[len(d)-1], `"grant_id":"g1"`) {
		t.Errorf("details %q", d)
	}
	h.clock.Advance(55 * time.Minute)
	tm.expect(`your grant for "deploy" on host "db-1" ends in 5m, and this connection closes then`)
	// A second one for longer puts the end off.
	h.grant("g2", "deploy", false, time.Hour)
	h.clock.Advance(55 * time.Minute)
	tm.expect("ends in 5m")
	h.clock.Advance(4 * time.Minute)
	tm.expect("ends in 1m")
	h.clock.Advance(time.Minute)
	tm.expect(`your grant for "deploy" on host "db-1" ended, so this connection closed`)
	waitClosed(t, c)
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, "allows no standing access") {
		t.Errorf("after it: %q", msg)
	}
}

// TestGrantRevoked checks that ending a grant early closes its
// connections, whatever the profile says of its expiry.
func TestGrantRevoked(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.publish(`{"standing_access": false, "grant_expiry": "continue"}`)
	h.grant("g1", "deploy", false, time.Hour)
	c := h.mustDial("db-1", h.key)
	tm := command(t, c, "hang")
	h.caller.UserID, h.caller.Admin = h.ivy.ID, false
	if _, err := h.svc.RevokeGrant(h.ctx, h.caller, "g1"); err != nil {
		t.Fatal(err)
	}
	tm.expect(`you no longer have the login "deploy" on host "db-1", so this connection closed`)
	waitClosed(t, c)
}

// TestGrantContinues checks what goes on after a grant ended where the
// profile says so: what is open, without sudo, until it closes.
func TestGrantContinues(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, false)
	h.publish(`{"standing_access": false, "login_mode": "both", "sudo": true, "grant_expiry": "continue"}`)
	h.grant("g1", "@self", false, time.Hour)
	h.want("before")
	c := h.mustDial("ivy+db-1", h.key)
	tm := command(t, c, "hang")
	idle := h.mustDial("ivy+db-1", h.key)
	if !newWhoami(idle) {
		t.Error("a second connection opens nothing")
	}
	h.want("connecting", "make ivy", "make ivy")
	h.clock.Advance(59 * time.Minute)
	tm.expect("nothing new can be opened on this connection then")
	h.clock.Advance(time.Minute)
	tm.expect("what is open goes on, but nothing new can be opened")
	// One with nothing open on it would only keep the account.
	waitClosed(t, idle)
	if err := h.svc.EndGrants(h.ctx); err != nil {
		t.Fatal(err)
	}
	h.want("after its end")
	if newWhoami(c) {
		t.Error("a new session was opened after the grant ended")
	}
	if msg := h.refused("ivy+db-1", h.key); !strings.Contains(msg, "allows no standing access") {
		t.Errorf("connecting again: %q", msg)
	}
	// The host is checked again, and nothing changes or is said twice.
	h.gw.HostChanged("")
	if n := strings.Count(h.logs.String(), "goes on after its grant ended"); n != 1 {
		t.Errorf("logged %d times", n)
	}
	// The connection ends with its last session, though its client keeps it
	// open, and the account with it.
	_ = tm.s.Close()
	waitClosed(t, c)
	eventually(t, "the connection's end", func() bool { return len(h.gw.GrantsInUse(h.ivy.ID, h.host.ID)) == 0 })
	eventually(t, "the account's end", func() bool {
		h.agent.mu.Lock()
		defer h.agent.mu.Unlock()
		return len(h.agent.reqs) > 0
	})
	h.want("closed", "end ivy")
}

// TestOldGrantKeepsNothingOpen checks that only the grant a connection was
// let in with lets it go on.
func TestOldGrantKeepsNothingOpen(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.publish(`{"grant_expiry": "continue"}`)
	h.grant("g1", "deploy", false, time.Hour)
	h.clock.Advance(2 * time.Hour)
	c := h.mustDial("db-1", h.key)
	tm := command(t, c, "hang")
	h.allow(prodLogins("ubuntu"))
	tm.expect(`you no longer have the login "deploy"`)
	waitClosed(t, c)
}

// TestSudoGrantEnds checks a grant for sudo beside a standing account.
func TestSudoGrantEnds(t *testing.T) {
	t.Parallel()
	for expiry, want := range map[string]string{
		"end": `your grant for sudo on host "db-1" ended, so this connection closed`,
		// A root shell would go on without an end.
		"continue": `your grant for sudo on host "db-1" ended, so this connection closed`,
	} {
		t.Run(expiry, func(t *testing.T) {
			t.Parallel()
			h := newAccountEnv(t, false)
			h.publish(`{"login_mode": "both", "sudo": true, "grant_expiry": "` + expiry + `"}`)
			h.mayAskForSudo(ownLogins(false, "@self"))
			h.grant("g1", "@self", true, time.Hour)
			c := h.mustDial("db-1", h.key)
			tm := command(t, c, "hang")
			h.clock.Advance(59 * time.Minute)
			tm.expect(`your grant for sudo on host "db-1" ends in 1m, and this connection closes then`)
			h.clock.Advance(time.Minute)
			tm.expect(want)
			waitClosed(t, c)
			if got := newWhoami(h.mustDial("db-1", h.key)); !got {
				t.Error("the standing account no longer works")
			}
		})
	}
}

// TestSudoReachesOpenConnections checks that a connection opened before its
// account got sudo ends with that too: sudo is the account's, not the
// connection's.
func TestSudoReachesOpenConnections(t *testing.T) {
	t.Parallel()
	const over = `sudo on host "db-1"`
	for name, tc := range map[string]struct {
		give func(h *hostEnv)
		lose func(h *hostEnv, tm *term)
	}{
		"a grant that ends": {func(h *hostEnv) {
			h.mayAskForSudo(ownLogins(false, "@self"))
			h.grant("g1", "@self", true, time.Hour)
		}, func(h *hostEnv, tm *term) {
			h.clock.Advance(59 * time.Minute)
			tm.expect("your grant for sudo on host \"db-1\" ends in 1m")
			h.clock.Advance(time.Minute)
		}},
		"a grant that is revoked": {func(h *hostEnv) {
			h.mayAskForSudo(ownLogins(false, "@self"))
			h.grant("g1", "@self", true, time.Hour)
		}, func(h *hostEnv, _ *term) {
			h.caller.UserID, h.caller.Admin = h.ivy.ID, false
			if _, err := h.svc.RevokeGrant(h.ctx, h.caller, "g1"); err != nil {
				h.t.Fatal(err)
			}
		}},
		"a permission set": {func(h *hostEnv) { h.allow(ownLogins(true, "@self")) }, func(h *hostEnv, _ *term) { h.allow(ownLogins(false, "@self")) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newAccountEnv(t, false)
			h.publish(`{"login_mode": "both", "sudo": true, "grant_expiry": "continue"}`)
			c := h.mustDial("db-1", h.key)
			tm := command(t, c, "hang")
			tc.give(h)
			second := h.mustDial("db-1", h.key)
			if !newWhoami(second) {
				t.Error("a second connection opens nothing")
			}
			tc.lose(h, tm)
			tm.expect(over)
			waitClosed(t, c)
			waitClosed(t, second)
		})
	}
}

// TestBreakGlassIsRecorded checks that whatever depends on a break-glass
// grant is recorded in full: a login it gives, and the sessions of the
// user's own account once it gives that sudo, also those open before. Under
// the policy output_input those have to go too: the input of one without a
// terminal isn't recorded.
func TestBreakGlassIsRecorded(t *testing.T) {
	t.Parallel()
	for _, policy := range []string{"off", "output", "output_input"} {
		t.Run(policy, func(t *testing.T) {
			t.Parallel()
			breakGlassUnder(t, policy)
		})
	}
}

func breakGlassUnder(t *testing.T, policy string) {
	h := newAccountEnv(t, false)
	h.publish(`{"login_mode": "both", "sudo": true, "breakglass": true, "recording": "` + policy + `"}`)
	p := ownLogins(false, "@self", "deploy")
	p.BreakGlass, p.PortForwarding = true, true
	p.RequestAccess = []permissions.HostLogin{{Labels: permissions.Labels{"env": "prod"}, Logins: []string{"@self", "root"}, Sudo: true}}
	h.allow(p)
	h.accounts.Wait()
	own, other := h.mustDial("ivy+db-1", h.key), h.mustDial("deploy+db-1", h.key)
	tm := command(t, own, "hang")
	_ = command(t, other, "hang")
	h.noted(policy, policy)
	glass := func(login string, sudo bool) {
		t.Helper()
		if _, err := h.svc.BreakGlass(h.ctx, hosts.Caller{UserID: h.ivy.ID}, hosts.NewRequest{Host: "db-1", Login: login, Sudo: sudo,
			Duration: time.Hour, Reason: "the disk is full"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	glass("root", false)
	root := h.mustDial("root+db-1", h.key)
	_ = command(t, root, "hang")
	h.noted(policy, policy, PolicyEverything)
	// One with only a forward open can't go on either.
	fwd := h.mustDial("ivy+db-1", h.key)
	h.forwardOpen(fwd)
	glass("@self", true)
	waitClosed(t, fwd)
	tm.expect(`more of the sessions on host "db-1" is recorded now, so this connection closed`)
	waitClosed(t, own)
	h.noted(policy, PolicyEverything)
	again := h.mustDial("ivy+db-1", h.key)
	_ = command(t, again, "hang")
	h.noted(policy, PolicyEverything, PolicyEverything)
	if !newWhoami(other) {
		t.Error("a login that standing access gives was closed")
	}
	// Forwards from after it stay.
	h.forwardOpen(again)
	h.gw.HostChanged(h.host.ID)
	for _, c := range h.gw.userConns(h.ivy.ID, "") {
		h.gw.checkHost(h.ctx, c, h.ivy.ID)
	}
	if !newWhoami(again) {
		t.Error("a forward opened since closed the connection")
	}
}

// forwardOpen opens a forward on c, for as long as the test runs.
func (h *hostEnv) forwardOpen(c *ssh.Client) {
	h.t.Helper()
	fwd, err := c.Dial("tcp", "127.0.0.1:80")
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = fwd.Close() })
}

// TestSudoGrantWithoutSudo checks that a connection isn't taken to have
// sudo once the agent said that the host has none, unless its account had
// it before.
func TestSudoGrantWithoutSudo(t *testing.T) {
	t.Parallel()
	for name, had := range map[string]bool{"never had it": false, "had it before": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newAccountEnv(t, false)
			h.publish(`{"login_mode": "both", "sudo": true, "grant_expiry": "continue"}`)
			first := h.mustDial("db-1", h.key)
			tm := command(t, first, "hang")
			h.mayAskForSudo(ownLogins(false, "@self"))
			h.grant("g1", "@self", true, time.Hour)
			h.dependsOnSudo("g1")
			if had && !newWhoami(h.mustDial("db-1", h.key)) {
				t.Fatal("a connection with sudo opens nothing")
			}
			h.agent.withoutSudo()
			if !newWhoami(h.mustDial("db-1", h.key)) {
				t.Fatal("a connection without sudo opens nothing")
			}
			if had {
				h.clock.Advance(time.Hour)
				tm.expect(`your grant for sudo on host "db-1" ended`)
				waitClosed(t, first)
				return
			}
			// Nor does a later check bring it back.
			h.gw.HostChanged(h.host.ID)
			for _, c := range h.gw.userConns(h.ivy.ID, "") {
				h.gw.checkHost(h.ctx, c, h.ivy.ID)
				if r, ok := c.hostOf(); !ok || r.sudo || r.grant.sudo != "" || len(r.grant.timers) > 0 {
					t.Errorf("a connection counts as having sudo: %+v", r.grant)
				}
			}
			h.clock.Advance(time.Hour)
			if !newWhoami(first) {
				t.Error("the first connection ended with a sudo it never had")
			}
		})
	}
}

// TestLateGrantWarning checks that a warning that comes only after the
// grant ended closes the connection, as the check at the end would.
func TestLateGrantWarning(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, false)
	first := h.mustDial("db-1", h.key)
	tm := command(t, first, "hang")
	h.mayAskForSudo(ownLogins(false, "@self"))
	h.grant("g1", "@self", true, time.Hour)
	h.dependsOnSudo("g1")
	if !newWhoami(h.mustDial("db-1", h.key)) {
		t.Fatal("a connection with sudo opens nothing")
	}
	conns := h.gw.userConns(h.ivy.ID, "")
	var ends time.Time
	for _, c := range conns {
		c.mu.Lock()
		ends = c.reg.grant.ends
		for _, tm := range c.reg.grant.timers {
			tm.Stop()
		}
		c.mu.Unlock()
	}
	h.clock.Advance(time.Hour)
	for _, c := range conns {
		go h.gw.warnGrant(c, h.ivy.ID, ends, time.Minute)
	}
	tm.expect(`your grant for sudo on host "db-1" ended`)
	waitClosed(t, first)
}

// TestSudoAfterAnError checks that an account counts as having sudo when
// its agent failed, as it may have given it.
func TestSudoAfterAnError(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, false)
	first := h.mustDial("db-1", h.key)
	if !newWhoami(first) {
		t.Fatal("the first connection opens nothing")
	}
	conns := h.gw.userConns(h.ivy.ID, "")
	if len(conns) != 1 {
		t.Fatalf("%d connections", len(conns))
	}
	h.mayAskForSudo(ownLogins(false, "@self"))
	h.grant("g1", "@self", true, time.Hour)
	h.dependsOnSudo("g1")
	h.gw.sudoAnswered(h.ivy.ID, h.host.ID, false, nil)
	if r, _ := conns[0].hostOf(); r.sudo {
		t.Error("sudo on a host without it")
	}
	h.gw.sudoAnswered(h.ivy.ID, h.host.ID, false, errors.New("the answer was lost"))
	if r, _ := conns[0].hostOf(); !r.sudo || r.hadSudo {
		t.Errorf("after an error: sudo %v, had it %v", r.sudo, r.hadSudo)
	}
	h.clock.Advance(time.Hour)
	waitClosed(t, first)
}

// TestLapsedThenSudo checks that a connection that went on after its grant
// ended, and that a grant with sudo reaches, ends with that one.
func TestLapsedThenSudo(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, false)
	h.publish(`{"standing_access": false, "login_mode": "both", "sudo": true, "grant_expiry": "continue"}`)
	h.grant("g1", "@self", false, time.Hour)
	c := h.mustDial("ivy+db-1", h.key)
	tm := command(t, c, "hang")
	h.clock.Advance(time.Hour)
	tm.expect("nothing new can be opened")
	h.mayAskForSudo(ownLogins(false, "@self"))
	h.grant("g2", "@self", true, time.Hour)
	if !newWhoami(c) {
		t.Error("nothing new can be opened with a new grant")
	}
	if got := h.detailsOf("gateway.grant"); len(got) != 1 || !strings.Contains(got[0], `"grant_id":"g2"`) || strings.Contains(got[0], "sudo_grant_id") {
		t.Errorf("audited %q", got)
	}
	h.clock.Advance(59 * time.Minute)
	tm.expect("ends in 1m, and this connection closes then")
	h.clock.Advance(time.Minute)
	tm.expect(`your grant for sudo on host "db-1" ended, so this connection closed`)
	waitClosed(t, c)
}

// TestTwoGrants checks what is said and audited where one grant gives the
// login and a shorter one sudo, and that a warning goes by the profile as
// it is then.
func TestTwoGrants(t *testing.T) {
	t.Parallel()
	h := newAccountEnv(t, false)
	h.publish(`{"standing_access": false, "login_mode": "both", "sudo": true, "grant_expiry": "continue"}`)
	h.grant("g1", "@self", false, 2*time.Hour)
	c := h.mustDial("ivy+db-1", h.key)
	tm := command(t, c, "hang")
	h.mayAskForSudo(ownLogins(false, "@self"))
	h.grant("g2", "@self", true, time.Hour)
	if got := h.detailsOf("gateway.grant"); len(got) != 1 || !strings.Contains(got[0], `"grant_id":"g1"`) || !strings.Contains(got[0], `"sudo_grant_id":"g2"`) {
		t.Errorf("audited %q", got)
	}
	if !newWhoami(h.mustDial("ivy+db-1", h.key)) {
		t.Error("a second connection opens nothing")
	}
	if d := h.connectDetails(); !strings.Contains(d[len(d)-1], `"sudo_grant_id":"g2"`) {
		t.Errorf("details %q", d)
	}
	h.clock.Advance(55 * time.Minute)
	tm.expect(`your grant for sudo on host "db-1" ends in 5m, and this connection closes then`)
	h.clock.Advance(5 * time.Minute)
	waitClosed(t, c)

	c = h.mustDial("ivy+db-1", h.key)
	tm = command(t, c, "hang")
	h.publish(`{"standing_access": false, "login_mode": "both", "grant_expiry": "end"}`)
	h.clock.Advance(55 * time.Minute)
	tm.expect(`your grant for "ivy" on host "db-1" ends in 5m, and this connection closes then`)
}

// TestGrantLapsedForwards checks that nothing but what is open goes on
// once the grant ended: no new forward in either direction, and no new
// ProxyJump.
func TestGrantLapsedForwards(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.publish(`{"standing_access": false, "grant_expiry": "continue"}`)
	p := prodLogins("deploy")
	p.PortForwarding = true
	h.allow(p)
	const web = "127.0.0.1:80"
	h.grant("g1", "deploy", false, time.Hour)
	c := h.mustDial("db-1", h.key)
	tm := command(t, c, "hang")
	fwd, err := c.Dial("tcp", web)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fwd.Close() }()
	h.clock.Advance(time.Hour)
	tm.expect("nothing new can be opened")
	for _, addr := range []string{web, "deploy+db-1:22"} {
		if nc, err := c.Dial("tcp", addr); err == nil || !strings.Contains(err.Error(), "your grant for this host has ended") {
			t.Errorf("a new forward to %s: %v, %v", addr, nc, err)
		}
	}
	if ln, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Errorf("a new remote forward at %s", ln.Addr())
	}
	echo(t, fwd, "still open")
	// The forward alone keeps the connection open.
	_ = tm.s.Close()
	echo(t, fwd, "on its own")
	_ = fwd.Close()
	waitClosed(t, c)
}

// TestGrantEndsMosh checks that a mosh session ends with its grant too.
func TestGrantEndsMosh(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(&MoshOpen{Term: "xterm", Cols: 80, Rows: 24})
	h := newHostEnv(t, func(c *envConfig) { c.mosh, c.tap = m, newFakeTap() })
	h.publish(`{"standing_access": false}`)
	h.grant("g1", "deploy", false, time.Hour)
	_, _, _ = run(t, h.mustDial("db-1", h.key), "mosh-server new")
	select {
	case s := <-m.sessions:
		out := make(chan string, 1)
		go func() {
			b, _ := io.ReadAll(s)
			out <- string(b)
		}()
		h.clock.Advance(time.Hour)
		select {
		case got := <-out:
			if !strings.Contains(got, `your grant for "deploy" on host "db-1" ended`) {
				t.Errorf("the session was told %q", got)
			}
		case <-time.After(10 * time.Second):
			t.Error("the mosh session went on")
		}
	case err := <-m.openErrs:
		t.Fatal(err)
	}
}
