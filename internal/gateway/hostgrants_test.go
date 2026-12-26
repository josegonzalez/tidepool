package gateway

import (
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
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
	h.grant("g1", "@self", true, time.Hour)
	h.want("before")
	c := h.mustDial("ivy+db-1", h.key)
	tm := command(t, c, "hang")
	h.want("connecting", "make ivy with sudo")
	h.clock.Advance(59 * time.Minute)
	tm.expect("nothing new can be opened on this connection then")
	h.clock.Advance(time.Minute)
	tm.expect("what is open goes on, but nothing new can be opened, and sudo is gone")
	if err := h.svc.EndGrants(h.ctx); err != nil {
		t.Fatal(err)
	}
	h.want("after its end", "make ivy")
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
	// Its account ends with the last session.
	_ = c.Close()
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
		"end":      `you no longer have sudo on host "db-1", so this connection closed`,
		"continue": `your grant for sudo on host "db-1" ended`,
	} {
		t.Run(expiry, func(t *testing.T) {
			t.Parallel()
			h := newAccountEnv(t, false)
			h.publish(`{"login_mode": "both", "sudo": true, "grant_expiry": "` + expiry + `"}`)
			h.grant("g1", "@self", true, time.Hour)
			c := h.mustDial("db-1", h.key)
			tm := command(t, c, "hang")
			h.clock.Advance(59 * time.Minute)
			tm.expect(`your grant for sudo on host "db-1" ends in 1m`)
			h.clock.Advance(time.Minute)
			tm.expect(want)
			if expiry == "end" {
				waitClosed(t, c)
			} else if !newWhoami(c) {
				t.Error("the standing account opens nothing new")
			}
		})
	}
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
