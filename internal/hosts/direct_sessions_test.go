package hosts

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// lease is the only lease the agent was last given.
func (e *directEnv) lease() tunnel.DirectLogin {
	e.t.Helper()
	ls := e.given()
	if len(ls) != 1 {
		e.t.Fatalf("the agent has %+v", ls)
	}
	return ls[0]
}

// session opens one that logged in with the lease.
func (e *directEnv) session(id, lease string) {
	e.t.Helper()
	e.exec(`INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, kind, path, started_at, direct_lease)
		VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM sessions), 'host', 'h1', 'web1', 'u2', 'ssh', 'direct', ?, ?)`, id, e.clock.Now(), lease)
}

func (e *directEnv) plan() tunnel.DirectSet {
	e.t.Helper()
	d, _, _, err := e.svc.DirectPlan(e.t.Context(), "h1")
	if err != nil {
		e.t.Fatal(err)
	}
	return d
}

// ownSudo gives bob an account of his own with sudo, or without.
func (e *directEnv) ownSudo(sudo bool) {
	p := e.bob
	p.Perms = grants("env", "prod", permissions.Self)
	p.Perms.HostLogins[0].Sudo = sudo
	e.madeBy(p, true, nil)
}

// profiled gives the host another profile.
func (e *directEnv) profiled(name, spec string) {
	e.t.Helper()
	e.exec(`UPDATE hosts SET profile_id = ?`, e.profile(name, spec).ID)
}

// TestDirectSessionsEnd checks which changes end the sessions of a lease that
// expired: those that take away its access or what it came with.
func TestDirectSessionsEnd(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		login  string
		before func(e *directEnv)
		change func(e *directEnv)
		reason string // "" when they go on
	}{
		"nothing": {"deploy", nil, nil, ""},
		"the login": {"deploy", nil, func(e *directEnv) {
			p := e.bob
			p.Perms = grants("env", "prod", "ops")
			e.madeBy(p, true, nil)
		}, "not a login"},
		"sudo":           {"bob", func(e *directEnv) { e.ownSudo(true) }, func(e *directEnv) { e.ownSudo(false) }, "no longer has sudo"},
		"no sudo before": {"bob", func(e *directEnv) { e.ownSudo(false) }, func(e *directEnv) { e.ownSudo(true) }, ""},
		"forwarding": {"deploy", func(e *directEnv) {
			p := e.bob
			p.Perms.AgentForwarding = true
			e.madeBy(p, true, nil)
		}, func(e *directEnv) { e.madeBy(e.bob, true, nil) }, "forward their SSH agent"},
		"gateway_only": {"deploy", nil, func(e *directEnv) { e.profiled("closed", `{"enforcement":"gateway_only"}`) }, "gateway_only"},
		"the grant":    {"root", func(e *directEnv) { e.addGrant(Grant{Login: "root", ExpiresAt: start.Add(20 * time.Minute)}, "h1") }, nil, "not a login"},
		"the grant, with continue": {"root", func(e *directEnv) {
			e.profiled("on", `{"enforcement":"direct_allowed","login_mode":"both","sudo":true,"grant_expiry":"continue"}`)
			e.addGrant(Grant{Login: "root", ExpiresAt: start.Add(20 * time.Minute)}, "h1")
		}, nil, ""},
		"the key after it": {"root", func(e *directEnv) {
			e.profiled("on", `{"enforcement":"direct_allowed","login_mode":"both","sudo":true,"grant_expiry":"continue"}`)
			e.addGrant(Grant{Login: "root", ExpiresAt: start.Add(20 * time.Minute)}, "h1")
		}, func(e *directEnv) { e.exec(`DELETE FROM ssh_keys`) }, "not a login"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newDirectEnv(t)
			if tc.before != nil {
				tc.before(e)
			}
			e.must(tc.login)
			lease := e.lease().Lease
			e.session("s1", lease)
			e.clock.Advance(2 * time.Hour)
			if tc.change != nil {
				tc.change(e)
			}
			e.end()
			if d := e.plan(); len(d.Logins) != 0 || slices.Contains(d.Ended, lease) != (tc.reason != "") {
				t.Errorf("plan = %+v", d)
			}
			var details string
			_ = e.st.DB().QueryRow(`SELECT details FROM audit_events WHERE action = 'host.direct.end'`).Scan(&details)
			if (details != "") != (tc.reason != "") || !strings.Contains(details, tc.reason) {
				t.Errorf("audited %q", details)
			}
		})
	}
}

// TestDirectEndedKept: the agent is told of an ended lease for a while, and
// for as long as it has an open session.
func TestDirectEndedKept(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	e.must("deploy")
	lease := e.lease().Lease
	e.exec(`DELETE FROM ssh_keys`)
	e.end()
	if d := e.plan(); !slices.Equal(d.Ended, []string{lease}) || d.Revision != 2 {
		t.Errorf("just ended = %+v", d)
	}
	e.clock.Advance(directEndedFor + time.Second)
	if d := e.plan(); len(d.Ended) != 0 {
		t.Errorf("after a while = %+v", d)
	}
	// Its agent tells of a session from before.
	e.session("s1", lease)
	if err := e.svc.DirectOpened(t.Context(), "h1", lease); err != nil {
		t.Fatal(err)
	}
	if d := e.plan(); !slices.Equal(d.Ended, []string{lease}) || d.Revision != 3 {
		t.Errorf("with a session = %+v", d)
	}
	// Another host's agent changes nothing here.
	if err := e.svc.DirectOpened(t.Context(), "h2", lease); err != nil || e.plan().Revision != 3 {
		t.Errorf("another host: %v, revision %d", err, e.plan().Revision)
	}
	e.clock.Advance(directKept)
	e.end()
	if d := e.plan(); !slices.Equal(d.Ended, []string{lease}) {
		t.Errorf("much later = %+v", d)
	}
	e.exec(`UPDATE sessions SET ended_at = ?`, e.clock.Now())
	e.end()
	if d := e.plan(); len(d.Ended) != 0 {
		t.Errorf("after the session = %+v", d)
	}
	if _, err := e.svc.DirectSession(t.Context(), "h1", lease); !errors.Is(err, ErrNotFound) {
		t.Errorf("the lease is still there: %v", err)
	}
	e.failOn("UPDATE", "hosts")
	e.exec(`INSERT INTO host_direct_leases (id, host_id, user_id, login, fingerprint, created_at, expires_at, ended_at) VALUES ('l', 'h1', 'u2', 'x', 'f', ?1, ?1, ?1)`, start)
	if err := e.svc.DirectOpened(t.Context(), "h1", "l"); !isBoom(err) {
		t.Errorf("err = %v", err)
	}
}

// TestDirectRecording: the agent is told how a lease's sessions are recorded,
// again when that changes.
func TestDirectRecording(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	e.profiled("quiet", `{"enforcement":"direct_allowed","login_mode":"both","recording":"output"}`)
	e.must("deploy")
	l := e.lease()
	if l.Recording != "output" {
		t.Errorf("recorded with %q", l.Recording)
	}
	e.profiled("all", `{"enforcement":"direct_allowed","login_mode":"both","recording":"output_input"}`)
	e.end()
	d := e.plan()
	if len(d.Logins) != 1 || d.Logins[0].Lease != l.Lease || d.Logins[0].Recording != "output_input" || d.Revision != 2 || len(d.Ended) != 0 {
		t.Errorf("after the change = %+v", d)
	}
	if slices.Contains(e.actions(), "host.direct.end") {
		t.Errorf("audited %q", e.actions())
	}
	e.profiled("quiet2", `{"enforcement":"direct_allowed","login_mode":"both","recording":"output"}`)
	e.failOn("UPDATE", "host_direct_leases")
	if err := e.svc.EndDirect(t.Context()); !isBoom(err) {
		t.Errorf("err = %v", err)
	}
}

func TestDirectSession(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	e.must("deploy")
	lease := e.lease().Lease
	want := DirectSession{HostName: "web1", UserID: "u2", Username: "bob", Login: "deploy", Since: start}
	for _, when := range []string{"while it lasts", "after it ended"} {
		d, err := e.svc.DirectSession(t.Context(), "h1", lease)
		d.Recording, d.Retention, d.Since = "", want.Retention, d.Since.UTC()
		if err != nil || d != want {
			t.Errorf("%s = %+v, %v", when, d, err)
		}
		e.exec(`DELETE FROM ssh_keys`)
		e.end()
	}
	e.agentHost("h2", "web2", e.profile("other", directSpec).ID, nil)
	for _, at := range [][2]string{{"h2", lease}, {"h1", "nope"}, {"nope", lease}} {
		if _, err := e.svc.DirectSession(t.Context(), at[0], at[1]); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q = %v", at, err)
		}
	}
	e.exec(`UPDATE hosts SET state = 'deregistered', deregistered_at = ? WHERE id = 'h1'`, start)
	if _, err := e.svc.DirectSession(t.Context(), "h1", lease); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deregistered host = %v", err)
	}
	e.exec(`UPDATE hosts SET state = 'active', deregistered_at = NULL WHERE id = 'h1'`)
	e.exec(`ALTER TABLE host_direct_leases RENAME TO f`)
	if _, err := e.svc.DirectSession(t.Context(), "h1", lease); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("without the table = %v", err)
	}
}
