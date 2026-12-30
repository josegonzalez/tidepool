package hosts

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
)

func agentPolicyOK(e *env, id string) (bool, error) {
	_, _, ok, err := e.svc.AgentPolicy(e.t.Context(), id)
	return ok, err
}

func (e *env) sql(q string, args ...any) {
	e.t.Helper()
	if _, err := e.st.DB().Exec(q, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) enforcement(id string) Enforcement {
	e.t.Helper()
	h, err := e.svc.Host(e.t.Context(), admin, id)
	if err != nil {
		e.t.Fatal(err)
	}
	es, err := e.svc.Enforcements(e.t.Context(), []Host{h})
	if err != nil {
		e.t.Fatal(err)
	}
	return es[0]
}

// TestEnforcement: the agent is told to close the host's own ways in only
// while the gateway can get in, and to open them only when the profile
// says so; anything else changes nothing.
func TestEnforcement(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web := e.profile("web", `{}`)
	e.agentHost("h1", "web1", web.ID, nil)
	var told []string
	e.svc.OnPolicy(func(id string) { told = append(told, id) })
	step := func(what, policy, problem string, inForce bool) {
		t.Helper()
		got, keys, ok, err := e.svc.AgentPolicy(ctx, "h1")
		if err != nil || !ok || got != policy || keys == nil {
			t.Errorf("%s: the agent's policy = %q, %q, %v, %v, want %q", what, got, keys, ok, err, policy)
		}
		if en := e.enforcement("h1"); en.Problem != problem || en.InForce != inForce {
			t.Errorf("%s: %+v, want %q, %v", what, en, problem, inForce)
		}
	}
	trust := func(problem, match string) {
		t.Helper()
		if err := e.svc.TrustReported(ctx, "h1", problem, match, ""); err != nil {
			t.Fatal(err)
		}
	}
	report := func(on bool, problem string) {
		t.Helper()
		if err := e.svc.EnforcementReported(ctx, "h1", on, on, problem); err != nil {
			t.Fatal(err)
		}
	}
	trust("", "")
	step("unconfirmed", "", ProblemUnconfirmed, false)
	if _, err := e.svc.ConfirmEnforcement(ctx, admin, "h1", hostkeys.Confirm{}); err != nil {
		t.Fatal(err)
	}
	step("no pinned key", "", ProblemHostKey, false)
	e.sql(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint, source, state, seen_at)
		VALUES ('p', 'host', 'h1', 'ssh-ed25519', 'ssh-ed25519 AAAA', 'SHA256:x', 'agent', 'pending', ?)`, e.clock.Now())
	step("a pending key", "", ProblemHostKey, false)
	e.sql(`UPDATE host_keys SET state = 'pinned'`)
	step("ready", EnforceGatewayOnly, ProblemWaiting, false)
	e.sql(`UPDATE host_profile_versions SET spec = '{"standing_access": false}'`)
	step("only grants let anyone in", EnforceGatewayOnly, ProblemWaiting, false)
	e.sql(`UPDATE host_profile_versions SET spec = '{}'`)
	trust("no sshd", "")
	step("no trust", "", ProblemTrust, false)
	trust("", "/etc/corp.pub")
	step("a Match block", "", ProblemMatch, false)
	trust("", "")
	report(false, "read-only")
	step("a failure", EnforceGatewayOnly, ProblemFailed, false)
	if en := e.enforcement("h1"); en.Error != "read-only" || en.ChangedAt.IsZero() || !slices.Equal(en.HostKeys, []string{"ssh-ed25519 AAAA"}) {
		t.Errorf("a failure: %+v", en)
	}
	report(true, "")
	step("in force", EnforceGatewayOnly, "", true)
	// Losing what it needs opens nothing.
	trust("replaced", "")
	step("the trust lost", "", ProblemTrust, true)
	trust("", "")
	e.sql(`UPDATE host_keys SET state = 'retired'`)
	step("the key lost", "", ProblemHostKey, true)
	// A closed host's error shows beside what else is wrong, an open one's
	// doesn't.
	for _, closed := range []bool{true, false} {
		if err := e.svc.EnforcementReported(ctx, "h1", false, closed, "wasn't reloaded"); err != nil {
			t.Fatal(err)
		}
		step("not reloaded", "", ProblemHostKey, false)
		if en := e.enforcement("h1"); (en.Error == "wasn't reloaded") != closed || !closed && en.Error != "" {
			t.Errorf("closed %v, without a key: error %q", closed, en.Error)
		}
	}
	report(true, "")
	e.sql(`UPDATE host_profile_versions SET spec = '{"enforcement": "nonsense"}'`)
	step("a profile with problems", "", ProblemProfile, true)
	if en := e.enforcement("h1"); en.Policy != "" {
		t.Errorf("a profile with problems has the policy %q", en.Policy)
	}
	e.sql(`UPDATE host_profile_versions SET spec = '{"enforcement": "direct_allowed"}'`)
	step("direct_allowed", EnforceDirectAllowed, ProblemWaiting, true)
	report(false, "")
	step("opened", EnforceDirectAllowed, "", false)

	// Every change of the trust has the agent read its plan again, and a
	// report that says nothing new doesn't.
	if want := 7; len(told) != want {
		t.Errorf("told %q, want %d", told, want)
	}
	trust("", "")
	if len(told) != 7 {
		t.Errorf("the same report told %q", told)
	}
	e.svc.ConfigReloaded()
	if last := told[len(told)-1]; last != "" || len(told) != 8 {
		t.Errorf("a reload told %q", told)
	}
}

func TestAgentlessEnforcement(t *testing.T) {
	t.Parallel()
	h := Host{Mode: ModeAgentless}
	p := Profile{}
	p.Settings.Enforcement = EnforceGatewayOnly
	if e := enforcementOf(h, p, nil, time.Time{}); e.Problem != ProblemAgentless || e.InForce {
		t.Errorf("gateway_only = %+v", e)
	}
	p.Settings.Enforcement = EnforceDirectAllowed
	if e := enforcementOf(h, p, nil, time.Time{}); e.Problem != "" || e.InForce {
		t.Errorf("direct_allowed = %+v", e)
	}
}

// TestEnforcementReported: changes are audited and shown to admins within
// a limit, and what the limit left out later.
func TestEnforcementReported(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web := e.profile("web", `{}`)
	e.agentHost("h1", "web1", web.ID, nil)
	recorded := func() (out []string) {
		for _, a := range e.actions() {
			if len(a) > 12 && (a[:12] == "host.enforce" || a[:12] == "host.unenfor") {
				out = append(out, a)
			}
		}
		return out
	}
	report := func(on bool, problem string) {
		t.Helper()
		if err := e.svc.EnforcementReported(ctx, "h1", on, on, problem); err != nil {
			t.Fatal(err)
		}
	}
	want := func(when string, want ...string) {
		t.Helper()
		if got := recorded(); !slices.Equal(got, want) {
			t.Errorf("%s: recorded %q, want %q", when, got, want)
		}
	}
	report(false, "")
	want("a host as it was")
	report(true, "")
	e.svc.SetFeed(activity.New(activity.Options{Store: e.st, Hub: events.New(events.Options{Clock: e.clock}), Clock: e.clock}))
	report(true, "a Match block")
	report(true, "a Match block")
	report(false, "")
	report(true, "")
	four := []string{"host.enforced", "host.enforce_failed", "host.unenforced", "host.enforced"}
	want("changes", four...)
	report(false, "")
	want("past the limit", four...)
	e.clock.Advance(time.Hour)
	if err := e.svc.Heartbeat(ctx, "h1"); err != nil {
		t.Fatal(err)
	}
	want("an hour later", append(four, "host.unenforced")...)
	if err := e.svc.EnforcementReported(ctx, "gone", true, true, ""); err != nil {
		t.Errorf("no host = %v", err)
	}
	for _, tc := range []struct{ op, table string }{{"INSERT", "activity_events"}, {"INSERT", "audit_events"}, {"UPDATE", "hosts"}} {
		e.clock.Advance(time.Hour)
		e.failOn(tc.op, tc.table)
		if err := e.svc.EnforcementReported(ctx, "h1", false, false, "with "+tc.table); !isBoom(err) {
			t.Errorf("%s %s = %v", tc.op, tc.table, err)
		}
		e.allow(tc.op, tc.table)
	}
	e.sql(`CREATE TRIGGER keep BEFORE UPDATE OF enforce_recorded ON hosts BEGIN SELECT RAISE(ABORT, 'boom'); END`)
	e.clock.Advance(time.Hour)
	if err := e.svc.EnforcementReported(ctx, "h1", true, true, "y"); !isBoom(err) {
		t.Errorf("a failed note = %v", err)
	}
	e.clock.Advance(time.Hour)
	e.sql(`DROP TRIGGER keep; UPDATE hosts SET enrolled_at = 'x'`)
	if err := e.svc.EnforcementReported(ctx, "h1", true, true, "x"); err == nil {
		t.Error("an unreadable host was recorded")
	}
	if _, _, _, err := e.svc.AgentPolicy(ctx, "h1"); err == nil {
		t.Error("an unreadable host has a policy")
	}
}

// What can't be read is an error, never a policy.
func TestEnforcementUnreadable(t *testing.T) {
	t.Parallel()
	for name, breakIt := range map[string]string{
		"the keys":     `ALTER TABLE host_keys RENAME TO x`,
		"the profiles": `ALTER TABLE host_profile_versions RENAME TO x`,
	} {
		e := newEnv(t)
		e.agentHost("h1", "web1", e.profile("web", `{}`).ID, nil)
		e.sql(breakIt)
		if p, _, ok, err := e.svc.AgentPolicy(t.Context(), "h1"); err == nil || ok || p != "" {
			t.Errorf("without %s: %q, %v, %v", name, p, ok, err)
		}
	}
}

// TestConfirmEnforcement: only an admin confirms a host, once, and it
// lasts through a change of profile and until the host is enrolled again.
func TestConfirmEnforcement(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web, open := e.profile("web", `{}`), e.profile("open", `{"enforcement": "direct_allowed"}`)
	e.agentHost("h1", "web1", web.ID, nil)
	if _, err := e.svc.ConfirmEnforcement(ctx, Caller{UserID: "u1"}, "h1", hostkeys.Confirm{}); !errors.Is(err, ErrForbidden) {
		t.Errorf("no admin = %v", err)
	}
	if _, err := e.svc.ConfirmEnforcement(ctx, admin, "gone", hostkeys.Confirm{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("no host = %v", err)
	}
	h, err := e.svc.ConfirmEnforcement(ctx, admin, "h1", hostkeys.Confirm{})
	if err != nil || h.ConfirmedAt.IsZero() || h.ConfirmedBy != "ada" {
		t.Fatalf("= %+v, %v", h, err)
	}
	first := h.ConfirmedAt
	e.clock.Advance(time.Hour)
	if h, err := e.svc.ConfirmEnforcement(ctx, admin, "h1", hostkeys.Confirm{}); err != nil || !h.ConfirmedAt.Equal(first) || h.ConfirmedBy != "ada" {
		t.Errorf("again = %+v, %v", h, err)
	}
	n := 0
	for _, a := range e.actions() {
		if a == "host.enforcement_confirm" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("audited %d times", n)
	}
	for _, p := range []string{open.ID, web.ID} {
		if _, err := e.svc.Update(ctx, admin, "h1", HostChange{Profile: &p}); err != nil {
			t.Fatal(err)
		}
	}
	if en := e.enforcement("h1"); en.Problem != ProblemHostKey || !en.ConfirmedAt.Equal(first) {
		t.Errorf("after direct_allowed and back: %+v", en)
	}
	e.sql(`UPDATE hosts SET mode = 'agentless' WHERE id = 'h1'`)
	if _, err := e.svc.ConfirmEnforcement(ctx, admin, "h1", hostkeys.Confirm{}); !errors.Is(err, ErrNoAgent) {
		t.Errorf("agentless = %v", err)
	}
	e.agentHost("h2", "web2", web.ID, nil)
	e.failOn("UPDATE", "hosts")
	if _, err := e.svc.ConfirmEnforcement(ctx, admin, "h2", hostkeys.Confirm{}); !isBoom(err) {
		t.Errorf("a failed write = %v", err)
	}
}

// TestConfirmAcceptsKeys: confirming a host accepts the keys its agent
// reported, which the admin names, so another host's report no longer puts
// them on hold.
func TestConfirmAcceptsKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web := e.profile("web", `{}`)
	e.agentHost("h1", "web1", web.ID, nil)
	e.agentHost("h2", "web2", web.ID, nil)
	one, two := hostKeyLine(t), hostKeyLine(t)
	report := func(id string, lines ...string) {
		t.Helper()
		e.clock.Advance(hostkeys.ReportInterval)
		if err := e.svc.keys.Report(ctx, pki.Identity{Kind: pki.KindHost, ID: id}, lines); err != nil {
			t.Fatal(err)
		}
	}
	seen := func(id string) hostkeys.Confirm {
		t.Helper()
		ds, err := e.svc.keys.Decisions(ctx, id)
		if err != nil || len(ds) != 1 {
			t.Fatalf("decisions = %+v, %v", ds, err)
		}
		c := hostkeys.Confirm{Sharing: ds[0].Sharing}
		for _, k := range ds[0].Keys {
			c.Fingerprints = append(c.Fingerprints, k.Fingerprint)
		}
		return c
	}
	report("h1", one)
	before := seen("h1")
	report("h1", one, two)
	for name, c := range map[string]hostkeys.Confirm{"none": {}, "those of before": before} {
		if _, err := e.svc.ConfirmEnforcement(ctx, admin, "h1", c); !errors.Is(err, hostkeys.ErrKeysChanged) {
			t.Errorf("naming %s = %v", name, err)
		}
	}
	if en := e.enforcement("h1"); en.Problem != ProblemUnconfirmed || en.KeysAccepted {
		t.Errorf("after refusals = %+v", en)
	}
	if h, err := e.svc.ConfirmEnforcement(ctx, admin, "h1", seen("h1")); err != nil || h.ConfirmedAt.IsZero() {
		t.Fatalf("= %+v, %v", h, err)
	}
	// Nothing is left to accept, and naming keys then is a mistake.
	if _, err := e.svc.ConfirmEnforcement(ctx, admin, "h1", hostkeys.Confirm{}); err != nil {
		t.Errorf("again = %v", err)
	}
	if _, err := e.svc.ConfirmEnforcement(ctx, admin, "h1", before); !errors.Is(err, hostkeys.ErrKeysChanged) {
		t.Errorf("again with keys accepted already = %v", err)
	}
	report("h2", one)
	if en := e.enforcement("h1"); len(en.HostKeys) != 2 || !en.KeysAccepted {
		t.Errorf("after another host's report, pinned %q", en.HostKeys)
	}
	if en := e.enforcement("h2"); len(en.HostKeys) != 0 || en.KeysAccepted {
		t.Errorf("the copy has pinned %q", en.HostKeys)
	}
	// The copy's takes the code for the other host.
	c := seen("h2")
	if _, err := e.svc.ConfirmEnforcement(ctx, admin, "h2", hostkeys.Confirm{Fingerprints: c.Fingerprints}); err == nil {
		t.Error("a shared key was accepted without the code")
	} else if _, ok := errors.AsType[*hostkeys.SharedError](err); !ok {
		t.Errorf("without the code = %v", err)
	}
	if _, err := e.svc.ConfirmEnforcement(ctx, admin, "h2", c); err != nil {
		t.Errorf("with it = %v", err)
	}
	// A key reported since is accepted by confirming again, which answers
	// with the host as it is then.
	third := hostKeyLine(t)
	report("h1", one, two, third)
	if ds, err := e.svc.keys.Decisions(ctx, "h1"); err != nil || len(ds) != 1 {
		t.Fatalf("after a new key: %+v, %v", ds, err)
	}
	if en := e.enforcement("h1"); en.KeysAccepted {
		t.Errorf("with a key nobody accepted = %+v", en)
	}
	// The host's first key waits now that the pinned ones are gone.
	report("h1", third)
	if _, err := e.st.DB().Exec(`DELETE FROM host_keys WHERE target_id = 'h1'`); err != nil {
		t.Fatal(err)
	}
	e.agentHost("h3", "web3", web.ID, nil)
	report("h3", third)
	report("h1", third)
	if h, err := e.svc.ConfirmEnforcement(ctx, admin, "h1", seen("h1")); err != nil || h.KeyState != hostkeys.StatePinned {
		t.Errorf("confirming again = %+v, %v", h, err)
	}
	if en := e.enforcement("h1"); !en.KeysAccepted {
		t.Errorf("after confirming again = %+v", en)
	}
}

// TestDeregisteredCopy: a user who reports the key of an admin's host and
// has their own deregistered, by themselves or by an admin, doesn't put the
// other on hold.
func TestDeregisteredCopy(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]Caller{"by the user": {UserID: "u1"}, "by an admin": admin} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			web := e.profile("web", `{"enforcement": "direct_allowed"}`)
			e.agentHost("victim", "victim", web.ID, nil)
			e.agentHost("mine", "mine", web.ID, nil)
			if _, err := e.st.DB().Exec(`UPDATE hosts SET enrolled_by_admin = id = 'victim', enrolled_by = 'u1', agent_enrolled_by = 'u1'`); err != nil {
				t.Fatal(err)
			}
			if !c.Admin {
				c.Perms = permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{web.ID}}}}
			}
			key := hostKeyLine(t)
			report := func(id string) {
				t.Helper()
				e.clock.Advance(hostkeys.ReportInterval)
				if err := e.svc.keys.Report(t.Context(), pki.Identity{Kind: pki.KindHost, ID: id}, []string{key}); err != nil {
					t.Fatal(err)
				}
			}
			report("victim")
			report("mine")
			if _, err := e.svc.Deregister(t.Context(), c, "mine", DeregisterOptions{}); err != nil {
				t.Fatal(err)
			}
			report("victim")
			if en := e.enforcement("victim"); len(en.HostKeys) != 1 {
				t.Errorf("the host has pinned %q", en.HostKeys)
			}
		})
	}
}

// TestDeregisterEnforced: a host that is closed, or may be any moment,
// is deregistered only by force.
func TestDeregisterEnforced(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web, open := e.profile("web", `{}`), e.profile("open", `{"enforcement": "direct_allowed"}`)
	for _, id := range []string{"h1", "h2", "h3"} {
		e.agentHost(id, id, web.ID, nil)
	}
	refused := func(what, id string) {
		t.Helper()
		if _, err := e.svc.Deregister(ctx, admin, id, DeregisterOptions{}); !errors.Is(err, ErrEnforced) {
			t.Errorf("%s = %v", what, err)
		}
	}
	// Its agent was told to close it and hasn't said that it did.
	e.sql(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint, source, state, seen_at)
		VALUES ('p', 'host', 'h1', 'ssh-ed25519', 'ssh-ed25519 AAAA', 'SHA256:x', 'agent', 'pinned', ?)`, e.clock.Now())
	if err := e.svc.TrustReported(ctx, "h1", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ConfirmEnforcement(ctx, admin, "h1", hostkeys.Confirm{}); err != nil {
		t.Fatal(err)
	}
	refused("about to be closed", "h1")
	if err := e.svc.EnforcementReported(ctx, "h1", false, true, "sshd doesn't answer"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Update(ctx, admin, "h1", HostChange{Profile: &open.ID}); err != nil {
		t.Fatal(err)
	}
	refused("closed, with direct_allowed", "h1")
	if en := e.enforcement("h1"); en.Problem != ProblemFailed || !en.Closed {
		t.Errorf("closed, with direct_allowed: %+v", en)
	}
	if err := e.svc.EnforcementReported(ctx, "h1", false, false, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{}); err != nil {
		t.Errorf("open again = %v", err)
	}
	if err := e.svc.EnforcementReported(ctx, "h2", true, true, ""); err != nil {
		t.Fatal(err)
	}
	refused("in force", "h2")
	// While its agent could still open it, only an admin forces it.
	enroller := Caller{UserID: "u2", Perms: permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{web.ID}}}}}
	if err := e.svc.AgentConnected(ctx, "h2", "1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Deregister(ctx, enroller, "h2", DeregisterOptions{Force: true}); !errors.Is(err, ErrForceConnected) {
		t.Errorf("an enroller's force while the agent is connected = %v", err)
	}
	if err := e.svc.EnforcementReported(ctx, "h3", true, true, "a Match block"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.AgentConnected(ctx, "h3", "1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Deregister(ctx, admin, "h3", DeregisterOptions{Force: true}); err != nil {
		t.Errorf("an admin's force = %v", err)
	}
	e.clock.Advance(staleAfter + time.Second)
	if _, err := e.svc.Deregister(ctx, enroller, "h2", DeregisterOptions{}); !errors.Is(err, ErrEnforced) {
		t.Errorf("an enroller without force = %v", err)
	}
	if _, err := e.svc.Deregister(ctx, enroller, "h2", DeregisterOptions{Force: true}); err != nil {
		t.Errorf("an enroller's force on a host that is gone = %v", err)
	}
	e.rec.Flush()
	var forced int
	if err := e.st.DB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'host.deregister' AND details LIKE '%"forced":true%'
		AND details LIKE '%"closed":true%' AND details LIKE '%"reported_at":"2026%'`).Scan(&forced); err != nil || forced != 2 {
		t.Errorf("%d forced deregistrations audited with the last report, %v", forced, err)
	}
	e.agentHost("h4", "h4", web.ID, nil)
	if _, err := e.svc.Deregister(ctx, enroller, "h4", DeregisterOptions{}); err != nil {
		t.Errorf("never closed = %v", err)
	}
}

// What an agent said counts as stale once it wasn't seen for a while.
func TestEnforcementStale(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.agentHost("h1", "web1", e.profile("web", `{}`).ID, nil)
	if err := e.svc.AgentConnected(t.Context(), "h1", "1"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.EnforcementReported(t.Context(), "h1", false, false, ""); err != nil {
		t.Fatal(err)
	}
	if en := e.enforcement("h1"); en.Stale || en.ReportedAt.IsZero() {
		t.Errorf("connected: %+v", en)
	}
	e.clock.Advance(staleAfter + time.Second)
	if en := e.enforcement("h1"); !en.Stale {
		t.Errorf("gone: %+v", en)
	}
}

func TestGatewaySSHD(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for id, spec := range map[string]string{"off": `{}`, "on": `{"gateway_sshd": true}`, "broken": `{"gateway_sshd": true}`} {
		e.agentHost(id, id, e.profile(id, spec).ID, nil)
	}
	e.sql(`UPDATE host_profile_versions SET spec = '{"gateway_sshd": true, "login_mode": "x"}' WHERE profile_id = (SELECT profile_id FROM hosts WHERE id = 'broken')`)
	for id, want := range map[string]bool{"off": false, "on": true, "broken": false} {
		if got, err := e.svc.GatewaySSHD(t.Context(), id); got != want || err != nil {
			t.Errorf("%s = %v, %v", id, got, err)
		}
	}
	if _, err := e.svc.GatewaySSHD(t.Context(), "gone"); !errors.Is(err, ErrNotFound) {
		t.Errorf("gone = %v", err)
	}
}

// The agent is told whose logins the gateway may use: those with an
// account there first, then the admins', then whom a rule gives one.
func TestOwnLogins(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.sql(`DELETE FROM users`)
	users := map[string]Caller{}
	add := func(id, role, login string, p permissions.Permissions) {
		var n int
		if err := e.st.DB().QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		e.sql(`INSERT INTO users (id, username, role, source, uid, gid, created_at) VALUES (?, ?, ?, 'builtin', ?, ?, ?)`, id, login, role, 10001+n, 10001+n, e.clock.Now())
		users[id] = Caller{UserID: id, Admin: role == "admin", Perms: p, Login: login, UID: 10001 + n, GID: 10001 + n}
	}
	self := rules(rule(false, permissions.Self))
	add("a", "developer", "ann", self)
	add("b", "developer", "bob", rules(rule(false, "deploy")))
	add("c", "admin", "cat", permissions.Permissions{})
	add("d", "developer", "dan", self)
	add("e", "developer", "eve", self)
	// Fay may only ask for an account.
	add("f", "developer", "fay", permissions.Permissions{RequestAccess: self.HostLogins})
	e.creator = func(_ context.Context, id string) (Caller, bool, error) {
		c, ok := users[id]
		return c, ok && id != "e", nil
	}
	want := func(profile, mode string, logins ...string) {
		t.Helper()
		got, own, err := e.svc.OwnLogins(ctx, profile)
		if err != nil || got != mode || own == nil || !slices.Equal(own, logins) {
			t.Errorf("%s = %q, %q, %v", profile, got, own, err)
		}
	}
	e.agentHost("h1", "web1", e.profile("own", `{"login_mode": "created"}`).ID, map[string]string{"env": "prod"})
	e.agentHost("h2", "web2", e.profile("mapped", `{"login_mode": "mapped"}`).ID, map[string]string{"env": "prod"})
	want("h1", "created", "cat", "ann", "dan", "fay")
	e.made(Account{HostID: "h1", UserID: "d", Login: "dan", UID: 10004, GID: 10004})
	want("h1", "created", "dan", "cat", "ann", "fay")
	want("h2", "mapped", []string{}...)
	// Who could log in with standing access, for a host that is closed.
	e.agentHost("h3", "web3", e.profile("asked", `{"login_mode": "created", "standing_access": false}`).ID, map[string]string{"env": "prod"})
	want("h3", "created", "cat", "ann", "dan", "fay")
	e.sql(`UPDATE host_profile_versions SET spec = '{"login_mode": "nonsense"}' WHERE profile_id = (SELECT profile_id FROM hosts WHERE id = 'h1')`)
	want("h1", "both", "dan")
	e.sql(`UPDATE host_profile_versions SET spec = '{"login_mode": "created"}' WHERE profile_id = (SELECT profile_id FROM hosts WHERE id = 'h1')`)

	if _, _, err := e.svc.OwnLogins(ctx, "gone"); err == nil {
		t.Error("a host that is gone")
	}
	e.creator = func(context.Context, string) (Caller, bool, error) { return Caller{}, false, errors.New("boom") }
	if _, _, err := e.svc.OwnLogins(ctx, "h1"); err == nil {
		t.Error("users that can't be read")
	}
	for _, q := range []string{`ALTER TABLE users RENAME TO users2`, `ALTER TABLE host_accounts RENAME TO host_accounts2`} {
		e.sql(q)
		if _, _, err := e.svc.OwnLogins(ctx, "h1"); err == nil {
			t.Errorf("after %s", q)
		}
	}
}
