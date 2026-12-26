package hosts

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
)

func csr(t *testing.T) *x509.CertificateRequest {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	r, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (e *env) joinToken(n NewJoinToken) JoinToken {
	e.t.Helper()
	tok, err := e.svc.CreateJoinToken(audit.WithActor(e.t.Context(), audit.Actor{Kind: audit.KindUser, ID: "u1"}), admin, n)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func TestEnrollHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web := e.profile("web", `{}`)
	facts := enroll.HostFacts{Name: "web1", OS: "linux", Arch: "arm64", Hostname: "web1.internal"}

	tok := e.joinToken(NewJoinToken{Profile: "web", Labels: map[string]string{"env": "prod"}})
	got, err := e.tok.Enroll(ctx, tok.Value, csr(t), facts)
	if err != nil {
		t.Fatal(err)
	}
	h, err := e.svc.Host(ctx, admin, got.Identity.ID)
	want := map[string]string{"env": "prod", "os": "linux", "arch": "arm64", "hostname": "web1.internal"}
	if err != nil || h.Name != "web1" || h.ProfileID != web.ID || h.Mode != ModeAgent || h.State != StateActive || h.EnrolledBy != "u1" ||
		!maps.Equal(h.LabelMap(), want) {
		t.Fatalf("host = %+v, %v", h, err)
	}
	for _, l := range h.Labels {
		if (l.Source == LabelAgent) != slices.Contains(ReservedLabels, l.Key) || (l.Key == "env" && l.Source != LabelEnrollment) {
			t.Errorf("label = %+v", l)
		}
	}
	if as := e.actions(); !slices.Contains(as, "host.enroll") || !slices.Contains(as, "join_token.use") {
		t.Errorf("audited = %q", as)
	}

	// A live host's name is refused, and the token stays usable for
	// another; an admin's name in the token wins over the agent's.
	tok = e.joinToken(NewJoinToken{Profile: "web"})
	facts.Name = "WEB1"
	if _, err := e.tok.Enroll(ctx, tok.Value, csr(t), facts); !errors.Is(err, enroll.ErrHostNameTaken) {
		t.Errorf("a taken name = %v", err)
	}
	facts.Name = "not a name"
	if _, err := e.tok.Enroll(ctx, tok.Value, csr(t), facts); !errors.Is(err, enroll.ErrHostName) {
		t.Errorf("a bad name = %v", err)
	}
	facts.Name = "ABCDEFGHIJKLMNOPQRSTUVWX27"
	if _, err := e.tok.Enroll(ctx, tok.Value, csr(t), facts); !errors.Is(err, enroll.ErrHostName) {
		t.Errorf("a name shaped like an id = %v", err)
	}
	var ie *InvalidError
	if _, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web", Name: facts.Name}); !errors.As(err, &ie) || ie.Field() != "name" {
		t.Errorf("a token's name shaped like an id = %v", err)
	}
	if _, err := e.svc.Register(ctx, admin, NewHost{Name: strings.ToLower(facts.Name), Address: "a.b", Profile: "web"}); !errors.As(err, &ie) || ie.Field() != "name" {
		t.Errorf("a registered name shaped like an id = %v", err)
	}
	facts.Name = "web2"
	if _, err := e.tok.Enroll(ctx, tok.Value, csr(t), facts); err != nil {
		t.Errorf("another name = %v", err)
	}
	// Facts that can't be labels are left out.
	named, err := e.tok.Enroll(ctx, e.joinToken(NewJoinToken{Profile: "web", Name: "web3"}).Value, csr(t),
		enroll.HostFacts{Name: "ip-1", OS: "linux", Arch: "*", Hostname: strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := e.svc.Host(ctx, admin, named.Identity.ID); h.Name != "web3" || !maps.Equal(h.LabelMap(), map[string]string{"os": "linux"}) {
		t.Errorf("named = %+v", h)
	}

	// The labels agents report come on top of the most a host has.
	many := map[string]string{}
	for i := range MaxLabels {
		many[fmt.Sprint("k", i)] = "v"
	}
	full, err := e.tok.Enroll(ctx, e.joinToken(NewJoinToken{Profile: "web", Labels: many}).Value, csr(t), enroll.HostFacts{Name: "full", OS: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetLabels(ctx, admin, full.Identity.ID, LabelChange{Set: map[string]string{"k0": "w"}}); err != nil {
		t.Errorf("changing a full host's label = %v", err)
	}
	if _, err := e.svc.SetLabels(ctx, admin, full.Identity.ID, LabelChange{Set: map[string]string{"more": "w"}}); err == nil {
		t.Error("a label past the most was set")
	}
}

func TestEnrollHostAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.profile("web", `{}`)
	first, err := e.tok.Enroll(ctx, e.joinToken(NewJoinToken{Profile: "web", Labels: map[string]string{"env": "prod"}}).Value, csr(t),
		enroll.HostFacts{Name: "web1", OS: "linux", Arch: "amd64", Hostname: "old"})
	if err != nil {
		t.Fatal(err)
	}
	id := first.Identity.ID
	if _, err := e.svc.SetLabels(ctx, admin, id, LabelChange{Set: map[string]string{"zone": "a"}}); err != nil {
		t.Fatal(err)
	}
	again, err := e.tok.Enroll(ctx, e.joinToken(NewJoinToken{HostID: id}).Value, csr(t),
		enroll.HostFacts{Name: "ignored", OS: "linux", Arch: "arm64"})
	if err != nil || again.Identity != first.Identity {
		t.Fatalf("enrolling again = %+v, %v", again, err)
	}
	h, _ := e.svc.Host(ctx, admin, id)
	if h.Name != "web1" || !maps.Equal(h.LabelMap(), map[string]string{"env": "prod", "zone": "a", "os": "linux", "arch": "arm64"}) {
		t.Errorf("host = %+v", h)
	}
	var why string
	if err := e.st.DB().QueryRow(`SELECT coalesce(revoke_reason, '') FROM agent_certs WHERE serial = ?`, first.Cert.Serial).Scan(&why); err != nil || why != enroll.ReasonRejoined {
		t.Errorf("the first certificate's revocation = %q, %v", why, err)
	}
	// A host deregistered behind the token's back takes none.
	tok := e.joinToken(NewJoinToken{HostID: id})
	if _, err := e.st.DB().Exec(`UPDATE hosts SET state = 'deregistered'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.tok.Enroll(ctx, tok.Value, csr(t), enroll.HostFacts{}); !errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("a deregistered host = %v", err)
	}
	if _, err := e.st.DB().Exec(`UPDATE hosts SET enrolled_at = 'x'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.tok.Enroll(ctx, tok.Value, csr(t), enroll.HostFacts{}); err == nil || errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("an unreadable host = %v", err)
	}
}

func TestEnrollHostFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web := e.profile("web", `{}`)
	e.agentHost("h1", "h1", web.ID, map[string]string{"os": "old"})
	facts := enroll.HostFacts{Name: "x", OS: "linux"}
	enrollNew := func(labels map[string]string) func() error {
		tok := e.joinToken(NewJoinToken{Profile: "web", Labels: labels})
		return func() error { _, err := e.tok.Enroll(ctx, tok.Value, csr(t), facts); return err }
	}
	tok := e.joinToken(NewJoinToken{HostID: "h1"})
	again := func() error { _, err := e.tok.Enroll(ctx, tok.Value, csr(t), facts); return err }
	for _, tc := range []struct {
		op, table string
		run       func() error
	}{
		{"INSERT", "hosts", enrollNew(nil)},
		{"INSERT", "host_labels", enrollNew(map[string]string{"env": "prod"})},
		{"INSERT", "host_labels", enrollNew(nil)},
		{"INSERT", "audit_events", enrollNew(nil)},
		{"DELETE", "host_labels", again},
		{"UPDATE", "hosts", again},
		{"UPDATE", "hosts", func() error { return e.svc.Heartbeat(ctx, "h1") }},
		{"UPDATE", "hosts", func() error { return e.svc.AgentConnected(ctx, "h1", "1") }},
	} {
		e.failOn(tc.op, tc.table)
		if err := tc.run(); !isBoom(err) {
			t.Errorf("%s %s: %v", tc.op, tc.table, err)
		}
		e.allow(tc.op, tc.table)
	}
}

func TestAgentSeen(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	web := e.profile("web", `{}`)
	e.agentHost("h1", "web1", web.ID, nil)
	nas, err := e.svc.Register(ctx, admin, NewHost{Name: "nas", Address: "a.b", Profile: "web"})
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"h1": true, nas.ID: false, "gone": false} {
		if ok, err := agentPolicyOK(e, id); ok != want || err != nil {
			t.Errorf("Enrolled(%s) = %v, %v", id, ok, err)
		}
	}
	seen := func() Host {
		t.Helper()
		h, err := e.svc.Host(ctx, admin, "h1")
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if err := e.svc.AgentConnected(ctx, "h1", "1.2.3"); err != nil {
		t.Fatal(err)
	}
	if h := seen(); h.AgentVersion != "1.2.3" || !h.AgentLastSeenAt.Equal(start) {
		t.Errorf("connected = %+v", h)
	}
	// Heartbeats within 10 seconds aren't recorded.
	for _, step := range []struct{ wait, want time.Duration }{{5 * time.Second, 0}, {5 * time.Second, 10 * time.Second}} {
		e.clock.Advance(step.wait)
		if err := e.svc.Heartbeat(ctx, "h1"); err != nil {
			t.Fatal(err)
		}
		if h := seen(); !h.AgentLastSeenAt.Equal(start.Add(step.want)) {
			t.Errorf("last seen = %v, want %v", h.AgentLastSeenAt, start.Add(step.want))
		}
	}
	if err := e.svc.AgentConnected(ctx, "h1", "a version\n"); err != nil || seen().AgentVersion != "" {
		t.Errorf("a bad version = %q, %v", seen().AgentVersion, err)
	}
	if err := e.svc.Heartbeat(ctx, "gone"); err != nil {
		t.Errorf("no host's heartbeat = %v", err)
	}
	if id := (pki.Identity{Kind: pki.KindHost, ID: newID()}); !id.Valid() {
		t.Errorf("a host's id isn't an agent's: %v", id)
	}
}

// TestEnrollWithDeletedProfile: a token made while its profile was being
// deleted enrolls no host.
func TestEnrollWithDeletedProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.profile("web", `{}`)
	tok := e.joinToken(NewJoinToken{Profile: "web"})
	for _, table := range []string{"host_profile_versions", "host_profiles"} {
		if _, err := e.st.DB().Exec(`DELETE FROM ` + table); err != nil {
			t.Fatal(err)
		}
	}
	facts := enroll.HostFacts{Name: "web1"}
	if _, err := e.tok.Enroll(t.Context(), tok.Value, csr(t), facts); !errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("Enroll = %v", err)
	}
	if hs, err := e.svc.Hosts(t.Context(), admin); err != nil || len(hs) != 0 {
		t.Errorf("hosts = %+v, %v", hs, err)
	}
	if _, err := e.st.DB().Exec(`DROP TABLE host_profile_versions; DROP TABLE host_profiles`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.tok.Enroll(t.Context(), tok.Value, csr(t), facts); err == nil || errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("Enroll without the table = %v", err)
	}
}

// enrollers are who can and can't enroll hosts of the profile with
// env=prod.
func enrollers(profile string) map[string]struct {
	by Caller
	ok bool
} {
	covers := permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{profile}, Labels: permissions.Labels{"env": "prod"}}}}
	other := permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{profile}, Labels: permissions.Labels{"env": "dev"}}}}
	return map[string]struct {
		by Caller
		ok bool
	}{
		"an admin":                 {Caller{UserID: "u1", Admin: true}, true},
		"an enroller":              {Caller{UserID: "u2", Perms: covers}, true},
		"an enroller of others":    {Caller{UserID: "u2", Perms: other}, false},
		"someone without a set":    {Caller{UserID: "u2"}, false},
		"someone gone or disabled": {Caller{UserID: "u2", Admin: true, Perms: covers}, false},
	}
}

// TestEnrollChecksCreator: a token enrolls a host, or takes over a live
// one, only while its creator could still make it.
func TestEnrollChecksCreator(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web := e.profile("web", `{}`)
	prod := map[string]string{"env": "prod"}
	e.agentHost("h1", "live", web.ID, prod)
	n := 0
	for name, tc := range enrollers(web.ID) {
		for _, req := range []NewJoinToken{{Profile: "web", Labels: prod}, {HostID: "h1"}} {
			tok := e.joinToken(req)
			e.madeBy(tc.by, name != "someone gone or disabled", nil)
			n++
			_, err := e.tok.Enroll(ctx, tok.Value, csr(t), enroll.HostFacts{Name: fmt.Sprint("w", n)})
			if tc.ok != (err == nil) || (err != nil && !errors.Is(err, enroll.ErrTokenInvalid)) {
				t.Errorf("%s, %+v = %v", name, req, err)
			}
		}
	}
	// An enroller can't have got a token with a name.
	tok := e.joinToken(NewJoinToken{Profile: "web", Labels: prod, Name: "named"})
	e.madeBy(enrollers(web.ID)["an enroller"].by, true, nil)
	if _, err := e.tok.Enroll(ctx, tok.Value, csr(t), enroll.HostFacts{}); !errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("a former admin's name = %v", err)
	}
	e.madeBy(Caller{}, false, errors.New("boom"))
	if _, err := e.tok.Enroll(ctx, tok.Value, csr(t), enroll.HostFacts{}); !isBoom(err) {
		t.Errorf("a failed lookup = %v", err)
	}
	// Without a lookup nothing enrolls.
	if _, ok, err := New(Options{Config: e.cfg.Load}).creator(ctx, "u1"); ok || err != nil {
		t.Errorf("no lookup = %v, %v", ok, err)
	}
	e.rec.Flush()
	var refusals int
	if err := e.st.DB().QueryRow(`SELECT count(DISTINCT target_id) FROM audit_events WHERE action = 'join_token.use' AND outcome = 'failure'
		AND details LIKE '%may no longer enroll%'`).Scan(&refusals); err != nil || refusals != 5 {
		t.Errorf("%d refusals audited, %v", refusals, err)
	}
}

// TestEnrollAgainUsesTheHost: a host enrolled again has the profile it
// has now, whatever its token was made with, its agent's labels replace
// no others, and the audit entry names the certificate it replaces.
func TestEnrollAgainUsesTheHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	web, db := e.profile("web", `{}`), e.profile("db", `{}`)
	first, err := e.tok.Enroll(audit.WithRequest(t.Context(), audit.Request{ClientIP: "192.0.2.7"}),
		e.joinToken(NewJoinToken{Profile: "web"}).Value, csr(t), enroll.HostFacts{Name: "web1"})
	if err != nil {
		t.Fatal(err)
	}
	id := first.Identity.ID
	tok := e.joinToken(NewJoinToken{HostID: id})
	if _, err := e.st.DB().Exec(`UPDATE hosts SET profile_id = ?`, db.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`INSERT INTO host_labels (host_id, key, value, source) VALUES (?, 'os', 'mine', 'discovery')`, id); err != nil {
		t.Fatal(err)
	}
	// Its creator covers the profile the token was made for only.
	e.madeBy(Caller{UserID: "u2", Perms: permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{web.ID}}}}}, true, nil)
	if _, err := e.tok.Enroll(t.Context(), tok.Value, csr(t), enroll.HostFacts{}); !errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("a moved host = %v", err)
	}
	e.madeBy(Caller{UserID: "u1", Admin: true}, true, nil)
	again, err := e.tok.Enroll(t.Context(), tok.Value, csr(t), enroll.HostFacts{OS: "linux", Arch: "arm64"})
	if err != nil || again.HostName != "web1" {
		t.Fatalf("again = %+v, %v", again, err)
	}
	h, _ := e.svc.Host(t.Context(), admin, id)
	if h.ProfileID != db.ID || !maps.Equal(h.LabelMap(), map[string]string{"os": "mine", "arch": "arm64"}) {
		t.Errorf("host = %+v", h)
	}
	var details string
	if err := e.st.DB().QueryRow(`SELECT details FROM audit_events WHERE action = 'host.enroll' ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil ||
		!strings.Contains(details, first.Cert.Serial) || !strings.Contains(details, "192.0.2.7") {
		t.Errorf("details = %s, %v", details, err)
	}
}

// TestEnrollConfirms: an admin's token can confirm in advance that a host
// may be closed, while they are one still; enrolling a host again without
// one takes back what was confirmed, and keeps what the host said.
func TestEnrollConfirms(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web := e.profile("web", `{}`)
	enroller := Caller{UserID: "u1", Perms: permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{web.ID}}}}}
	if _, err := e.svc.CreateJoinToken(ctx, enroller, NewJoinToken{Profile: "web", Confirm: true}); !errors.Is(err, ErrConfirmAdmin) {
		t.Errorf("an enroller's token = %v", err)
	}
	id := ""
	step := func(what string, n NewJoinToken, by Caller, confirmed bool) {
		t.Helper()
		if n.Profile == "" {
			n.HostID = id
		}
		tok := e.joinToken(n)
		if tok.ConfirmEnforcement != n.Confirm {
			t.Errorf("%s: the token = %+v", what, tok)
		}
		e.madeBy(by, true, nil)
		got, err := e.tok.Enroll(ctx, tok.Value, csr(t), enroll.HostFacts{Name: "web1"})
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		id = got.Identity.ID
		h, err := e.svc.Host(ctx, admin, id)
		if err != nil || h.ConfirmedAt.IsZero() == confirmed || (h.ConfirmedBy == "ada") != confirmed {
			t.Errorf("%s: %+v, %v", what, h, err)
		}
	}
	step("in advance", NewJoinToken{Profile: "web", Confirm: true}, admin, true)
	if err := e.svc.EnforcementReported(ctx, id, true, true, ""); err != nil {
		t.Fatal(err)
	}
	step("again", NewJoinToken{}, admin, false)
	// What was said before may be another machine's, but counts for
	// deregistering it.
	if en := e.enforcement(id); en.Problem != ProblemUnconfirmed || en.InForce || en.Closed || !en.ReportedAt.IsZero() {
		t.Errorf("a closed host enrolled again = %+v", en)
	}
	if _, err := e.svc.Deregister(ctx, admin, id, DeregisterOptions{}); !errors.Is(err, ErrEnforced) {
		t.Errorf("deregistering it = %v", err)
	}
	if err := e.svc.EnforcementReported(ctx, id, true, true, ""); err != nil {
		t.Fatal(err)
	}
	if en := e.enforcement(id); !en.InForce || !en.Closed {
		t.Errorf("once its agent says so = %+v", en)
	}
	if p, _, ok, err := e.svc.AgentPolicy(ctx, id); p != "" || !ok || err != nil {
		t.Errorf("its agent's policy = %q, %v, %v", p, ok, err)
	}
	step("again, in advance", NewJoinToken{Confirm: true}, admin, true)
	step("a former admin's", NewJoinToken{Confirm: true}, enroller, false)
}

func TestTokenNameTaken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	web := e.profile("web", `{}`)
	tok := e.joinToken(NewJoinToken{Profile: "web", Name: "web1"})
	e.agentHost("h1", "WEB1", web.ID, nil)
	if _, err := e.tok.Enroll(t.Context(), tok.Value, csr(t), enroll.HostFacts{Name: "free"}); !errors.Is(err, enroll.ErrTokenNameTaken) {
		t.Errorf("Enroll = %v", err)
	}
}

// TestTrustRestoredPastLimit: a mended host whose report comes past the
// limit shows as fine at once, and is recorded as mended an hour later.
func TestTrustRestoredPastLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.agentHost("h1", "web1", e.profile("web", `{}`).ID, nil)
	for i := range trustReports {
		if err := e.svc.TrustReported(t.Context(), "h1", fmt.Sprintf("problem %d", i), "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.svc.TrustReported(t.Context(), "h1", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if h, err := e.svc.Host(t.Context(), admin, "h1"); err != nil || h.Trust != TrustOK {
		t.Errorf("the host = %+v, %v", h, err)
	}
	for _, recorded := range []bool{false, true} {
		if err := e.svc.Heartbeat(t.Context(), "h1"); err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(e.actions(), "host.trust_restored"); got != recorded {
			t.Errorf("recorded = %v, want %v", got, recorded)
		}
		e.clock.Advance(time.Hour)
	}
}

// TestTrustRecordedOnce: of two attempts to record the same change, the
// one that comes second finds nothing to do.
func TestTrustRecordedOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.agentHost("h1", "web1", e.profile("web", `{}`).ID, nil)
	if err := e.svc.TrustReported(t.Context(), "h1", "no sshd", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Tx(t.Context(), func(tx *sql.Tx) error { return e.svc.recordTrustTx(t.Context(), tx, "h1") }); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(strings.Join(e.actions(), " "), "host.trust_failed"); n != 1 {
		t.Errorf("recorded %d times", n)
	}
}

// TestTrustReported: what a host's agent says of its sshd is audited and
// shown to admins, within a limit.
func TestTrustReported(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web := e.profile("web", `{}`)
	e.agentHost("h1", "web1", web.ID, nil)
	report := func(problem string) {
		t.Helper()
		if err := e.svc.TrustReported(ctx, "h1", problem, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	trust := func() (string, string) {
		t.Helper()
		h, err := e.svc.Host(ctx, admin, "h1")
		if err != nil {
			t.Fatal(err)
		}
		return h.Trust, h.TrustError
	}
	if state, _ := trust(); state != "" {
		t.Errorf("before a report = %q", state)
	}
	// A first report without a problem is kept, and nothing to record.
	report("")
	if state, _ := trust(); state != TrustOK || slices.Contains(e.actions(), "host.trust_restored") {
		t.Errorf("without a problem = %q, audited %q", state, e.actions())
	}
	report("no feed yet")
	hub := events.New(events.Options{Clock: e.clock})
	feed := activity.New(activity.Options{Store: e.st, Hub: hub, Clock: e.clock})
	e.svc.SetFeed(feed)
	if err := e.svc.TrustReported(ctx, "gone", "x", "", ""); err != nil {
		t.Errorf("no host = %v", err)
	}
	report("bad\x1b[31m " + strings.Repeat("a", 2*maxProblem))
	report("")
	report("again")
	report("again")
	// Past the limit the host's state still follows its reports.
	report("")
	if state, problem := trust(); state != TrustOK || problem != "" {
		t.Errorf("past the limit = %q %q", state, problem)
	}
	report("lasting")
	if state, problem := trust(); state != TrustFailed || problem != "lasting" {
		t.Errorf("past the limit = %q %q", state, problem)
	}
	count := func(a string) (n int) {
		for _, x := range e.actions() {
			if x == a {
				n++
			}
		}
		return n
	}
	if count("host.trust_failed") != 3 || count("host.trust_restored") != 1 {
		t.Errorf("audited %q", e.actions())
	}
	// What the limit left out is recorded once it allows, by a heartbeat
	// when the agent has nothing new to say.
	beat := func() {
		t.Helper()
		if err := e.svc.Heartbeat(ctx, "h1"); err != nil {
			t.Fatal(err)
		}
	}
	beat()
	if count("host.trust_failed") != 3 {
		t.Error("the limit didn't hold")
	}
	e.clock.Advance(time.Hour)
	beat()
	e.clock.Advance(time.Hour)
	beat()
	if count("host.trust_failed") != 4 {
		t.Errorf("after an hour: audited %q", e.actions())
	}
	rows, err := e.st.DB().Query(`SELECT summary FROM activity_events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got = append(got, s)
	}
	if len(got) != 4 || got[3] != "sshd doesn't follow the SSH CA's keys: lasting" || !strings.HasPrefix(got[0], "sshd doesn't follow the SSH CA's keys: bad [31m aaa") || len(got[0]) > maxProblem+100 ||
		got[1] != "sshd follows the SSH CA's keys again" {
		t.Errorf("feed = %q", got)
	}
	for _, tc := range []struct{ op, table string }{{"INSERT", "activity_events"}, {"INSERT", "audit_events"}, {"UPDATE", "hosts"}} {
		e.clock.Advance(time.Hour)
		e.failOn(tc.op, tc.table)
		if err := e.svc.TrustReported(ctx, "h1", "with "+tc.table, "", ""); !isBoom(err) {
			t.Errorf("%s %s = %v", tc.op, tc.table, err)
		}
		e.allow(tc.op, tc.table)
	}
	// Nothing was recorded, so the next chance does.
	e.clock.Advance(time.Hour)
	beat()
	if count("host.trust_failed") != 5 {
		t.Errorf("after the failures: audited %q", e.actions())
	}
	if _, err := e.st.DB().Exec(`CREATE TRIGGER keep BEFORE UPDATE OF trust_recorded ON hosts BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Hour)
	if err := e.svc.TrustReported(ctx, "h1", "y", "", ""); !isBoom(err) {
		t.Errorf("a failed note = %v", err)
	}
	e.clock.Advance(time.Hour)
	if _, err := e.st.DB().Exec(`DROP TRIGGER keep; UPDATE hosts SET enrolled_at = 'x'`); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.TrustReported(ctx, "h1", "x", "", ""); err == nil {
		t.Error("an unreadable host was recorded")
	}
}
