package hosts

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/permissions"
)

const glass = `{"standing_access":false,"login_mode":"both","sudo":true,"breakglass":true}`

// breaks gives bob a break-glass grant with its review.
func (e *requestEnv) breaks(g Grant, hosts ...string) Grant {
	e.t.Helper()
	g.UserID, g.Source = "bob", SourceBreakglass
	if g.ExpiresAt.IsZero() {
		g.ExpiresAt = e.clock.Now().Add(time.Hour)
	}
	if err := e.st.Tx(context.Background(), func(tx *sql.Tx) (err error) {
		if g, err = e.svc.addGrantTx(context.Background(), tx, g, hosts); err != nil {
			return err
		}
		return openReviewTx(context.Background(), tx, g.ID, "the disk is full", "laptop")
	}); err != nil {
		e.t.Fatal(err)
	}
	return g
}

// TestBreakglassCounts checks that a break-glass grant counts only while
// its user may break glass, the profile allows it, and they could ask for
// the login.
func TestBreakglassCounts(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	p := e.profile("web", glass)
	e.agentHost("h1", "h1", p.ID, map[string]string{"env": "prod"})
	may := e.users["bob"]
	may.Perms.BreakGlass = true
	e.users["bob"] = may
	e.breaks(Grant{Login: "root"}, "h1")
	e.breaks(Grant{Login: "@self", Sudo: true}, "h1")
	check := func(when string, root, sudo bool) {
		t.Helper()
		a, err := e.svc.Access(ctx, "bob", "h1")
		if err != nil {
			t.Fatal(err)
		}
		list, err := e.svc.Grants(ctx, e.users["bob"])
		n := 0
		for _, given := range []bool{root, sudo} {
			if given {
				n++
			}
		}
		if err != nil || a.Allows("root") != root || a.Sudo != sudo || len(list) != n {
			t.Errorf("%s: logins %v, sudo %v, %d grants listed, %v", when, a.Logins, a.Sudo, len(list), err)
		}
	}
	check("at first", true, true)

	not := may
	not.Perms.BreakGlass = false
	e.users["bob"] = not
	check("without the permission", false, false)

	less := may
	less.Perms.RequestAccess = []permissions.HostLogin{{Labels: permissions.Labels{"env": "prod"}, Logins: []string{"@self"}}}
	e.users["bob"] = less
	if a, err := e.svc.Access(ctx, "bob", "h1"); err != nil || a.Allows("root") || a.Sudo || !a.Allows("bob") {
		t.Errorf("with only their own account to ask for: logins %v, sudo %v, %v", a.Logins, a.Sudo, err)
	}
	e.users["bob"] = may

	for _, step := range []struct {
		spec string
		want bool
	}{{jitOnly, false}, {glass, true}} {
		spec := hspec(t, step.spec)
		if _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Spec: &spec}); err != nil {
			t.Fatal(err)
		}
		check(step.spec, step.want, step.want)
	}

	if _, err := e.st.DB().Exec(`UPDATE access_grants SET source = 'later'`); err != nil {
		t.Fatal(err)
	}
	check("from a source this release doesn't know", false, false)
}

// TestReviews follows the reviews of break-glass grants until an admin
// completes them.
func TestReviews(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	p := e.profile("web", glass)
	for _, id := range []string{"h1", "h2"} {
		e.agentHost(id, id, p.ID, map[string]string{"env": "prod"})
	}
	seq := 0
	session := func(id, user, host string, from, to time.Duration) {
		t.Helper()
		seq++
		var ended any
		if to != 0 {
			ended = start.Add(to)
		}
		if _, err := e.st.DB().Exec(`INSERT INTO sessions (id, seq, target_kind, target_id, user_id, login, kind, path, started_at, ended_at) VALUES (?, ?, 'host', ?, ?, 'root', 'ssh', 'gateway', ?, ?)`,
			id, seq, host, user, start.Add(from), ended); err != nil {
			t.Fatal(err)
		}
	}
	session("before", "bob", "h1", -2*time.Hour, -time.Hour)
	session("open", "bob", "h1", -time.Hour, 0)
	session("during", "bob", "h2", 10*time.Minute, 20*time.Minute)
	session("other", "ann", "h1", 10*time.Minute, 20*time.Minute)
	session("after", "bob", "h1", 90*time.Minute, 0)
	if _, err := e.st.DB().Exec(`INSERT INTO recordings (id, session_id, policy, state) VALUES ('rec', 'during', 'output', 'local')`); err != nil {
		t.Fatal(err)
	}

	first := e.breaks(Grant{Login: "root"}, "h1", "h2")
	e.clock.Advance(time.Minute)
	second := e.breaks(Grant{Login: "root"}, "h1")
	list, total, err := e.svc.Reviews(ctx, true)
	if err != nil || total != 2 || len(list) != 2 || list[0].ID != first.ID || list[1].ID != second.ID {
		t.Fatalf("open reviews = %+v, %d, %v", list, total, err)
	}
	if r := list[0]; r.Username != "bob" || r.Reason != "the disk is full" || r.TokenName != "laptop" || len(r.Hosts) != 2 || r.Hosts[1].Name != "h2" ||
		!r.EndedAt.IsZero() || r.Outcome != "" {
		t.Errorf("review = %+v", r)
	}
	complete := func(by, id, outcome, notes string) (Review, error) {
		return e.svc.CompleteReview(ctx, e.users[by], id, outcome, notes)
	}
	if _, err := complete("u1", first.ID, OutcomeJustified, ""); !errors.Is(err, ErrGrantRuns) {
		t.Errorf("while it runs: %v", err)
	}
	e.clock.Advance(2 * time.Hour)
	for name, tc := range map[string]struct {
		by, id, outcome, notes, want string
	}{
		"no admin":     {"ann", first.ID, OutcomeJustified, "", ErrForbidden.Error()},
		"outcome":      {"u1", first.ID, "fine", "", "outcome: must be"},
		"no notes":     {"u1", first.ID, OutcomeNotJustified, " ", "say why"},
		"long notes":   {"u1", first.ID, OutcomeJustified, strings.Repeat("a", MaxNotes+1), "notes: must be"},
		"escape codes": {"u1", first.ID, OutcomeJustified, "a\x1b[1m", "notes: must be"},
		"unknown":      {"u1", "gone", OutcomeJustified, "", ErrNotFound.Error()},
	} {
		if _, err := complete(tc.by, tc.id, tc.outcome, tc.notes); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	r, err := complete("u1", first.ID, OutcomeNotJustified, "use the runbook\nnext time")
	if err != nil || r.Outcome != OutcomeNotJustified || r.ReviewerName != "ada" || r.CompletedAt.IsZero() || !r.EndedAt.Equal(first.ExpiresAt) {
		t.Fatalf("completed = %+v, %v", r, err)
	}
	var ids []string
	for _, x := range r.Sessions {
		ids = append(ids, x.ID)
	}
	if got := strings.Join(ids, " "); got != "open during" || r.Sessions[1].RecordingID != "rec" || r.MoreSessions != 0 {
		t.Errorf("sessions %q: %+v", got, r.Sessions)
	}
	if _, err := complete("u1", first.ID, OutcomeJustified, ""); !errors.Is(err, ErrReviewDone) {
		t.Errorf("a second time: %v", err)
	}
	if list, total, err := e.svc.Reviews(ctx, false); err != nil || total != 1 || len(list) != 1 || list[0].Notes != "use the runbook\nnext time" {
		t.Errorf("completed reviews = %+v, %d, %v", list, total, err)
	}
	if a := e.actions(); a[len(a)-1] != "breakglass.review" {
		t.Errorf("audited %q", a)
	}
}

// TestReviewEnds checks when a reviewed grant counts as over.
func TestReviewEnds(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	p := e.profile("web", glass)
	e.agentHost("h1", "h1", p.ID, map[string]string{"env": "prod"})
	revoked, shortened := e.breaks(Grant{Login: "root"}, "h1"), e.breaks(Grant{Login: "root"}, "h1")
	e.clock.Advance(10 * time.Minute)
	if _, err := e.svc.RevokeGrant(ctx, e.users["bob"], revoked.ID); err != nil {
		t.Fatal(err)
	}
	spec := hspec(t, strings.TrimSuffix(glass, "}")+`,"jit_max_duration":"5m"}`)
	if _, err := e.svc.UpdateProfile(ctx, "u1", p.ID, ProfileChange{Spec: &spec}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.EndGrants(ctx); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]time.Duration{revoked.ID: 10 * time.Minute, shortened.ID: 5 * time.Minute} {
		if r, err := e.svc.Review(ctx, id); err != nil || !r.EndedAt.Equal(start.Add(want)) {
			t.Errorf("over at %v, want after %v, %v", r.EndedAt, want, err)
		}
	}
}

// TestOwnReview checks that an admin reviews their own use only while
// they are the only one.
func TestOwnReview(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	p := e.profile("web", glass)
	e.agentHost("h1", "h1", p.ID, map[string]string{"env": "prod"})
	g := e.breaks(Grant{Login: "root"}, "h1")
	e.clock.Advance(time.Hour)
	bob := e.users["bob"]
	bob.Admin = true
	e.users["bob"] = bob
	if _, err := e.svc.CompleteReview(ctx, bob, g.ID, OutcomeJustified, ""); !errors.Is(err, ErrOwnReview) {
		t.Errorf("with another admin: %v", err)
	}
	e.creator = func(context.Context, string) (Caller, bool, error) { return Caller{}, false, errors.New("boom") }
	if _, err := e.svc.CompleteReview(ctx, bob, g.ID, OutcomeJustified, ""); !isBoom(err) {
		t.Errorf("without users: %v", err)
	}
	e.creator = func(_ context.Context, id string) (Caller, bool, error) { return e.users[id], true, nil }
	ada := e.users["u1"]
	ada.Admin = false
	e.users["u1"] = ada
	if r, err := e.svc.CompleteReview(ctx, bob, g.ID, OutcomeJustified, ""); err != nil || r.ReviewerID != "bob" {
		t.Errorf("as the only admin: %+v, %v", r, err)
	}
}

// TestReviewFailures checks that a review that can't be read fails.
func TestReviewFailures(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	p := e.profile("web", glass)
	e.agentHost("h1", "h1", p.ID, map[string]string{"env": "prod"})
	g := e.breaks(Grant{Login: "root"}, "h1")
	e.clock.Advance(time.Hour)
	for _, table := range []string{"breakglass_reviews", "access_grant_hosts", "sessions", "users", "audit_events"} {
		if _, err := e.st.DB().Exec(`ALTER TABLE ` + table + ` RENAME TO gone`); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.CompleteReview(ctx, admin, g.ID, OutcomeJustified, ""); err == nil {
			t.Errorf("completed without %s", table)
		}
		if _, _, err := e.svc.Reviews(ctx, true); (err == nil) != (table == "audit_events") {
			t.Errorf("listed without %s: %v", table, err)
		}
		if _, err := e.st.DB().Exec(`ALTER TABLE gone RENAME TO ` + table); err != nil {
			t.Fatal(err)
		}
	}
	if r, err := e.svc.Review(ctx, g.ID); err != nil || r.Outcome != "" {
		t.Errorf("after the failures: %+v, %v", r, err)
	}
	if err := e.st.Tx(ctx, func(tx *sql.Tx) error { return openReviewTx(ctx, tx, g.ID, "again", "") }); err == nil {
		t.Error("two reviews of a grant")
	}
}
