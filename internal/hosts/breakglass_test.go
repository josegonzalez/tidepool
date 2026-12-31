package hosts

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/events"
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
		!r.EndedAt.IsZero() || r.Outcome != "" || r.SessionCount != 0 {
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
	if got := strings.Join(ids, " "); got != "open during" || r.Sessions[1].RecordingID != "rec" || r.SessionCount != 2 || r.OpenSessions != 1 {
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
	// Revoking one that lapsed, for what goes on, doesn't move its end.
	if _, err := e.st.DB().Exec(`UPDATE access_grants SET revoked_at = ? WHERE id = ?`, start.Add(10*time.Minute), shortened.ID); err != nil {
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
	for who, want := range map[string]bool{"bob": false, "ann": true} {
		if may, err := e.svc.MayReview(ctx, bob, who); err != nil || may != want {
			t.Errorf("may review %s's = %v, %v", who, may, err)
		}
	}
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
	// What happened to the other admins is in the review: the times of each
	// way closest to the grant, and nothing from long before or about bob.
	lose := func(at time.Duration, action, id, name, details string) {
		t.Helper()
		if _, err := e.st.DB().Exec(`INSERT INTO audit_events (at, actor_kind, actor_id, actor_name, action, outcome, target_type, target_id, target_name, details)
			VALUES (?, 'user', 'bob', 'bob', ?, 'success', 'user', ?, ?, ?)`, start.Add(at), action, id, name, details); err != nil {
			t.Fatal(err)
		}
	}
	const demoted, disabled = `{"before":{"role":"admin"},"after":{"role":"developer"}}`, `{"admin_lost":true}`
	lose(-31*24*time.Hour, "user.update", "u0", "old", demoted)
	lose(-20*24*time.Hour, "user.update", "u1", "ada", demoted)
	lose(-time.Minute, "user.update", "u1", "ada", demoted)
	lose(time.Minute, "user.update", "u1", "ada", demoted)
	lose(2*time.Minute, "user.update", "u1", "ada", demoted)
	lose(2*time.Minute, "user.update", "u3", "promoted", `{"before":{"role":"developer"},"after":{"role":"admin"}}`)
	lose(3*time.Minute, "user.disable", "u2", "cy", disabled)
	lose(3*time.Minute, "user.disable", "ann", "ann", `{}`)
	lose(4*time.Minute, "user.proxy_unlink", "u2", "cy", disabled)
	lose(4*time.Minute, "user.update", "bob", "bob", demoted)
	r, err := e.svc.CompleteReview(ctx, bob, g.ID, OutcomeJustified, "")
	if err != nil || r.ReviewerID != "bob" {
		t.Fatalf("as the only admin: %+v, %v", r, err)
	}
	var lost []string
	for _, a := range r.AdminsLost {
		lost = append(lost, a.Username+" "+a.How+" by "+a.ByName+" after "+a.At.Sub(start).String())
	}
	if got := strings.Join(lost, ", "); got != "ada demoted by bob after -1m0s, ada demoted by bob after 1m0s, cy disabled by bob after 3m0s, cy unlinked by bob after 4m0s" {
		t.Errorf("admins lost = %s", got)
	}
	var details string
	if err := e.st.DB().QueryRow(`SELECT details FROM audit_events WHERE action = 'breakglass.review'`).Scan(&details); err != nil ||
		!strings.Contains(details, `"admins_lost"`) || !strings.Contains(details, `"open_sessions":0`) {
		t.Errorf("audited %s, %v", details, err)
	}
	// What comes after the review was completed isn't.
	e.clock.Advance(time.Hour)
	lose(90*time.Minute, "user.disable", "u4", "eve", disabled)
	if r, err := e.svc.Review(ctx, g.ID); err != nil || len(r.AdminsLost) != 4 {
		t.Errorf("read again: %+v, %v", r.AdminsLost, err)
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
		if _, _, err := e.svc.Reviews(ctx, true); (err == nil) != (table == "audit_events" || table == "sessions") {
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

// glassEnv is a requestEnv whose bob may break glass on h1 and h2 of the
// profile web, but not on h3 of another.
func glassEnv(t *testing.T) *requestEnv {
	e := newRequestEnv(t)
	bob := e.users["bob"]
	bob.Perms.BreakGlass = true
	e.users["bob"] = bob
	p := e.profile("web", strings.TrimSuffix(glass, "}")+`,"jit_max_duration":"2h","recording":"off"}`)
	for _, id := range []string{"h1", "h2"} {
		e.agentHost(id, id, p.ID, map[string]string{"env": "prod"})
	}
	e.jitHosts("strict", ``, "h3")
	return e
}

func (e *requestEnv) glass(who string, n NewRequest) (Use, error) {
	if n.Duration == 0 {
		n.Duration = time.Hour
	}
	if n.Reason == "" {
		n.Reason = "the disk is full"
	}
	return e.svc.BreakGlass(context.Background(), e.users[who], n, "")
}

// TestBreakGlass follows a use of break-glass from its alert to what its
// user sees of the review.
func TestBreakGlass(t *testing.T) {
	t.Parallel()
	e := glassEnv(t)
	ctx := context.Background()
	e.svc.SetFeed(activity.New(activity.Options{Store: e.st, Hub: events.New(events.Options{Clock: e.clock}), Clock: e.clock}))
	var told, changed []string
	e.svc.OnBreakGlass(func(id string) { told = append(told, id) })
	e.svc.OnAccess(func(id string) { changed = append(changed, id) })
	if _, err := e.st.DB().Exec(`INSERT INTO api_tokens (id, user_id, name, token_hash, prefix, scope, created_by, created_at, expires_at)
		VALUES ('t1', 'bob', 'laptop', 'x', 'x', 'vm_control', 'bob', ?, ?)`, start, start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	u, err := e.svc.BreakGlass(ctx, e.users["bob"], NewRequest{Labels: map[string]string{"env": "prod"}, Login: "root", Duration: time.Hour, Reason: " the disk is full "}, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Hosts) != 2 || u.Hosts[0].Name != "h1" || u.Hidden != 0 || u.Reason != "the disk is full" || !u.EndedAt.IsZero() || u.Outcome != "" ||
		!u.ExpiresAt.Equal(start.Add(time.Hour)) || u.Selector["env"] != "prod" {
		t.Errorf("use = %+v", u)
	}
	if !e.allows("h1", "root") || !e.allows("h2", "root") || e.allows("h3", "root") {
		t.Error("the grant is not for h1 and h2 alone")
	}
	if len(told) != 1 || told[0] != u.ID || strings.Join(changed, " ") != "h1 h2" {
		t.Errorf("told %q and %q", told, changed)
	}
	if a := e.actions(); strings.Join(a[len(a)-2:], " ") != "access.grant breakglass.use" {
		t.Errorf("audited %q", a)
	}
	var owner, summary string
	if err := e.st.DB().QueryRow(`SELECT owner_id, summary FROM activity_events`).Scan(&owner, &summary); err != nil || owner != "bob" ||
		summary != `bob gave themselves root for 1h0m0s on h1 and 1 more with the API token "laptop": "the disk is full"` {
		t.Errorf("feed: %q, %q, %v", owner, summary, err)
	}
	if s, glass, err := e.svc.SessionSettings(ctx, "bob", "h1", "root"); err != nil || !glass || s.Recording != "output_input" {
		t.Errorf("recording %q, %v", s.Recording, err)
	}
	if _, _, err := e.svc.SessionSettings(ctx, "bob", "h1", "deploy"); err == nil {
		t.Error("a session as a login they don't have")
	}
	if _, _, err := e.svc.SessionSettings(ctx, "gone", "h1", "root"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a session of nobody: %v", err)
	}

	e.clock.Advance(time.Hour)
	if _, err := e.svc.CompleteReview(ctx, e.users["u1"], u.ID, OutcomeNotJustified, "use the runbook"); err != nil {
		t.Fatal(err)
	}
	// bob sees only h1 now.
	if _, err := e.st.DB().Exec(`UPDATE host_labels SET value = 'dev' WHERE host_id = 'h2'`); err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.BreakGlassUses(ctx, e.users["bob"])
	if err != nil || len(list) != 1 || list[0].Outcome != OutcomeNotJustified || list[0].CompletedAt.IsZero() || !list[0].EndedAt.Equal(u.ExpiresAt) ||
		len(list[0].Hosts) != 1 || list[0].Hidden != 1 {
		t.Errorf("uses = %+v, %v", list, err)
	}
	if list, err := e.svc.BreakGlassUses(ctx, e.users["u1"]); err != nil || len(list) != 0 {
		t.Errorf("another's uses = %+v, %v", list, err)
	}
}

// TestBreakGlassRefused checks what nobody can give themselves.
func TestBreakGlassRefused(t *testing.T) {
	t.Parallel()
	e := glassEnv(t)
	open := e.profile("open", `{"login_mode":"both","sudo":true,"breakglass":true}`)
	e.agentHost("h4", "h4", open.ID, map[string]string{"env": "prod"})
	for name, tc := range map[string]struct {
		who  string
		n    NewRequest
		want string
	}{
		"no reason":            {"bob", NewRequest{Host: "h1", Login: "root", Reason: " "}, "reason: must be"},
		"too long":             {"bob", NewRequest{Host: "h1", Login: "root", Duration: 3 * time.Hour}, "allows at most 2h"},
		"no permission":        {"ann", NewRequest{Host: "h1", Login: "root"}, ErrCantBreakGlass.Error()},
		"the profile":          {"bob", NewRequest{Host: "h3", Login: "root"}, ErrCantBreakGlass.Error()},
		"a login not named":    {"bob", NewRequest{Host: "h1", Login: "postgres"}, ErrCantBreakGlass.Error()},
		"a host there isn't":   {"bob", NewRequest{Host: "h9", Login: "root"}, ErrCantBreakGlass.Error()},
		"a user there isn't":   {"zed", NewRequest{Host: "h1", Login: "root"}, ErrCantBreakGlass.Error()},
		"what an admin has":    {"u1", NewRequest{Host: "h4", Login: "root"}, ErrHaveAccess.Error()},
		"their account's sudo": {"u1", NewRequest{Host: "h4", Login: "@self", Sudo: true}, ErrHaveAccess.Error()},
	} {
		e.users["zed"] = Caller{}
		if _, err := e.glass(tc.who, tc.n); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	if list, total, err := e.svc.Reviews(context.Background(), true); err != nil || total != 0 || len(list) != 0 {
		t.Errorf("reviews of nothing: %+v, %v", list, err)
	}
	// An admin needs no permission, and gives themselves any login.
	if u, err := e.glass("u1", NewRequest{Host: "h1", Login: "postgres"}); err != nil || len(u.Hosts) != 1 {
		t.Errorf("an admin: %+v, %v", u, err)
	}
	// Not as an admin, as with a vm_control token.
	ada := e.users["u1"]
	ada.Admin = false
	if _, err := e.svc.BreakGlass(context.Background(), ada, NewRequest{Host: "h1", Login: "root", Reason: "x", Duration: time.Hour}, ""); !errors.Is(err, ErrCantBreakGlass) {
		t.Errorf("an admin who doesn't act as one: %v", err)
	}
	ls, err := e.svc.CallerLogins(context.Background(), e.users["bob"], []Host{e.host("h1"), e.host("h3")})
	if err != nil || !ls[0].BreakGlass || ls[1].BreakGlass || len(ls[1].Requests) == 0 {
		t.Errorf("logins = %+v, %v", ls, err)
	}
}

// host reads the host with the id.
func (e *requestEnv) host(id string) Host {
	e.t.Helper()
	h, err := getHost(context.Background(), e.st.ReadDB(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return h
}

// TestCheckBreakGlass checks that it says what BreakGlass would do.
func TestCheckBreakGlass(t *testing.T) {
	t.Parallel()
	e := glassEnv(t)
	bob := e.users["bob"]
	bob.Perms.HostLogins = []permissions.HostLogin{{Labels: permissions.Labels{"env": "prod"}, Logins: []string{"root"}}}
	e.users["bob"] = bob
	e.agentHost("h4", "h4", e.profile("standing", `{"login_mode":"mapped","breakglass":true}`).ID, map[string]string{"env": "prod"})
	check := func(n NewRequest) (string, error) {
		n.Duration, n.Reason = time.Hour, "x"
		hs, err := e.svc.CheckBreakGlass(context.Background(), Caller{UserID: "bob"}, n)
		var out []string
		for _, h := range hs {
			out = append(out, fmt.Sprintf("%s %s %v", h.ID, h.Name, h.Has))
		}
		return strings.Join(out, ", "), err
	}
	before := len(e.actions())
	prod := permissions.Labels{"env": "prod"}
	// h4 allows standing access, by which bob has root there.
	if got, err := check(NewRequest{Labels: prod, Login: "root"}); err != nil || got != "h1 h1 false, h2 h2 false, h4 h4 true" {
		t.Errorf("hosts = %q, %v", got, err)
	}
	// Only what the user was shown, however many match since.
	if got, err := check(NewRequest{Labels: prod, Login: "root", HostIDs: []string{"h2", "h3"}}); err != nil || got != "h2 h2 false" {
		t.Errorf("of the hosts shown = %q, %v", got, err)
	}
	if _, err := check(NewRequest{Labels: prod, Login: "root", HostIDs: []string{}}); !errors.Is(err, ErrCantBreakGlass) {
		t.Errorf("of no hosts shown = %v", err)
	}
	if _, err := check(NewRequest{Labels: prod, Login: "root", HostIDs: make([]string, MaxRequestHosts+1)}); err == nil {
		t.Error("too many hosts shown")
	}
	if _, err := check(NewRequest{Host: "h4", Login: "root"}); !errors.Is(err, ErrHaveAccess) {
		t.Errorf("what they have = %v", err)
	}
	if _, err := check(NewRequest{Host: "h1", Login: "root", Sudo: true}); err == nil {
		t.Error("sudo for root")
	}
	if _, err := check(NewRequest{Host: "h1", Login: "nobody"}); !errors.Is(err, ErrCantBreakGlass) {
		t.Errorf("what they can't ask for = %v", err)
	}
	if len(e.actions()) != before {
		t.Errorf("a check is audited: %q", e.actions()[before:])
	}
}

// TestBreakGlassAnHour checks that breaking glass in a loop ends.
func TestBreakGlassAnHour(t *testing.T) {
	t.Parallel()
	e := glassEnv(t)
	for i := range MaxBreakGlassAnHour {
		if _, err := e.glass("bob", NewRequest{Host: "h1", Login: "root"}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			e.clock.Advance(10 * time.Minute)
		}
	}
	_, err := e.glass("bob", NewRequest{Host: "h1", Login: "root"})
	if often, ok := errors.AsType[*TooOftenError](err); !ok || often.Wait != 50*time.Minute || often.Most != MaxBreakGlassAnHour {
		t.Fatalf("one more = %v", err)
	}
	if _, err := e.glass("u1", NewRequest{Host: "h1", Login: "root"}); err != nil {
		t.Errorf("another user: %v", err)
	}
	e.clock.Advance(50 * time.Minute)
	if _, err := e.glass("bob", NewRequest{Host: "h1", Login: "root"}); err != nil {
		t.Error(err)
	}
}

// TestBreakGlassFailures checks that no access is given without its review
// and alert.
func TestBreakGlassFailures(t *testing.T) {
	t.Parallel()
	e := glassEnv(t)
	ctx := context.Background()
	e.svc.SetFeed(activity.New(activity.Options{Store: e.st, Hub: events.New(events.Options{Clock: e.clock}), Clock: e.clock}))
	n := NewRequest{Host: "h1", Login: "root", Duration: time.Hour, Reason: "x"}
	none := func(what string) {
		t.Helper()
		var left int
		if err := e.st.DB().QueryRow(`SELECT count(*) FROM access_grants`).Scan(&left); err != nil || left != 0 {
			t.Errorf("%s: %d grants, %v", what, left, err)
		}
	}
	if _, err := e.svc.BreakGlass(ctx, e.users["bob"], n, "gone"); err == nil {
		t.Error("with a token there isn't")
	}
	none("without its token")
	for _, table := range []string{"breakglass_reviews", "activity_events", "audit_events", "host_accounts", "host_profiles", "users"} {
		if _, err := e.st.DB().Exec(`ALTER TABLE ` + table + ` RENAME TO away`); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.BreakGlass(ctx, e.users["bob"], n, ""); err == nil {
			t.Errorf("without %s", table)
		}
		if _, err := e.st.DB().Exec(`ALTER TABLE away RENAME TO ` + table); err != nil {
			t.Fatal(err)
		}
		none("without " + table)
	}
	e.creator = func(context.Context, string) (Caller, bool, error) { return Caller{}, false, errors.New("boom") }
	if _, err := e.svc.BreakGlass(ctx, e.users["bob"], n, ""); !isBoom(err) {
		t.Errorf("without users: %v", err)
	}
	if _, err := e.svc.BreakGlassUses(ctx, e.users["bob"]); !isBoom(err) {
		t.Errorf("uses without users: %v", err)
	}
}

// TestReviewSessions: however many forwards and file transfers a user made
// first, their review begins with what was recorded, says how many of each
// kind it leaves out, and pages through all of them.
func TestReviewSessions(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := t.Context()
	p := e.profile("web", glass)
	e.agentHost("h1", "h1", p.ID, map[string]string{"env": "prod"})
	g := e.breaks(Grant{Login: "root"}, "h1")
	var want []string
	seq := 0
	add := func(n int, kind string, transfer any, recorded bool) (ids []string) {
		t.Helper()
		err := e.st.Tx(ctx, func(tx *sql.Tx) error {
			for range n {
				seq++
				id := fmt.Sprintf("s%d", seq)
				if _, err := tx.Exec(`INSERT INTO sessions (id, seq, target_kind, target_id, user_id, login, kind, path, started_at, ended_at, transfer) VALUES (?, ?, 'host', 'h1', 'bob', 'root', ?, 'gateway', ?, ?, ?)`,
					id, seq, kind, g.StartsAt, g.StartsAt.Add(time.Second), transfer); err != nil {
					return err
				}
				if recorded {
					if _, err := tx.Exec(`INSERT INTO recordings (id, session_id, policy, state) VALUES (?, ?, 'output_input', 'local')`, "r"+id, id); err != nil {
						return err
					}
				}
				ids = append(ids, id)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	forwards := append(add(120, "forward", nil, false), add(5, "agent", nil, false)...)
	transfers := append(add(110, "exec", "scp", false), add(1, "sftp", "sftp", false)...)
	want = append(want, add(1, "ssh", nil, true)...)
	want = append(want, add(1, "exec", "rsync", true)...)
	want = append(want, add(1, "exec", nil, false)...)
	want = append(append(want, transfers...), forwards...)
	ids := func(list []ReviewSession) (out []string) {
		for _, x := range list {
			out = append(out, x.ID)
		}
		return out
	}

	r, err := e.svc.Review(ctx, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(r.Sessions); !slices.Equal(got, want[:100]) || r.SessionCount != len(want) || r.NotShown != (SessionCounts{Transfers: 14, Forwards: 125}) {
		t.Errorf("%d sessions, %+v not shown: %v", r.SessionCount, r.NotShown, got)
	}
	rest, next, err := e.svc.ReviewSessions(ctx, g.ID, r.NextSessions, MaxSessionsPage)
	if got := ids(rest); err != nil || next != "" || !slices.Equal(got, want[100:]) {
		t.Errorf("the others = %v, %q, %v", got, next, err)
	}
	// Pages end within a kind and between two of them.
	for _, limit := range []int{1, 3, 57, 114, 200} {
		var got []string
		cursor, pages := "", 0
		for {
			list, next, err := e.svc.ReviewSessions(ctx, g.ID, cursor, limit)
			if err != nil || len(list) == 0 || len(list) > limit {
				t.Fatalf("a page of %d has %d: %v", limit, len(list), err)
			}
			got, pages, cursor = append(got, ids(list)...), pages+1, next
			if next == "" {
				break
			}
		}
		if !slices.Equal(got, want) || pages != (len(want)+limit-1)/limit {
			t.Errorf("%d pages of %d = %v", pages, limit, got)
		}
	}

	bad := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for _, cursor := range []string{"!", bad("x"), bad("3.1"), bad("-1.1"), bad("0.0"), bad("0.01"), bad("0.1 ")} {
		if _, _, err := e.svc.ReviewSessions(ctx, g.ID, cursor, 1); err == nil || !strings.Contains(err.Error(), "cursor: ") {
			t.Errorf("the cursor %q: %v", cursor, err)
		}
	}
	for _, limit := range []int{0, MaxSessionsPage + 1} {
		if _, _, err := e.svc.ReviewSessions(ctx, g.ID, "", limit); err == nil || !strings.Contains(err.Error(), "limit: ") {
			t.Errorf("a limit of %d: %v", limit, err)
		}
	}
	if _, _, err := e.svc.ReviewSessions(ctx, "gone", "", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("no review: %v", err)
	}
	e.clock.Advance(24 * time.Hour)
	done, err := e.svc.CompleteReview(ctx, e.users["u1"], g.ID, OutcomeJustified, "")
	if err != nil || done.NotShown != r.NotShown || done.NextSessions != r.NextSessions || len(done.Sessions) != 100 {
		t.Errorf("completed = %+v, %v", done.NotShown, err)
	}
}

// TestGlassLineSaysThatItIsCut: the feed's line for a break-glass use has the
// start of a reason that is too long for it, whole escapes only, and says so.
func TestGlassLineSaysThatItIsCut(t *testing.T) {
	t.Parallel()
	e := glassEnv(t)
	e.svc.SetFeed(activity.New(activity.Options{Store: e.st, Hub: events.New(events.Options{Clock: e.clock}), Clock: e.clock}))
	now := e.clock.Now()
	if _, err := e.st.DB().Exec(`INSERT INTO api_tokens (id, user_id, name, token_hash, prefix, scope, created_by, created_at, expires_at)
		VALUES ('t1', 'bob', ?, 'x', 'x', 'vm_control', 'bob', ?, ?)`, strings.Repeat("\u202e", 100), now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.BreakGlass(t.Context(), e.users["bob"], NewRequest{Labels: map[string]string{"env": "prod"}, Login: "root", Duration: time.Hour,
		Reason: "case" + strings.Repeat("\u200b", 100) + "end"}, "t1"); err != nil {
		t.Fatal(err)
	}
	var line string
	if err := e.st.DB().QueryRow(`SELECT summary FROM activity_events WHERE action = 'breakglass.use'`).Scan(&line); err != nil {
		t.Fatal(err)
	}
	if len(line) > activity.MaxSummary || !regexp.MustCompile(`with the API token "(\\u202e)+"\.\.\.: "case(\\u200b)+"\.\.\.$`).MatchString(line) {
		t.Errorf("%d bytes: %s", len(line), line)
	}
}

// TestGlassLineKeepsWords: the feed's line has a reason's words as they were
// typed, and no more blank space than elsewhere.
func TestGlassLineKeepsWords(t *testing.T) {
	t.Parallel()
	e := glassEnv(t)
	e.svc.SetFeed(activity.New(activity.Options{Store: e.st, Hub: events.New(events.Options{Clock: e.clock}), Clock: e.clock}))
	if _, err := e.svc.BreakGlass(t.Context(), e.users["bob"], NewRequest{Labels: map[string]string{"env": "prod"}, Login: "root", Duration: time.Hour,
		Reason: "می\u200cخواهم" + strings.Repeat(" ", 80) + "end"}, ""); err != nil {
		t.Fatal(err)
	}
	var line string
	if err := e.st.DB().QueryRow(`SELECT summary FROM activity_events WHERE action = 'breakglass.use'`).Scan(&line); err != nil {
		t.Fatal(err)
	}
	// 64 escapes don't fit after the names, so the line says it is cut.
	if want := `: "` + "می\u200cخواهم" + strings.Repeat(" ", 16) + `\u0020`; len(line) > activity.MaxSummary || !strings.Contains(line, want) || strings.Contains(line, `\u200c`) {
		t.Errorf("%d bytes: %s, want %s in it", len(line), line, want)
	}
}
