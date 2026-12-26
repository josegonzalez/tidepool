package hosts

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// requestEnv is an env with bob, who may ask for logins on hosts with
// env=prod, and the approvers ann and al for those and dev for env=dev.
type requestEnv struct {
	*env
	users map[string]Caller
}

func newRequestEnv(t *testing.T) *requestEnv {
	t.Helper()
	e := &requestEnv{env: newEnv(t)}
	approves := func(env string) permissions.Permissions {
		return permissions.Permissions{ApproveAccess: []permissions.ApproveAccess{{Labels: permissions.Labels{"env": env}}}}
	}
	e.users = map[string]Caller{
		"u1":  {UserID: "u1", Admin: true, Login: "ada", UID: 10000, GID: 10000},
		"bob": {UserID: "bob", Login: "bob", UID: 10001, GID: 10001, Perms: asks("env", "prod")},
		"ann": {UserID: "ann", Perms: approves("prod")},
		"al":  {UserID: "al", Perms: approves("prod")},
		"dev": {UserID: "dev", Perms: approves("dev")},
	}
	e.creator = func(_ context.Context, id string) (Caller, bool, error) {
		c, ok := e.users[id]
		return c, ok, nil
	}
	for i, id := range []string{"bob", "ann", "al", "dev"} {
		if _, err := e.st.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
			VALUES (?, ?, 'developer', 'builtin', 0, ?, ?, ?)`, id, id, 10001+i, 10001+i, start); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *requestEnv) ask(n NewRequest) Request {
	e.t.Helper()
	if n.Duration == 0 {
		n.Duration = 2 * time.Hour
	}
	n.Reason = "INC-412"
	r, err := e.svc.RequestAccess(context.Background(), e.users["bob"], n)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *requestEnv) decide(who, id, decision string) (Request, error) {
	e.t.Helper()
	return e.svc.Decide(context.Background(), e.users[who], id, decision, "because", nil)
}

func (e *requestEnv) allows(host, login string) bool {
	e.t.Helper()
	a, err := e.svc.Access(context.Background(), "bob", host)
	if err != nil {
		e.t.Fatal(err)
	}
	return a.Allows(login)
}

// jitHosts makes hosts of a profile that needs approvals, with env=prod.
func (e *requestEnv) jitHosts(profile, more string, ids ...string) Profile {
	e.t.Helper()
	p := e.profile(profile, strings.TrimSuffix(jitOnly, "}")+more+"}")
	for _, id := range ids {
		e.agentHost(id, id, p.ID, map[string]string{"env": "prod"})
	}
	return p
}

// TestRequestApproved follows a request through two approvals to its
// grant, and checks who sees it.
func TestRequestApproved(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	e.jitHosts("web", `,"approvals_required":2`, "h1")
	var told int
	e.svc.OnRequest(func(string) { told++ })
	r := e.ask(NewRequest{Host: "H1", Login: "@self", Sudo: true})
	if r.State != RequestPending || r.CanDecide || len(r.Hosts) != 1 || r.Hosts[0].Needs != 2 || r.Hosts[0].Lapsed != "" || r.Username != "bob" {
		t.Fatalf("request = %+v", r)
	}
	for who, sees := range map[string]bool{"u1": true, "bob": true, "ann": true, "dev": false, "nobody": false} {
		c := e.users[who]
		if _, err := e.svc.AccessRequest(ctx, c, r.ID); (err == nil) != sees || err != nil && !errors.Is(err, ErrNotFound) {
			t.Errorf("%s sees it: %v", who, err)
		}
		if list, err := e.svc.Requests(ctx, c); err != nil || len(list) != map[bool]int{true: 1}[sees] {
			t.Errorf("%s lists %d, %v", who, len(list), err)
		}
	}
	if _, err := e.decide("bob", r.ID, DecisionApprove); !errors.Is(err, ErrOwnRequest) {
		t.Errorf("approving one's own = %v", err)
	}
	if _, err := e.decide("dev", r.ID, DecisionApprove); !errors.Is(err, ErrNotFound) {
		t.Errorf("someone else's approval = %v", err)
	}
	// The same person twice is one approver.
	for range 2 {
		got, err := e.decide("ann", r.ID, DecisionApprove)
		if err != nil || got.State != RequestPending || got.Hosts[0].Has != 1 {
			t.Fatalf("ann's approval = %+v, %v", got, err)
		}
	}
	// Ann may no longer approve, so al's is the only one that counts.
	ann := e.users["ann"]
	e.users["ann"] = Caller{UserID: "ann"}
	if got, err := e.decide("al", r.ID, DecisionApprove); err != nil || got.State != RequestPending || got.Hosts[0].Has != 1 {
		t.Fatalf("al's approval = %+v, %v", got, err)
	}
	if _, err := e.decide("ann", r.ID, DecisionApprove); !errors.Is(err, ErrForbidden) {
		t.Errorf("an approver who may no longer = %v", err)
	}
	if e.allows("h1", "bob") {
		t.Fatal("bob has access before the second approval")
	}
	e.users["ann"] = ann
	got, err := e.decide("ann", r.ID, DecisionApprove)
	if err != nil || got.State != RequestApproved || got.GrantID == "" || !e.allows("h1", "bob") {
		t.Fatalf("the second approval = %+v, %v", got, err)
	}
	// The grant outlives its approvers' role, and lasts from the approval.
	delete(e.users, "ann")
	e.clock.Advance(2*time.Hour - time.Second)
	if !e.allows("h1", "bob") {
		t.Error("the grant ended early")
	}
	e.clock.Advance(time.Second)
	if e.allows("h1", "bob") {
		t.Error("the grant didn't end")
	}
	if _, err := e.decide("al", r.ID, DecisionDeny); !errors.Is(err, ErrRequestOver) {
		t.Errorf("deciding again = %v", err)
	}
	if got := strings.Join(e.actions(), " "); !strings.Contains(got, "access.request access.approve access.approve access.approve access.approve access.grant") {
		t.Errorf("audited %s", got)
	}
	if told != 5 {
		t.Errorf("told %d times", told)
	}
}

// TestRequestForLabels checks which hosts a request for labels covers,
// with a profile of its own for each.
func TestRequestForLabels(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	web := e.jitHosts("web", ``, "h1", "h2")
	e.jitHosts("db", `,"approvers":["admins"]`, "h3")
	r := e.ask(NewRequest{Labels: map[string]string{"env": "prod"}, Login: "deploy"})
	// One that matches later isn't covered, and one that no longer does drops out.
	e.agentHost("h4", "h4", web.ID, map[string]string{"env": "prod"})
	if _, err := e.st.DB().Exec(`UPDATE host_labels SET value = 'dev' WHERE host_id = 'h2'`); err != nil {
		t.Fatal(err)
	}
	// Ann approves for her hosts, and sees no others' names.
	got, err := e.decide("ann", r.ID, DecisionApprove)
	if err != nil || got.State != RequestPending || len(got.Hosts) != 1 || got.Hosts[0].Host.ID != "h1" || got.Hidden != 2 {
		t.Fatalf("ann's view = %+v, %v", got, err)
	}
	// An admin's token that isn't one's doesn't approve as an admin.
	plain := e.users["u1"]
	plain.Admin = false
	if _, err := e.svc.Decide(ctx, plain, r.ID, DecisionApprove, "", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("an admin's plain token = %v", err)
	}
	if got, err = e.decide("u1", r.ID, DecisionApprove); err != nil || got.State != RequestApproved || len(got.Hosts) != 3 || got.Hosts[1].Lapsed == "" {
		t.Fatalf("the admin's approval = %+v, %v", got, err)
	}
	for host, want := range map[string]bool{"h1": true, "h3": true, "h4": false} {
		if e.allows(host, "deploy") != want {
			t.Errorf("%s: access isn't %v", host, want)
		}
	}
}

// TestRequestEnds checks the ways a request ends without a grant.
func TestRequestEnds(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	e.jitHosts("web", `,"approvals_required":2`, "h1")
	r := e.ask(NewRequest{Host: "h1", Login: "deploy"})
	if _, err := e.decide("ann", r.ID, DecisionApprove); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Decide(ctx, e.users["ann"], r.ID, DecisionDeny, " ", nil); err == nil {
		t.Error("denied without a reason")
	}
	if got, err := e.decide("ann", r.ID, DecisionDeny); err != nil || got.State != RequestDenied || got.Decisions[0].Reason != "because" || len(got.Decisions) != 1 {
		t.Errorf("denied after approving = %+v, %v", got, err)
	}
	r = e.ask(NewRequest{Host: "h1", Login: "deploy"})
	if _, err := e.svc.CancelRequest(ctx, e.users["ann"], r.ID); !errors.Is(err, ErrForbidden) {
		t.Errorf("cancelling another's = %v", err)
	}
	if got, err := e.svc.CancelRequest(ctx, e.users["bob"], r.ID); err != nil || got.State != RequestCancelled {
		t.Errorf("cancelled = %+v, %v", got, err)
	}
	if _, err := e.svc.CancelRequest(ctx, e.users["bob"], r.ID); !errors.Is(err, ErrRequestOver) {
		t.Errorf("cancelled again = %v", err)
	}
	r = e.ask(NewRequest{Host: "h1", Login: "deploy"})
	e.clock.Advance(RequestLasts)
	if got, err := e.svc.AccessRequest(ctx, e.users["bob"], r.ID); err != nil || got.State != RequestExpired {
		t.Errorf("after a day = %+v, %v", got, err)
	}
	if _, err := e.decide("ann", r.ID, DecisionApprove); !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrRequestOver) {
		t.Errorf("approving an expired one = %v", err)
	}
	for range 2 {
		if err := e.svc.expireRequests(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var by string
	if err := e.st.DB().QueryRow(`SELECT group_concat(actor_kind) FROM audit_events WHERE action = 'access.request_expire'`).Scan(&by); err != nil || by != "system" {
		t.Errorf("expiries audited by %q, %v", by, err)
	}
	// The login can't be had any more.
	r = e.ask(NewRequest{Host: "h1", Login: "root"})
	bob := e.users["bob"]
	bob.Perms = grants("env", "prod", "deploy")
	e.users["bob"] = bob
	if _, err := e.decide("ann", r.ID, DecisionApprove); !errors.Is(err, ErrRequestLapsed) || !strings.Contains(err.Error(), "may not ask for it") {
		t.Errorf("a login the user may no longer ask for = %v", err)
	}
}

// TestRequestRefused checks what can't be asked for.
func TestRequestRefused(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	e.jitHosts("web", ``, "h1", "h2")
	e.jitHosts("broken", `,"login_mode":"created"`, "h3")
	dev := e.jitHosts("dev", ``)
	e.agentHost("h5", "h5", dev.ID, map[string]string{"env": "dev"})
	for name, tc := range map[string]struct {
		n   NewRequest
		err error
		msg string
	}{
		"a login no set names":     {NewRequest{Host: "h1", Login: "backup"}, ErrCantRequest, ""},
		"a host they can't see":    {NewRequest{Host: "h5", Login: "deploy"}, ErrCantRequest, ""},
		"no such host":             {NewRequest{Host: "nope", Login: "deploy"}, ErrCantRequest, ""},
		"labels without hosts":     {NewRequest{Labels: map[string]string{"env": "dev"}, Login: "deploy"}, ErrCantRequest, ""},
		"not in the login mode":    {NewRequest{Host: "h3", Login: "deploy"}, ErrCantRequest, ""},
		"longer than allowed":      {NewRequest{Host: "h1", Login: "deploy", Duration: 9 * time.Hour}, nil, "duration: the profile of host h1 allows at most 8h"},
		"too short":                {NewRequest{Host: "h1", Login: "deploy", Duration: time.Second}, nil, "duration: must be at least 1m"},
		"sudo for a mapped login":  {NewRequest{Host: "h1", Login: "deploy", Sudo: true}, nil, "sudo: is for your own account only"},
		"no login":                 {NewRequest{Host: "h1"}, nil, "login: must be"},
		"no target":                {NewRequest{Login: "deploy"}, nil, "host: give a host or labels"},
		"both":                     {NewRequest{Host: "h1", Labels: map[string]string{"a": "b"}, Login: "deploy"}, nil, "host: give a host or labels"},
		"labels that can't be any": {NewRequest{Labels: map[string]string{"A B": "b"}, Login: "deploy"}, nil, "labels"},
	} {
		if tc.n.Duration == 0 {
			tc.n.Duration = time.Hour
		}
		tc.n.Reason = "x"
		_, err := e.svc.RequestAccess(ctx, e.users["bob"], tc.n)
		if tc.err != nil && !errors.Is(err, tc.err) || err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s = %v", name, err)
		}
	}
	for _, reason := range []string{"", "  ", "a\nb", strings.Repeat("x", MaxReason+1), "a\u202eb", "a\u2066b"} {
		if _, err := e.svc.RequestAccess(ctx, e.users["bob"], NewRequest{Host: "h1", Login: "deploy", Duration: time.Hour, Reason: reason}); err == nil {
			t.Errorf("the reason %q was taken", reason)
		}
	}
	// No second one that is the same, and no more than ten.
	n := NewRequest{Host: "h1", Login: "deploy", Reason: "x", Duration: time.Hour}
	e.ask(n)
	if _, err := e.svc.RequestAccess(ctx, e.users["bob"], n); !errors.Is(err, ErrSameRequest) {
		t.Errorf("the same again = %v", err)
	}
	if _, err := e.st.DB().Exec(`WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 9)
		INSERT INTO access_requests SELECT 'r' || x, user_id, login, sudo, label_selector, reason, duration_seconds, state, created_at, expires_at, decided_at, grant_id
		FROM access_requests, c`); err != nil {
		t.Fatal(err)
	}
	n.Host = "h2"
	if _, err := e.svc.RequestAccess(ctx, e.users["bob"], n); !errors.Is(err, ErrTooManyRequests) {
		t.Errorf("an eleventh = %v", err)
	}
}

// TestListGrants checks who sees a running grant, and where it counts.
func TestListGrants(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	web := e.jitHosts("web", `,"jit_max_duration":"4h"`, "h1", "h2")
	e.jitHosts("db", ``, "h3")
	r := e.ask(NewRequest{Labels: map[string]string{"env": "prod"}, Login: "@self", Sudo: true})
	if r, err := e.decide("ann", r.ID, DecisionApprove); err != nil || r.State != RequestApproved {
		t.Fatalf("approved = %+v, %v", r, err)
	}
	seen := func(who string) string {
		t.Helper()
		list, err := e.svc.Grants(ctx, e.users[who])
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, g := range list {
			for _, h := range g.Hosts {
				out = append(out, g.Username+"@"+h.Name+" "+h.EndsAt.Sub(start).String())
			}
		}
		return strings.Join(out, ", ")
	}
	check := func(when, want string) {
		t.Helper()
		for who, sees := range map[string]string{"bob": want, "ann": want, "u1": want, "dev": ""} {
			if got := seen(who); got != sees {
				t.Errorf("%s, %s sees %q, want %q", when, who, got, sees)
			}
		}
	}
	check("at first", "bob@h1 2h0m0s, bob@h2 2h0m0s, bob@h3 2h0m0s")
	spec := hspec(t, strings.TrimSuffix(jitOnly, "}")+`,"jit_max_duration":"1h"}`)
	if _, err := e.svc.UpdateProfile(ctx, "u1", web.ID, ProfileChange{Spec: &spec}); err != nil {
		t.Fatal(err)
	}
	check("with a shorter maximum", "bob@h1 1h0m0s, bob@h2 1h0m0s, bob@h3 2h0m0s")
	e.clock.Advance(time.Hour)
	check("after an hour", "bob@h3 2h0m0s")
	bob := e.users["bob"]
	e.users["bob"] = Caller{UserID: "bob", Login: "bob", UID: 10001, GID: 10001}
	check("without the permission", "")
	e.users["bob"] = bob
	e.clock.Advance(time.Hour)
	check("at its end", "")
}

// TestRequestFeed checks what the activity feed says of a request, to its
// requester and to others.
func TestRequestFeed(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	feed := activity.New(activity.Options{Store: e.st, Hub: events.New(events.Options{Clock: e.clock}), Clock: e.clock})
	e.svc.SetFeed(feed)
	e.jitHosts("web", ``, "h1")
	r := e.ask(NewRequest{Host: "h1", Login: "@self", Sudo: true})
	if _, err := e.decide("ann", r.ID, DecisionApprove); err != nil {
		t.Fatal(err)
	}
	e.ask(NewRequest{Host: "h1", Login: "deploy"})
	e.clock.Advance(RequestLasts)
	if err := e.svc.expireRequests(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := e.st.DB().Query(`SELECT COALESCE(actor_name, ''), COALESCE(owner_id, ''), summary FROM activity_events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var by, owner, summary string
		if err := rows.Scan(&by, &owner, &summary); err != nil {
			t.Fatal(err)
		}
		got = append(got, by+"/"+owner+": "+summary)
	}
	if want := "bob/bob: asks for their own account with sudo for 2h0m0s; ann/bob: approved their own account with sudo for 2h0m0s; " +
		"bob/bob: asks for deploy for 2h0m0s; system/bob: nobody decided in time on deploy for 2h0m0s"; strings.Join(got, "; ") != want || rows.Err() != nil {
		t.Errorf("feed = %q, %v", strings.Join(got, "; "), rows.Err())
	}
}

// TestRequestFailures checks that what can't be read or written changes
// nothing and is returned.
func TestRequestFailures(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	e.jitHosts("web", ``, "h1", "h2")
	pending := e.ask(NewRequest{Host: "h1", Login: "deploy"})
	given := e.ask(NewRequest{Labels: map[string]string{"env": "prod"}, Login: "@self"})
	if _, err := e.decide("ann", given.ID, DecisionApprove); err != nil {
		t.Fatal(err)
	}
	late := func() error {
		return e.svc.endRequest(ctx, pending.ID, RequestExpired, "access.request_expire", Caller{}, "")
	}
	ops := map[string]func() error{
		"ask": func() error {
			_, err := e.svc.RequestAccess(ctx, e.users["bob"], NewRequest{Host: "h2", Login: "root", Duration: time.Hour, Reason: "x"})
			return err
		},
		"approve": func() error { _, err := e.decide("ann", pending.ID, DecisionApprove); return err },
		"deny":    func() error { _, err := e.decide("ann", pending.ID, DecisionDeny); return err },
		"cancel":  func() error { _, err := e.svc.CancelRequest(ctx, e.users["bob"], pending.ID); return err },
		"expire":  late,
		"list":    func() error { _, err := e.svc.Requests(ctx, e.users["ann"]); return err },
		"grants":  func() error { _, err := e.svc.Grants(ctx, e.users["ann"]); return err },
	}
	exec := func(q string) {
		t.Helper()
		if _, err := e.st.DB().Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, tc := range []struct{ op, table, ops string }{
		{"INSERT", "access_requests", "ask"},
		{"INSERT", "access_request_hosts", "ask"},
		{"INSERT", "audit_events", "ask approve deny cancel expire"},
		{"INSERT", "access_approvals", "approve deny"},
		{"INSERT", "access_approval_hosts", "approve"},
		{"INSERT", "access_grants", "approve"},
		{"UPDATE", "access_requests", "approve deny cancel expire"},
	} {
		e.failOn(tc.op, tc.table)
		for _, op := range strings.Fields(tc.ops) {
			if err := ops[op](); !isBoom(err) {
				t.Errorf("%s, %s %s: %v", op, tc.op, tc.table, err)
			}
		}
		e.allow(tc.op, tc.table)
	}
	reads := []struct{ breaks, mends, ops string }{
		{`UPDATE access_requests SET label_selector = '{}' WHERE login = 'deploy'`, `UPDATE access_requests SET label_selector = NULL WHERE login = 'deploy'`,
			"ask approve deny cancel expire list"},
		{`UPDATE access_approvals SET at = 'x'`, `UPDATE access_approvals SET at = '2026-12-25 12:00:00'`, ""},
		{`UPDATE access_grants SET label_selector = '{}'`, `UPDATE access_grants SET label_selector = '{"env":"prod"}'`, "grants"},
		{`UPDATE hosts SET agent_last_seen_at = 'x'`, `UPDATE hosts SET agent_last_seen_at = NULL`, "ask approve deny cancel list grants"},
	}
	for _, table := range []struct{ name, ops string }{
		{"access_requests", "ask approve deny cancel expire list"},
		{"access_request_hosts", "ask approve deny cancel expire list"},
		{"access_approvals", "approve deny cancel list"},
		{"access_approval_hosts", "approve deny cancel list"},
		{"access_grants", "grants"},
		{"access_grant_hosts", "grants"},
		{"host_labels", "ask approve deny cancel list grants"},
		{"host_accounts", "ask approve deny cancel list grants"},
		{"host_profile_versions", "ask approve deny cancel list grants"},
	} {
		reads = append(reads, struct{ breaks, mends, ops string }{`ALTER TABLE ` + table.name + ` RENAME TO gone`, `ALTER TABLE gone RENAME TO ` + table.name, table.ops})
	}
	for _, tc := range reads {
		exec(tc.breaks)
		for _, op := range strings.Fields(tc.ops) {
			if err := ops[op](); err == nil || errors.Is(err, ErrNotFound) {
				t.Errorf("%s with %s: %v", op, tc.breaks, err)
			}
		}
		exec(tc.mends)
	}
	creator := e.creator
	e.madeBy(Caller{}, false, errors.New("boom"))
	for op, run := range ops {
		if op == "expire" {
			// Needs nobody.
			continue
		}
		if err := run(); !isBoom(err) {
			t.Errorf("%s without its users: %v", op, err)
		}
	}
	// Someone who is gone or disabled does and sees nothing.
	e.madeBy(Caller{}, false, nil)
	if _, err := e.svc.RequestAccess(ctx, e.users["bob"], NewRequest{Host: "h2", Login: "root", Duration: time.Hour, Reason: "x"}); !errors.Is(err, ErrCantRequest) {
		t.Errorf("a disabled user asks: %v", err)
	}
	if list, err := e.svc.Requests(ctx, e.users["u1"]); err != nil || len(list) != 0 {
		t.Errorf("a disabled admin lists %d, %v", len(list), err)
	}
	e.creator = creator
	if r, err := e.svc.AccessRequest(ctx, e.users["bob"], pending.ID); err != nil || r.State != RequestPending || len(r.Decisions) != 0 {
		t.Errorf("after the failures: %+v, %v", r, err)
	}
}

// TestApprovalCoversShownHosts checks that an approval counts on the hosts
// its approver could see then, and on others only once they approve again.
func TestApprovalCoversShownHosts(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	web := e.jitHosts("web", ``, "h1")
	e.agentHost("h2", "h2", web.ID, map[string]string{"env": "prod", "team": "db"})
	// Ann and al may approve for the web team only.
	label := func(host, team string) {
		t.Helper()
		if _, err := e.st.DB().Exec(`INSERT INTO host_labels (host_id, key, value, source) VALUES (?, 'team', ?, 'ui')
			ON CONFLICT DO UPDATE SET value = excluded.value`, host, team); err != nil {
			t.Fatal(err)
		}
	}
	label("h1", "web")
	for _, who := range []string{"ann", "al"} {
		e.users[who] = Caller{UserID: who, Perms: permissions.Permissions{ApproveAccess: []permissions.ApproveAccess{{Labels: permissions.Labels{"team": "web"}}}}}
	}
	r := e.ask(NewRequest{Labels: map[string]string{"env": "prod"}, Login: "deploy"})
	got, err := e.decide("ann", r.ID, DecisionApprove)
	if err != nil || len(got.Hosts) != 1 || got.Hidden != 1 || got.State != RequestPending {
		t.Fatalf("ann's approval = %+v, %v", got, err)
	}
	label("h2", "web")
	// Al was shown h1 alone, before h2 turned up.
	got, err = e.svc.Decide(ctx, e.users["al"], r.ID, DecisionApprove, "", []string{"h1"})
	if err != nil || got.State != RequestPending || len(got.Hosts) != 2 || got.Hosts[0].Has != 2 || got.Hosts[1].Has != 0 {
		t.Fatalf("al's approval = %+v, %v", got, err)
	}
	if e.allows("h2", "deploy") || e.allows("h1", "deploy") {
		t.Error("a grant for a host nobody was shown")
	}
	if _, err := e.svc.Decide(ctx, e.users["al"], r.ID, DecisionApprove, "", []string{"h9"}); !errors.Is(err, ErrRequestChanged) {
		t.Errorf("approving for none of its hosts = %v", err)
	}
	// Approving again adds h2 and keeps h1.
	got, err = e.svc.Decide(ctx, e.users["al"], r.ID, DecisionApprove, "", []string{"h2"})
	if err != nil || got.State != RequestApproved || got.Hosts[0].Has != 2 || got.Hosts[1].Has != 1 || !e.allows("h1", "deploy") || !e.allows("h2", "deploy") {
		t.Fatalf("al's second approval = %+v, %v", got, err)
	}
}

// TestRequesterLosesSightOfHosts checks that an old request shows its
// requester no host they may no longer see.
func TestRequesterLosesSightOfHosts(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	e.jitHosts("web", ``, "h1", "h2")
	r := e.ask(NewRequest{Labels: map[string]string{"env": "prod"}, Login: "deploy"})
	if _, err := e.st.DB().Exec(`UPDATE host_labels SET value = 'dev' WHERE host_id = 'h2'`); err != nil {
		t.Fatal(err)
	}
	if got, err := e.svc.AccessRequest(ctx, e.users["bob"], r.ID); err != nil || len(got.Hosts) != 1 || got.Hosts[0].Host.ID != "h1" || got.Hidden != 1 {
		t.Errorf("bob sees %+v, %v", got, err)
	}
	if got, err := e.svc.AccessRequest(ctx, e.users["u1"], r.ID); err != nil || len(got.Hosts) != 2 || got.Hidden != 0 {
		t.Errorf("an admin sees %+v, %v", got, err)
	}
}

// TestRequestsAnHour checks that asking and cancelling in a loop ends.
func TestRequestsAnHour(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	e.jitHosts("web", ``, "h1")
	n := NewRequest{Host: "h1", Login: "deploy", Reason: "x", Duration: time.Hour}
	for i := range MaxRequestsAnHour {
		r := e.ask(n)
		if _, err := e.svc.CancelRequest(ctx, e.users["bob"], r.ID); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			e.clock.Advance(10 * time.Minute)
		}
	}
	_, err := e.svc.RequestAccess(ctx, e.users["bob"], n)
	if often, ok := errors.AsType[*TooOftenError](err); !ok || often.Wait != 50*time.Minute || often.Error() == "" {
		t.Fatalf("one more = %v", err)
	}
	e.clock.Advance(50 * time.Minute)
	e.ask(n)
}

// TestRequestReaders checks that more readers at once than the store has
// read connections don't wait for each other: users are read from the
// same connections, so never while one is held.
func TestRequestReaders(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	e.jitHosts("web", `,"approvals_required":2`, "h1", "h2")
	r := e.ask(NewRequest{Host: "h1", Login: "deploy"})
	if _, err := e.decide("ann", r.ID, DecisionApprove); err != nil {
		t.Fatal(err)
	}
	users := e.creator
	e.creator = func(ctx context.Context, id string) (Caller, bool, error) {
		var n int
		if err := e.st.ReadDB().QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
			return Caller{}, false, err
		}
		return users(ctx, id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, who := range slices.Repeat([]string{"bob", "ann", "al", "u1"}, 5) {
		wg.Go(func() {
			for range 10 {
				if list, err := e.svc.Requests(ctx, e.users[who]); err != nil || len(list) != 1 {
					t.Errorf("%s lists %d, %v", who, len(list), err)
					return
				}
				if _, err := e.svc.AccessRequest(ctx, e.users[who], r.ID); err != nil {
					t.Errorf("%s reads one: %v", who, err)
					return
				}
				if _, err := e.svc.Grants(ctx, e.users[who]); err != nil {
					t.Errorf("%s lists grants: %v", who, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

// TestDecidableHosts checks that an admin, who is shown all hosts of a
// request, is told which of them only others may approve for.
func TestDecidableHosts(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	e.jitHosts("web", "", "h1")
	e.jitHosts("db", `,"approvers":["label_approvers"]`, "h2")
	r := e.ask(NewRequest{Labels: map[string]string{"env": "prod"}, Login: "deploy"})
	check := func(when, who, want string) {
		t.Helper()
		got, err := e.svc.AccessRequest(ctx, e.users[who], r.ID)
		if err != nil {
			t.Fatal(err)
		}
		var may []string
		for _, h := range got.Hosts {
			if h.CanDecide {
				may = append(may, h.Host.ID)
			}
		}
		if s := strings.Join(may, " "); len(got.Hosts) != 2 || s != want {
			t.Errorf("%s, %s may decide on %q of %d hosts, want %q", when, who, s, len(got.Hosts), want)
		}
	}
	check("pending", "u1", "h1")
	check("pending", "ann", "h1 h2")
	check("pending", "bob", "")
	if _, err := e.decide("ann", r.ID, DecisionDeny); err != nil {
		t.Fatal(err)
	}
	check("denied", "u1", "")
}

// TestCheckRequest checks that it returns what a request would be for, and
// makes none.
func TestCheckRequest(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	e.jitHosts("web", `,"approvals_required":2`, "h1", "h2")
	bob := e.users["bob"]
	n := NewRequest{Labels: map[string]string{"env": "prod"}, Login: "@self", Duration: time.Hour}
	hs, err := e.svc.CheckRequest(ctx, bob, n)
	if err != nil || len(hs) != 2 || hs[0].Host.Name != "h1" || hs[0].Needs != 2 {
		t.Fatalf("hosts = %+v, %v", hs, err)
	}
	if list, err := e.svc.Requests(ctx, bob); err != nil || len(list) != 0 {
		t.Errorf("made %v, %v", list, err)
	}
	for name, c := range map[string]struct {
		change func(*NewRequest)
		want   error
	}{
		"a login they can't ask for": {func(n *NewRequest) { n.Login = "postgres" }, ErrCantRequest},
		"no host":                    {func(n *NewRequest) { n.Labels = nil }, nil},
	} {
		m := n
		c.change(&m)
		if _, err := e.svc.CheckRequest(ctx, bob, m); err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	e.creator = func(context.Context, string) (Caller, bool, error) { return Caller{}, false, errors.New("boom") }
	if _, err := e.svc.CheckRequest(ctx, bob, n); err == nil {
		t.Error("without users it went on")
	}
}

// TestRequestLists checks that others' requests don't push out one's own,
// nor those already approved the ones that wait, and that all are counted.
func TestRequestLists(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	e.jitHosts("web", `,"approvals_required":2,"approvers":["admins","label_approvers"]`, "h1")
	mine := e.ask(NewRequest{Host: "h1", Login: "deploy"})
	const more = MaxRequests + 90
	for i := range more {
		id := fmt.Sprintf("r%03d", i)
		at := start.Add(time.Duration(i+1) * time.Second)
		for q, args := range map[string][]any{
			`INSERT INTO access_requests (id, user_id, login, reason, duration_seconds, state, created_at, expires_at) VALUES (?, 'dev', 'root', 'x', 3600, 'pending', ?, ?)`: {id, at, at.Add(time.Hour)},
		} {
			if _, err := e.st.DB().Exec(q, args...); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := e.st.DB().Exec(`INSERT INTO access_request_hosts (request_id, host_id) VALUES (?, 'h1')`, id); err != nil {
			t.Fatal(err)
		}
	}
	dev := e.users["dev"]
	dev.Perms = asks("env", "prod")
	e.users["dev"] = dev
	if _, err := e.decide("ann", "r289", DecisionApprove); err != nil {
		t.Fatal(err)
	}
	own, err := e.svc.OwnRequests(ctx, e.users["bob"])
	if err != nil || len(own) != 1 || own[0].ID != mine.ID {
		t.Errorf("own = %v, %v", own, err)
	}
	for who, want := range map[string]Decidable{"ann": {Total: more + 1, Waiting: more}, "u1": {Total: more + 1, Waiting: more + 1}, "bob": {}} {
		got, err := e.svc.ToDecide(ctx, e.users[who])
		if err != nil || got.Total != want.Total || got.Waiting != want.Waiting || len(got.List) != min(MaxRequests, want.Total) {
			t.Errorf("%s decides on %d of %d, %d waiting (%v)", who, len(got.List), got.Total, got.Waiting, err)
		}
		if slices.ContainsFunc(got.List, func(r Request) bool { return r.ApprovedBy(who) }) {
			t.Errorf("%s: one approved takes the place of one that waits", who)
		}
	}
}
