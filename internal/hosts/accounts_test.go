package hosts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// ivyIs is u2, the user ivy, with the permissions.
func ivyIs(p permissions.Permissions) Caller {
	return Caller{UserID: "u2", Perms: p, Login: "ivy", UID: 10001, GID: 10001}
}

// made records an account its agent made.
func (e *env) made(a Account) {
	e.t.Helper()
	if err := e.svc.RecordAccount(e.t.Context(), a); err != nil {
		e.t.Fatal(err)
	}
	if err := e.svc.MadeAccount(e.t.Context(), a.HostID, a.UserID, a.Sudo); err != nil {
		e.t.Fatal(err)
	}
}

func rules(rs ...permissions.HostLogin) permissions.Permissions {
	for i := range rs {
		rs[i].Labels = permissions.Labels{"env": "prod"}
	}
	return permissions.Permissions{HostLogins: rs}
}

func rule(sudo bool, logins ...string) permissions.HostLogin {
	return permissions.HostLogin{Logins: logins, Sudo: sudo}
}

// Who has an account of their own, with sudo or not, and which logins
// there are beside it.
func TestOwnAccount(t *testing.T) {
	t.Parallel()
	self := permissions.Self
	boss := ivyIs(rules(rule(true, "deploy")))
	boss.Admin = true
	for name, tc := range map[string]struct {
		spec   string
		who    Caller
		logins string
		own    string
		sudo   bool
		allows string
		denies string
	}{
		"alone":                       {`{"login_mode": "both"}`, ivyIs(rules(rule(false, self))), "ivy", "ivy", false, "ivy", "root deploy @self"},
		"beside a mapped login":       {`{"login_mode": "both"}`, ivyIs(rules(rule(false, self, "deploy"))), "deploy ivy", "ivy", false, "ivy deploy", "root"},
		"not from a mapped login":     {`{"login_mode": "both", "sudo": true}`, ivyIs(rules(rule(true, "deploy"))), "deploy", "", false, "deploy", "ivy"},
		"with sudo":                   {`{"login_mode": "both", "sudo": true}`, ivyIs(rules(rule(true, self, "deploy"))), "deploy ivy", "ivy", true, "ivy deploy", ""},
		"sudo the profile doesn't do": {`{"login_mode": "both", "sudo": false}`, ivyIs(rules(rule(true, self))), "ivy", "ivy", false, "ivy", ""},
		"sudo of another rule's":      {`{"login_mode": "both", "sudo": true}`, ivyIs(rules(rule(false, self), rule(true, "deploy"))), "deploy ivy", "ivy", false, "ivy", ""},
		"no mapped logins":            {`{"login_mode": "created"}`, ivyIs(rules(rule(false, self, "deploy"))), "ivy", "ivy", false, "ivy", "deploy"},
		"only mapped logins":          {`{"login_mode": "mapped"}`, ivyIs(rules(rule(false, self, "deploy"))), "deploy", "", false, "deploy", "ivy"},
		"an admin":                    {`{"login_mode": "both", "sudo": true}`, boss, "deploy", "ivy", true, "ivy deploy root", "@self bob"},
		"an admin where all are made": {`{"login_mode": "created", "sudo": false}`, boss, "", "ivy", false, "ivy", "root deploy"},
		"an account without ids":      {`{"login_mode": "both"}`, Caller{UserID: "u2", Login: "ivy", Perms: rules(rule(true, self))}, "", "", false, "", "ivy"},
	} {
		e := newEnv(t)
		p := e.profile("web", tc.spec)
		e.agentHost("h1", "db-1", p.ID, map[string]string{"env": "prod"})
		e.made(Account{HostID: "h1", UserID: "u3", Login: "bob", UID: 10002, GID: 10002})
		e.madeBy(tc.who, true, nil)
		a, err := e.svc.Access(t.Context(), "u2", "h1")
		if err != nil || a.Denied != "" || strings.Join(a.Logins, " ") != tc.logins || a.Own != tc.own || a.Sudo != tc.sudo {
			t.Errorf("%s: %+v, %v", name, a, err)
		}
		for l := range strings.FieldsSeq(tc.allows) {
			if !a.Allows(l) || a.IsOwn(l) != (l == tc.own) {
				t.Errorf("%s: %s is refused, or whose it is is wrong", name, l)
			}
		}
		for l := range strings.FieldsSeq(tc.denies) {
			if a.Allows(l) {
				t.Errorf("%s: %s is allowed", name, l)
			}
		}
	}
}

// An account made for a user is theirs, also once it was ended: no rule
// and no role gives its login to another.
func TestMadeAccountIsItsUsers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	p := e.profile("web", `{"login_mode": "both"}`)
	e.agentHost("h1", "db-1", p.ID, map[string]string{"env": "prod"})
	e.agentHost("h2", "db-2", p.ID, map[string]string{"env": "prod"})
	may := func(who Caller, host, login string) bool {
		t.Helper()
		e.madeBy(who, true, nil)
		a, err := e.svc.Access(ctx, who.UserID, host)
		if err != nil {
			t.Fatal(err)
		}
		return a.Allows(login)
	}
	eve := Caller{UserID: "u3", Login: "eve", UID: 10002, GID: 10002, Perms: rules(rule(false, "ivy", "deploy"))}
	boss := Caller{UserID: "u1", Admin: true, Login: "ada", UID: 10000, GID: 10000}
	if !may(eve, "h1", "ivy") || !may(boss, "h1", "ivy") {
		t.Error("an account the host may have is refused")
	}
	ivys := Account{HostID: "h1", UserID: "u2", Login: "ivy", UID: 10001, GID: 10001}
	// Until the agent says that it made one, it may be the host's.
	if err := e.svc.RecordAccount(ctx, ivys); err != nil {
		t.Fatal(err)
	}
	if !may(eve, "h1", "ivy") || !may(boss, "h1", "ivy") {
		t.Error("an account that was only asked for is refused to those who had it")
	}
	e.made(ivys)
	check := func(when string) {
		t.Helper()
		if may(eve, "h1", "ivy") || may(boss, "h1", "ivy") || !may(eve, "h1", "deploy") || !may(eve, "h2", "ivy") {
			t.Errorf("%s: the account isn't its user's alone", when)
		}
		// Nor is it hers as an account the host has: she lost the rule
		// that made it.
		if may(ivyIs(rules(rule(false, "ivy"))), "h1", "ivy") {
			t.Errorf("%s: a mapped login opens it", when)
		}
		// A new user of her name has no account there.
		again := ivyIs(rules(rule(false, permissions.Self)))
		again.UserID, again.UID = "u9", 10009
		if may(again, "h1", "ivy") {
			t.Errorf("%s: another user of the name has it", when)
		}
	}
	check("made")
	if err := e.svc.RevokeAccount(ctx, "h1", "u2"); err != nil {
		t.Fatal(err)
	}
	check("revoked")
	if err := e.svc.EndedAccount(ctx, "h1", "u2", true); err != nil {
		t.Fatal(err)
	}
	check("ended")
	e.madeBy(eve, true, nil)
	if list, err := e.svc.Reachable(ctx, "u3", 10); err != nil || len(list) != 2 || strings.Join(list[0].Logins, " ") != "deploy" {
		t.Errorf("Reachable = %+v, %v", list, err)
	}
	for _, a := range []Account{{HostID: "h1", UserID: "u3", Login: "ivy", UID: 10002, GID: 10002},
		{HostID: "h1", UserID: "u2", Login: "u10001", UID: 10001, GID: 10001}, {HostID: "h1", UserID: "u2", Login: "ivy", UID: 10005, GID: 10005}} {
		if err := e.svc.RecordAccount(ctx, a); !errors.Is(err, ErrAccountTaken) {
			t.Errorf("recording %+v = %v", a, err)
		}
	}
}

func TestAccounts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	p := e.profile("web", `{"login_mode": "both"}`)
	for _, id := range []string{"h1", "h2"} {
		e.agentHost(id, id, p.ID, nil)
	}
	list := func(host, user string, due bool) string {
		t.Helper()
		as, err := e.svc.Accounts(ctx, host, user, due)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range as {
			s := a.HostID + ":" + a.Login
			if a.Sudo {
				s += ":sudo"
			}
			if !a.RevokedAt.IsZero() {
				s += ":revoked"
			}
			out = append(out, s)
		}
		return strings.Join(out, " ")
	}
	do := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	acts := func(want ...string) {
		t.Helper()
		var got []string
		for _, a := range e.actions() {
			if strings.HasPrefix(a, "host.account.") {
				got = append(got, strings.TrimPrefix(a, "host.account."))
			}
		}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("audited %q, want %q", got, want)
		}
	}
	ivys := Account{HostID: "h1", UserID: "u2", Login: "ivy", UID: 10001, GID: 10001}
	bobs := Account{HostID: "h2", UserID: "u3", Login: "bob", UID: 10002, GID: 10002, Sudo: true}
	e.made(ivys)
	e.made(bobs)
	e.made(ivys)
	acts("create", "create")
	if got := list("", "", false); got != "h1:ivy h2:bob:sudo" {
		t.Errorf("all = %s", got)
	}
	if got := list("h1", "", false) + "|" + list("", "u3", false) + "|" + list("", "", true); got != "h1:ivy|h2:bob:sudo|" {
		t.Errorf("some = %s", got)
	}

	// Sudo that is lost stays on the books until the agent took it.
	bobs.Sudo = false
	do(e.svc.LoseAccountSudo(ctx, "h2", "u3"))
	do(e.svc.LoseAccountSudo(ctx, "h1", "u2"))
	do(e.svc.RecordAccount(ctx, bobs))
	if got := list("", "", true); got != "h2:bob:sudo" {
		t.Errorf("due = %s", got)
	}
	do(e.svc.MadeAccount(ctx, "h2", "u3", false))
	do(e.svc.MadeAccount(ctx, "h2", "u3", false))
	do(e.svc.MadeAccount(ctx, "h2", "u9", false))
	acts("create", "create", "sudo")
	if got := list("", "", true) + "|" + list("h2", "", false); got != "|h2:bob" {
		t.Errorf("without sudo = %s", got)
	}
	bobs.Sudo = true
	e.made(bobs)
	acts("create", "create", "sudo", "sudo")

	// One not revoked isn't ended, and an ended one is only its user's.
	do(e.svc.EndedAccount(ctx, "h2", "u3", true))
	do(e.svc.EndedAccount(ctx, "h2", "u9", true))
	do(e.svc.RevokeAccount(ctx, "h2", "u3"))
	if got := list("", "", true); got != "h2:bob:sudo:revoked" {
		t.Errorf("revoked = %s", got)
	}
	do(e.svc.EndedAccount(ctx, "h2", "u3", true))
	do(e.svc.EndedAccount(ctx, "h2", "u3", true))
	if got := list("", "", false); got != "h1:ivy" {
		t.Errorf("ended = %s", got)
	}
	bobs.Sudo = false
	e.made(bobs)
	if got := list("h2", "", false); got != "h2:bob" {
		t.Errorf("back = %s", got)
	}
	acts("create", "create", "sudo", "sudo", "end", "reopen")

	// A deregistered host's are forgotten.
	if _, err := e.svc.Deregister(ctx, admin, "h2", DeregisterOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := list("", "", false); got != "h1:ivy" {
		t.Errorf("after deregistering = %s", got)
	}
	// They stay on the books until its agent said what it did.
	do(e.svc.ForgetAccounts(ctx))
	var n int
	if err := e.st.DB().QueryRow(`SELECT count(*) FROM host_accounts`).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d rows left before the clean-up, %v", n, err)
	}
	if _, gone, err := e.svc.CleanedUp(ctx, "h2", start.Add(-time.Hour), &enroll.Cleanup{}); !gone || err != nil {
		t.Fatalf("CleanedUp = %v, %v", gone, err)
	}
	do(e.svc.ForgetAccounts(ctx))
	if err := e.st.DB().QueryRow(`SELECT count(*) FROM host_accounts`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d rows left, %v", n, err)
	}

	if err := e.svc.RecordAccount(ctx, Account{HostID: "nope", UserID: "u2", Login: "x", UID: 1, GID: 1}); err == nil {
		t.Error("recorded on no host")
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.svc.Accounts(gone, "", "", false); err == nil {
		t.Error("a failing database lists accounts")
	}
	for name, err := range map[string]error{"record": e.svc.RecordAccount(gone, ivys), "forget": e.svc.ForgetAccounts(gone),
		"sudo": e.svc.MadeAccount(gone, "h1", "u2", true), "refused": e.svc.RefusedAccount(gone, "h1", "u2", false), "end": e.svc.EndedAccount(gone, "h1", "u2", true)} {
		if err == nil {
			t.Errorf("%s: no error from a failing database", name)
		}
	}
}

// What an agent was asked for and didn't answer is due to be ended, and an
// answer that there is none forgets it.
func TestAskedAccounts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.agentHost("h1", "db-1", e.profile("web", `{"login_mode": "both"}`).ID, nil)
	ivys := Account{HostID: "h1", UserID: "u2", Login: "ivy", UID: 10001, GID: 10001, Sudo: true}
	do := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	state := func(want string) {
		t.Helper()
		var got []string
		all, err := e.svc.Accounts(ctx, "", "", false)
		do(err)
		due, err := e.svc.Accounts(ctx, "", "", true)
		do(err)
		for _, a := range all {
			got = append(got, fmt.Sprintf("%s asked=%v sudo=%v due=%v", a.Login, a.Asked, a.Sudo, len(due) == 1))
		}
		for _, a := range e.actions() {
			if what, ok := strings.CutPrefix(a, "host.account."); ok {
				got = append(got, what)
			}
		}
		if s := strings.Join(got, ", "); s != want {
			t.Errorf("state = %s, want %s", s, want)
		}
	}
	ask := func() { t.Helper(); do(e.svc.RecordAccount(ctx, ivys)) }
	ask()
	state("ivy asked=true sudo=true due=true")
	do(e.svc.RefusedAccount(ctx, "h1", "u2", false))
	do(e.svc.RefusedAccount(ctx, "h1", "u2", false))
	state("")
	ask()
	do(e.svc.EndedAccount(ctx, "h1", "u2", false))
	state("")
	// It was there after all.
	ask()
	do(e.svc.EndedAccount(ctx, "h1", "u2", true))
	state("create, end")
	// Reopening it is refused: it stays ended, and hers.
	ask()
	state("ivy asked=true sudo=true due=true, create, end")
	do(e.svc.RefusedAccount(ctx, "h1", "u2", true))
	state("create, end")
	ask()
	do(e.svc.MadeAccount(ctx, "h1", "u2", false))
	state("ivy asked=false sudo=false due=false, create, end, reopen")
	// One in use isn't due, and a refusal changes nothing of it.
	ask()
	state("ivy asked=false sudo=true due=false, create, end, reopen")
	do(e.svc.RefusedAccount(ctx, "h1", "u2", true))
	do(e.svc.EndedAccount(ctx, "h1", "u2", true))
	state("ivy asked=false sudo=true due=false, create, end, reopen")
}

// The accounts an agent reports as it enrolls are their users' again, and
// the report gives no one anything.
func TestReportedAccounts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.profile("web", `{"login_mode": "both", "sudo": true}`)
	if _, err := e.st.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('u2', 'ivy', 'developer', 'builtin', 0, 10001, 10001, ?)`, start); err != nil {
		t.Fatal(err)
	}
	const ivy = 10001
	report := []enroll.MadeAccount{{Login: "ivy", UID: ivy}, {Login: "ivy-old", UID: ivy}, {Login: "zoe", UID: 60001}, {Login: "@self", UID: 60002}, {Login: "x", UID: -1}}
	tok := e.joinToken(NewJoinToken{Profile: "web"})
	got, err := e.tok.Enroll(ctx, tok.Value, csr(t), enroll.HostFacts{Name: "web1", OS: "linux", Accounts: report})
	if err != nil {
		t.Fatal(err)
	}
	host := got.Identity.ID
	list := func() string {
		t.Helper()
		as, err := e.svc.Accounts(ctx, host, "", false)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range as {
			out = append(out, fmt.Sprintf("%s=%s:%d:%v", a.UserID, a.Login, a.UID, a.Sudo))
		}
		return strings.Join(out, " ")
	}
	want := fmt.Sprintf("made:ivy-old=ivy-old:%d:true made:zoe=zoe:60001:true u2=ivy:%d:true", ivy, ivy)
	if got := list(); got != want {
		t.Errorf("accounts = %s, want %s", got, want)
	}
	eve := Caller{UserID: "u3", Login: "eve", UID: 10002, GID: 10002, Perms: permissions.Permissions{
		HostLogins: []permissions.HostLogin{{Labels: permissions.Labels{"os": "linux"}, Logins: []string{"ivy", "zoe", "ivy-old", "deploy"}}}}}
	e.madeBy(eve, true, nil)
	a, err := e.svc.Access(ctx, "u3", host)
	if err != nil || strings.Join(a.Logins, " ") != "deploy" {
		t.Errorf("eve's access = %+v, %v", a, err)
	}
	mine := ivyIs(permissions.Permissions{})
	e.madeBy(mine, true, nil)
	if a, err := e.svc.Access(ctx, "u2", host); err == nil && (a.Own != "" || len(a.Logins) > 0) {
		t.Errorf("the report gave ivy %+v", a)
	}
	// Enrolling it again keeps what is known, and confirms what wasn't.
	if _, err := e.st.DB().Exec(`UPDATE host_accounts SET made_at = NULL, asked_at = created_at WHERE login = 'ivy'`); err != nil {
		t.Fatal(err)
	}
	e.madeBy(Caller{UserID: "u1", Admin: true}, true, nil)
	tok = e.joinToken(NewJoinToken{HostID: host})
	if _, err := e.tok.Enroll(ctx, tok.Value, csr(t), enroll.HostFacts{Name: "web1", OS: "linux", HostID: host, Accounts: report}); err != nil {
		t.Fatal(err)
	}
	var made int
	if err := e.st.DB().QueryRow(`SELECT count(made_at) FROM host_accounts`).Scan(&made); err != nil || made != 3 || list() != want {
		t.Errorf("again: %d made, %v, %s", made, err, list())
	}
}
