package hosts

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/permissions"
)

func loginsString(l CallerLogins) string {
	list := func(ls []CallerLogin, more bool) string {
		var out []string
		for _, l := range ls {
			s := l.Login
			if l.Own {
				s += "+own"
			}
			if l.Sudo {
				s += "+sudo"
			}
			if !l.EndsAt.IsZero() {
				s += "@" + l.EndsAt.Sub(start).String()
			}
			out = append(out, s)
		}
		if more {
			out = append(out, "*")
		}
		return strings.Join(out, " ")
	}
	return list(l.Logins, l.Any) + " | " + list(l.Requests, l.AnyRequest)
}

// TestCallerLogins checks the logins a caller has and may ask for.
func TestCallerLogins(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	jit := e.profile("jit", jitOnly)
	open := e.profile("open", `{"login_mode":"both","sudo":true}`)
	nosudo := e.profile("nosudo", `{"login_mode":"created"}`)
	for id, p := range map[string]Profile{"h1": jit, "h2": open, "h3": nosudo} {
		e.agentHost(id, id, p.ID, map[string]string{"env": "prod"})
	}
	check := func(when string, c Caller, want ...string) {
		t.Helper()
		var hs []Host
		for _, id := range []string{"h1", "h2", "h3"} {
			h, err := getHost(ctx, e.st.ReadDB(), id)
			if err != nil {
				t.Fatal(err)
			}
			hs = append(hs, h)
		}
		got, err := e.svc.CallerLogins(ctx, c, hs)
		if err != nil {
			t.Fatal(err)
		}
		for i, w := range want {
			if s := loginsString(got[i]); s != w {
				t.Errorf("%s, %s: %q, want %q", when, hs[i].ID, s, w)
			}
		}
	}
	check("bob", e.users["bob"], " | @self+own+sudo deploy root", "deploy | @self+own+sudo root", " | @self+own")
	r := e.ask(NewRequest{Host: "h1", Login: "@self", Sudo: true})
	if _, err := e.decide("ann", r.ID, DecisionApprove); err != nil {
		t.Fatal(err)
	}
	check("bob with a grant", e.users["bob"], "bob+own+sudo@2h0m0s | @self+own+sudo deploy root")
	check("an admin", e.users["u1"], " | @self+own+sudo *", "ada+own+sudo * | ", "ada+own | ")
	plain := e.users["u1"]
	plain.Admin = false
	// The gateway lets them in all the same, but they can't ask as an admin.
	check("an admin's plain token", plain, " | ", "ada+own+sudo * | ", "ada+own | ")
	check("someone gone", Caller{UserID: "gone"}, " | ")
	bob := e.users["bob"]
	bob.Perms.HostLogins = []permissions.HostLogin{{Logins: []string{"@self"}, Sudo: true}}
	e.users["bob"] = bob
	e.clock.Advance(2 * time.Hour)
	check("bob with an account of his own", bob, " | @self+own+sudo root", "bob+own+sudo | root", "bob+own | ")

	h, err := getHost(ctx, e.st.ReadDB(), "h1")
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"access_grants", "host_accounts"} {
		if _, err := e.st.DB().Exec(`ALTER TABLE ` + table + ` RENAME TO gone`); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.CallerLogins(ctx, bob, []Host{h}); err == nil {
			t.Errorf("without %s: no error", table)
		}
		if _, err := e.st.DB().Exec(`ALTER TABLE gone RENAME TO ` + table); err != nil {
			t.Fatal(err)
		}
	}
	e.madeBy(Caller{}, false, errors.New("boom"))
	if _, err := e.svc.CallerLogins(ctx, bob, []Host{h}); !isBoom(err) {
		t.Errorf("without users: %v", err)
	}
}

// TestOwnAccountNeedsOne checks that somebody whose name is a mapped login
// can't ask for an account of their own where the host has none.
func TestOwnAccountNeedsOne(t *testing.T) {
	t.Parallel()
	e := newRequestEnv(t)
	ctx := context.Background()
	p := e.profile("mapped", `{"login_mode":"mapped","breakglass":true}`)
	e.agentHost("h1", "h1", p.ID, map[string]string{"env": "prod"})
	h, err := getHost(ctx, e.st.ReadDB(), "h1")
	if err != nil {
		t.Fatal(err)
	}
	named := e.users["bob"]
	named.Perms = grants("env", "prod", "bob")
	named.Perms.RequestAccess = []permissions.HostLogin{{Labels: permissions.Labels{"env": "prod"}, Logins: []string{"@self"}}}
	e.users["bob"] = named
	for who, want := range map[string]string{"bob": "bob | ", "u1": "* | "} {
		got, err := e.svc.CallerLogins(ctx, e.users[who], []Host{h})
		if err != nil || strings.TrimSpace(loginsString(got[0])) != strings.TrimSpace(want) && loginsString(got[0]) != " "+want {
			t.Errorf("%s: %q, want %q (%v)", who, loginsString(got[0]), want, err)
		}
		n := NewRequest{Host: "h1", Login: "@self", Duration: time.Hour, Reason: "x"}
		if _, err := e.svc.RequestAccess(ctx, e.users[who], n); !errors.Is(err, ErrCantRequest) {
			t.Errorf("%s asked for an own account: %v", who, err)
		}
	}
}
