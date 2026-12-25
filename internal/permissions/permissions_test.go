package permissions

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	t.Parallel()
	many := make([]string, MaxEntries+1)
	for i := range many {
		many[i] = fmt.Sprintf("t%d", i)
	}
	manyLabels := Labels{}
	for i := range MaxEntries + 1 {
		manyLabels[fmt.Sprintf("k%d", i)] = "v"
	}
	for _, tc := range []struct {
		p     Permissions
		field string
	}{
		{Permissions{Templates: []string{"go dev"}}, "templates[0]"},
		{Permissions{Templates: many}, "templates"},
		{Permissions{Grantable: []string{" x"}}, "grantable[0]"},
		{Permissions{Server: []string{"fly"}}, "server[0]"},
		{Permissions{Server: many}, "server"},
		{Permissions{Recordings: Recordings{Search: "mine"}}, "recordings.search"},
		{Permissions{HostLogins: []HostLogin{{Logins: nil}}}, "host_logins[0].logins"},
		{Permissions{HostLogins: []HostLogin{{Logins: []string{"Root"}}}}, "host_logins[0].logins[0]"},
		{Permissions{HostLogins: []HostLogin{{Logins: []string{Self, "@all"}}}}, "host_logins[0].logins[1]"},
		{Permissions{HostLogins: []HostLogin{{Logins: []string{"@SELF"}}}}, "host_logins[0].logins[0]"},
		{Permissions{HostLogins: []HostLogin{{Labels: Labels{"Env": "x"}, Logins: []string{"deploy"}}}}, "host_logins[0].labels"},
		{Permissions{HostLogins: []HostLogin{{Labels: Labels{"env": "a b"}, Logins: []string{"deploy"}}}}, "host_logins[0].labels.env"},
		{Permissions{HostLogins: []HostLogin{{Labels: manyLabels, Logins: []string{"deploy"}}}}, "host_logins[0].labels"},
		{Permissions{HostLogins: make([]HostLogin, MaxEntries+1)}, "permissions"},
		{Permissions{ApproveAccess: []ApproveAccess{{Labels: Labels{"-x": "y"}}}}, "approve_access[0].labels"},
		{Permissions{EnrollHosts: []EnrollHosts{{}}}, "enroll_hosts[0].profiles"},
		{Permissions{EnrollHosts: []EnrollHosts{{Profiles: []string{"a b"}}}}, "enroll_hosts[0].profiles[0]"},
		{Permissions{EnrollHosts: []EnrollHosts{{Profiles: []string{Any}, Labels: Labels{"k": "a b"}}}}, "enroll_hosts[0].labels.k"},
	} {
		err := tc.p.Validate()
		var pe *Error
		if !errors.As(err, &pe) || pe.Field != tc.field || !strings.HasPrefix(err.Error(), tc.field+" ") {
			t.Errorf("%+v: err = %v, want field %s", tc.p, err, tc.field)
		}
	}
	ok := Permissions{
		Templates: []string{"go-dev", Any}, Grantable: []string{"co-owner"}, Server: ServerActions,
		Recordings:    Recordings{Watch: RecordingsAll, Search: RecordingsShared},
		HostLogins:    []HostLogin{{Labels: Labels{"env": "prod", "team": Any}, Logins: []string{"deploy"}, Sudo: true}},
		ApproveAccess: []ApproveAccess{{Labels: Labels{"env": "prod"}}},
		EnrollHosts:   []EnrollHosts{{Profiles: []string{"web"}, Labels: Labels{"env": Any}}},
		BreakGlass:    true, PortForwarding: true, AgentForwarding: true, HostShell: true,
	}
	if err := ok.Validate(); err != nil {
		t.Errorf("valid document: %v", err)
	}
	if !ValidSetName("co-owner") || !ValidSetName("Ops Team") || ValidSetName("ops ") || ValidSetName("") || ValidSetName(strings.Repeat("a", 65)) {
		t.Error("ValidSetName")
	}
}

func TestUnionAndChecks(t *testing.T) {
	t.Parallel()
	a := Permissions{Templates: []string{"go", "rust"}, Server: []string{ServerStop, ServerConnect},
		Recordings: Recordings{Watch: RecordingsShared, Export: RecordingsAll}, Grantable: []string{"Viewer"},
		HostLogins: []HostLogin{{Labels: Labels{"env": "dev"}, Logins: []string{"deploy", "app", "app"}}}}
	b := Permissions{Templates: []string{"go"}, Server: []string{ServerConnect},
		Recordings:    Recordings{Watch: RecordingsAll, Search: RecordingsShared},
		HostLogins:    []HostLogin{{Labels: Labels{"env": "prod"}, Logins: []string{"deploy"}, Sudo: true}},
		ApproveAccess: []ApproveAccess{{Labels: Labels{"env": Any}}}, EnrollHosts: []EnrollHosts{{Profiles: []string{"web", "db"},
			Labels: Labels{"env": Any, "team": "core"}}}, BreakGlass: true, HostShell: true, PortForwarding: true, AgentForwarding: true}
	u := Union(a, b)
	if fmt.Sprint(u.Templates) != "[go rust]" || fmt.Sprint(u.Server) != "[connect stop]" ||
		u.Recordings != (Recordings{Watch: RecordingsAll, Search: RecordingsShared, Export: RecordingsAll}) ||
		fmt.Sprint(u.HostLogins[0].Logins) != "[app deploy]" || len(u.HostLogins) != 2 {
		t.Errorf("union = %+v", u)
	}
	// The union doesn't share the inputs' slices.
	Union(a).HostLogins[0].Logins[0] = "changed"
	if a.HostLogins[0].Logins[0] == "changed" {
		t.Error("the union shares a slice")
	}
	if !u.CanUseTemplate("rust") || u.CanUseTemplate("java") || !Union(Permissions{Templates: []string{Any, "go"}}).CanUseTemplate("java") {
		t.Error("CanUseTemplate")
	}
	if !u.CanGrant("viewer") || u.CanGrant("owner") || !(Permissions{Grantable: []string{Any}}).CanGrant("x") {
		t.Error("CanGrant")
	}
	if !u.CanServer(ServerStop) || u.CanServer(ServerTerminate) {
		t.Error("CanServer")
	}
	own := Union(u, Permissions{HostLogins: []HostLogin{{Labels: Labels{"env": Any}, Logins: []string{Self, "ops"}},
		{Labels: Labels{"env": "prod", "tier": "db"}, Logins: []string{Self}, Sudo: true}}})
	for _, tc := range []struct {
		p    Permissions
		host map[string]string
		want string
	}{
		{u, map[string]string{"env": "prod"}, "[deploy] false false"},
		{u, map[string]string{"env": "dev", "x": "y"}, "[app deploy] false false"},
		{u, map[string]string{}, "[] false false"},
		{own, map[string]string{"env": "prod"}, "[deploy ops] true false"},
		{own, map[string]string{"env": "prod", "tier": "db"}, "[deploy ops] true true"},
	} {
		if logins, self, sudo := tc.p.LoginsOn(tc.host); fmt.Sprint(logins, self, sudo) != tc.want {
			t.Errorf("LoginsOn(%v) = %v %v %v, want %s", tc.host, logins, self, sudo, tc.want)
		}
	}
	if ValidLogin(Self) || !ValidLogin("deploy") {
		t.Error("ValidLogin")
	}
	if !u.CanApprove(map[string]string{"env": "x"}) || u.CanApprove(map[string]string{}) {
		t.Error("CanApprove")
	}
	if !u.CanEnroll("web", map[string]string{"env": "prod", "team": "core"}) || u.CanEnroll("web", map[string]string{"team": "other"}) ||
		u.CanEnroll("cache", nil) || u.CanEnroll("db", map[string]string{"zone": "a"}) {
		t.Error("CanEnroll")
	}
	if u.CanEnroll("web", map[string]string{"team": "core"}) || u.CanEnroll("web", map[string]string{"env": "x", "team": "core", "zone": "a"}) {
		t.Error("CanEnroll: a missing or extra key")
	}
	host := map[string]string{"env": "x", "team": "core", "os": "linux"}
	if !u.EnrollCovers("db", host) || u.EnrollCovers("cache", host) || u.EnrollCovers("db", map[string]string{"env": "x"}) {
		t.Error("EnrollCovers")
	}
	moved := map[string]string{"env": "y", "team": "core", "os": "linux"}
	if !u.EnrollEdits("db", host, moved) || u.EnrollEdits("cache", host, moved) ||
		u.EnrollEdits("db", host, map[string]string{"env": "x", "team": "core", "os": "bsd"}) ||
		u.EnrollEdits("db", host, map[string]string{"env": "x", "team": "core", "os": "linux", "zone": "a"}) ||
		u.EnrollEdits("db", host, map[string]string{"env": "x", "team": "other", "os": "linux"}) {
		t.Error("EnrollEdits")
	}
	// Adding or removing a key with an empty value is a change of its own.
	marked := map[string]string{"env": "x", "team": "core", "os": "linux", "locked": ""}
	if u.EnrollEdits("db", host, marked) || u.EnrollEdits("db", marked, host) || !u.EnrollEdits("db", marked, marked) {
		t.Error("EnrollEdits: a key with an empty value")
	}
	if !u.SeesHost("cache", map[string]string{"env": "prod"}) || !u.SeesHost("db", host) || !(Permissions{
		ApproveAccess: []ApproveAccess{{Labels: Labels{"env": "a"}}}}).SeesHost("x", map[string]string{"env": "a"}) ||
		(Permissions{}).SeesHost("db", host) {
		t.Error("SeesHost")
	}
	for _, f := range Flags {
		if !u.Has(f) || (Permissions{}).Has(f) {
			t.Errorf("Has(%s)", f)
		}
	}
	if u.Has("nothing") {
		t.Error("Has an unknown flag")
	}
	if len(Union().Templates) != 0 {
		t.Error("empty union")
	}
}

func TestParseAndEncode(t *testing.T) {
	t.Parallel()
	p := Permissions{Templates: []string{"b", "a", "a"}, Server: []string{ServerShare, ServerConnect},
		EnrollHosts: []EnrollHosts{{Profiles: []string{"y", "x"}}}}
	enc := p.Encode()
	if enc != `{"templates":["a","b"],"server":["connect","share"],"enroll_hosts":[{"profiles":["x","y"]}]}` {
		t.Errorf("encode = %s", enc)
	}
	back, err := Parse([]byte(enc))
	if err != nil || fmt.Sprint(back.Templates) != "[a b]" {
		t.Errorf("parse = %+v, %v", back, err)
	}
	if _, err := Parse([]byte(`{"nope":1}`)); err == nil {
		t.Error("unknown field parsed")
	}
	if (Permissions{}).Encode() != "{}" {
		t.Errorf("empty = %s", (Permissions{}).Encode())
	}
}

// TestNormalizeLeavesTheInputAlone normalizes one shared document from
// many goroutines, as requests do with a declared set; run with -race.
func TestNormalizeLeavesTheInputAlone(t *testing.T) {
	t.Parallel()
	shared := Permissions{
		HostLogins:  []HostLogin{{Labels: Labels{"env": "dev"}, Logins: []string{"b", "a", "b"}}},
		EnrollHosts: []EnrollHosts{{Profiles: []string{"y", "x"}}},
	}
	for i := range 8 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			for range 100 {
				n := shared.Normalize()
				if fmt.Sprint(n.HostLogins[0].Logins) != "[a b]" || fmt.Sprint(n.EnrollHosts[0].Profiles) != "[x y]" {
					t.Errorf("normalized = %+v", n)
				}
				_ = Union(shared, shared)
			}
		})
	}
	t.Cleanup(func() {
		if fmt.Sprint(shared.HostLogins[0].Logins) != "[b a b]" || fmt.Sprint(shared.EnrollHosts[0].Profiles) != "[y x]" {
			t.Errorf("the input changed: %+v", shared)
		}
	})
}

func TestCheckLabels(t *testing.T) {
	t.Parallel()
	if err := CheckLabels("relay", map[string]string{"site": "dc1", "env": Any}); err != nil {
		t.Errorf("valid selector: %v", err)
	}
	if err := CheckLabels("relay", map[string]string{"Site": "dc1"}); err == nil || !strings.HasPrefix(err.Error(), "relay ") {
		t.Errorf("upper-case key: %v", err)
	}
	if !ValidLabelKey("team") || ValidLabelKey("Team") || ValidLabelKey("") {
		t.Error("ValidLabelKey")
	}
}
