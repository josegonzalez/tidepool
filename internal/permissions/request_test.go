package permissions

import (
	"strings"
	"testing"
)

// TestRequestAccess checks the logins a user may ask for.
func TestRequestAccess(t *testing.T) {
	t.Parallel()
	prod := map[string]string{"env": "prod"}
	p := Union(
		Permissions{HostLogins: []HostLogin{{Labels: prod, Logins: []string{"deploy"}}}},
		Permissions{RequestAccess: []HostLogin{{Labels: prod, Logins: []string{"root", "@self", "root"}, Sudo: true}}},
	)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for standing, want := range map[bool]string{true: "root", false: "deploy root"} {
		logins, self, sudo := p.RequestsOn(prod, standing)
		if strings.Join(logins, " ") != want || !self || !sudo {
			t.Errorf("standing %v: %v, %v, %v", standing, logins, self, sudo)
		}
	}
	if logins, self, sudo := p.LoginsOn(prod); strings.Join(logins, " ") != "deploy" || self || sudo {
		t.Errorf("asking gives nothing by itself: %v, %v, %v", logins, self, sudo)
	}
	if logins, _, _ := p.RequestsOn(map[string]string{"env": "dev"}, false); len(logins) != 0 {
		t.Errorf("another host: %v", logins)
	}
	only := Permissions{RequestAccess: p.RequestAccess}
	if !only.SeesHost("web", prod) || only.SeesHost("web", nil) {
		t.Error("a user sees the hosts they may ask for, and no others")
	}
	for _, l := range [][]string{nil, {"a b"}} {
		if err := (Permissions{RequestAccess: []HostLogin{{Logins: l}}}).Validate(); err == nil || !strings.HasPrefix(err.Error(), "request_access[0].logins") {
			t.Errorf("%v: %v", l, err)
		}
	}
}
