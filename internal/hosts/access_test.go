package hosts

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

func grants(label, value string, logins ...string) permissions.Permissions {
	return permissions.Permissions{HostLogins: []permissions.HostLogin{{Labels: permissions.Labels{label: value}, Logins: logins}}}
}

func TestAccess(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	web := e.profile("web", `{}`)
	e.agentHost("h1", "db-1", web.ID, map[string]string{"env": "prod"})
	e.agentHost("h2", "h1", web.ID, map[string]string{"env": "dev"})

	p := grants("env", "prod", "ubuntu", "deploy")
	p.HostLogins = append(p.HostLogins, permissions.HostLogin{Labels: permissions.Labels{"env": "prod"}, Logins: []string{"deploy"}},
		permissions.HostLogin{Labels: permissions.Labels{"env": "dev"}, Logins: []string{"root"}})
	e.madeBy(Caller{UserID: "u2", Perms: p}, true, nil)
	for _, ref := range []string{"h1", "DB-1"} {
		a, err := e.svc.FindAccess(ctx, "u2", ref)
		if err != nil || a.Host.ID != "h1" || strings.Join(a.Logins, " ") != "deploy ubuntu" || a.AnyLogin || a.Denied != "" ||
			!a.Allows("deploy") || a.Allows("root") || a.Allows("") || a.Settings.Recording != "output_input" {
			t.Errorf("FindAccess(%s) = %+v, %v", ref, a, err)
		}
	}
	if list, err := e.svc.Reachable(ctx, "u2", 1); err != nil || len(list) != 1 || list[0].Host.ID != "h1" {
		t.Errorf("Reachable = %+v, %v", list, err)
	}

	// A user who doesn't see the host, is gone, or can't be read.
	e.madeBy(Caller{UserID: "u2", Perms: grants("env", "stage", "deploy")}, true, nil)
	if _, err := e.svc.Access(ctx, "u2", "h1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a host the user can't see = %v", err)
	}
	if list, err := e.svc.Reachable(ctx, "u2", 10); err != nil || len(list) != 0 {
		t.Errorf("Reachable = %+v, %v", list, err)
	}
	e.madeBy(Caller{}, false, nil)
	if _, err := e.svc.Access(ctx, "u2", "h1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a disabled user = %v", err)
	}
	boom := errors.New("boom")
	e.madeBy(Caller{}, false, boom)
	if _, err := e.svc.Access(ctx, "u2", "h1"); !errors.Is(err, boom) {
		t.Errorf("an unreadable user = %v", err)
	}
	if _, err := e.svc.Reachable(ctx, "u2", 10); !errors.Is(err, boom) {
		t.Errorf("Reachable of an unreadable user = %v", err)
	}

	// An admin may use any login there could be, but isn't offered any
	// their sets don't name.
	e.madeBy(admin, true, nil)
	a, err := e.svc.Access(ctx, "u1", "h1")
	if err != nil || len(a.Logins) != 0 || !a.Allows("root") || a.Allows("@self") || a.Allows("a b") || a.Allows("") {
		t.Errorf("an admin's = %+v, %v", a, err)
	}
	if _, err := e.svc.FindAccess(ctx, "u1", "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such host = %v", err)
	}
	if _, err := e.svc.Deregister(ctx, admin, "h2", DeregisterOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Access(ctx, "u1", "h2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deregistered host = %v", err)
	}
	if _, err := e.svc.Settings(ctx, "h2"); !errors.Is(err, ErrDeregistered) {
		t.Errorf("a deregistered host's settings = %v", err)
	}
	if _, err := e.svc.Settings(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such host's settings = %v", err)
	}

	// The database failing refuses.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.svc.FindAccess(canceled, "u1", "db-1"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a failing database = %v", err)
	}
	if _, err := e.svc.Reachable(canceled, "u1", 1); err == nil {
		t.Error("a failing database lists hosts")
	}
}

// What the profile says decides, for admins too.
func TestAccessByProfile(t *testing.T) {
	t.Parallel()
	for spec, want := range map[string]Denied{
		`{}`:                              "",
		`{"login_mode": "both"}`:          "",
		`{"standing_access": false}`:      DeniedStanding,
		`{"jit_max_duration": "2h"}`:      "",
		`{"recording": "off"}`:            "",
		`{"enforcement": "gateway_only"}`: "",
	} {
		e := newEnv(t)
		p := e.profile("web", spec)
		e.agentHost("h1", "db-1", p.ID, map[string]string{"env": "prod"})
		e.madeBy(Caller{UserID: "u1", Admin: true, Perms: grants("env", "prod", "deploy")}, true, nil)
		a, err := e.svc.Access(t.Context(), "u1", "h1")
		if err != nil || a.Denied != want || a.Allows("deploy") != (want == "") || a.Allows("root") != (want == "") {
			t.Errorf("%s: %+v, %v", spec, a, err)
		}
	}

	// Only accounts an agent makes, on a host without one.
	e := newEnv(t)
	p := e.profile("web", `{"login_mode": "created"}`)
	e.agentHost("h1", "db-1", p.ID, map[string]string{"env": "prod"})
	if _, err := e.st.DB().Exec(`UPDATE hosts SET mode = 'agentless'`); err != nil {
		t.Fatal(err)
	}
	e.madeBy(Caller{UserID: "u1", Admin: true, Login: "ada", UID: 10000, GID: 10000}, true, nil)
	if a, err := e.svc.Access(t.Context(), "u1", "h1"); err != nil || a.Denied != DeniedAgent || a.Allows("ada") || a.Allows("root") {
		t.Errorf("created logins without an agent: %+v, %v", a, err)
	}

	// A profile with problems allows nothing, and has no settings.
	e = newEnv(t)
	p = e.profile("web", `{}`)
	e.agentHost("h1", "db-1", p.ID, map[string]string{"env": "prod"})
	e.madeBy(Caller{UserID: "u1", Admin: true, Perms: grants("env", "prod", "deploy")}, true, nil)
	c := *e.cfg.Load()
	c.HostDefaults.Recording = "sometimes"
	e.cfg.Store(&c)
	a, err := e.svc.Access(t.Context(), "u1", "h1")
	if err != nil || a.Denied != DeniedProfile || a.Allows("deploy") || a.Settings.Recording != "" {
		t.Errorf("a profile with problems: %+v, %v", a, err)
	}
	if _, err := e.svc.Settings(t.Context(), "h1"); err == nil || !strings.Contains(err.Error(), "has problems") {
		t.Errorf("its settings = %v", err)
	}

	// So does a host whose profile is gone, which can't happen.
	if _, err := e.st.DB().Exec(`UPDATE hosts SET profile_id = 'gone'`); err != nil {
		t.Skip("the database keeps a host's profile:", err)
	}
	if _, err := e.svc.Access(t.Context(), "u1", "h1"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a host without a profile = %v", err)
	}
	if _, err := e.svc.Reachable(t.Context(), "u1", 1); err == nil {
		t.Error("a host without a profile is listed")
	}
	if _, err := e.svc.Settings(t.Context(), "h1"); err == nil {
		t.Error("a host without a profile has settings")
	}
}

// Every change that may take access away is told.
func TestOnAccess(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	told := make(chan string, 8)
	e.svc.OnAccess(func(id string) { told <- id })
	web := e.profile("web", `{}`)
	e.agentHost("h1", "db-1", web.ID, nil)
	want := func(what, id string) {
		t.Helper()
		if got := <-told; got != id {
			t.Errorf("%s told %q, want %q", what, got, id)
		}
		if len(told) != 0 {
			t.Errorf("%s told more: %q", what, <-told)
		}
	}
	none := func(what string) {
		t.Helper()
		if len(told) != 0 {
			t.Errorf("%s told %q", what, <-told)
		}
	}
	none("creating a profile")
	ch := LabelChange{Set: map[string]string{"env": "prod"}}
	_, _ = e.svc.SetLabels(ctx, admin, "h1", ch)
	want("a label", "h1")
	_, _ = e.svc.SetLabels(ctx, admin, "h1", ch)
	none("the same label")
	e.profile("db", `{}`)
	db := "db"
	_, _ = e.svc.Update(ctx, admin, "h1", HostChange{Profile: &db})
	want("another profile", "h1")
	spec := hspec(t, `{"standing_access": false}`)
	_, _ = e.svc.UpdateProfile(ctx, "u1", web.ID, ProfileChange{Spec: &spec})
	want("a new version", "")
	_, _ = e.svc.UpdateProfile(ctx, "u1", web.ID, ProfileChange{Spec: &spec})
	none("the same version")
	e.svc.ConfigReloaded()
	want("a reload", "")
	jt, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{HostID: "h1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.Tx(ctx, func(tx *sql.Tx) error {
		_, err := e.svc.EnrollHostTx(ctx, tx, jt.Token, enroll.HostFacts{OS: "linux"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	want("enrolling again", "h1")
	_, _ = e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{})
	want("deregistering", "h1")
}

func TestRefusedAddr(t *testing.T) {
	t.Parallel()
	for _, a := range []string{"0.0.0.0", "0.1.2.3", "127.0.0.1", "127.9.9.9", "169.254.169.254", "169.254.1.1", "224.0.0.1",
		"255.255.255.255", "100.100.100.200", "168.63.129.16", "192.0.0.192", "::", "::1", "fe80::1", "fe80::1%eth0", "ff02::1", "fd00:ec2::254",
		"fd00:ec2::23", "fd20:ce::254", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:0:127.0.0.1", "::127.0.0.1", "::169.254.169.254",
		"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::7f00:1", "2002:7f00:1::", "2002:a9fe:a9fe::1"} {
		if !RefusedAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s isn't refused", a)
		}
		if p := checkAddress(a); p == "" {
			t.Errorf("a host can be registered at %s", a)
		}
	}
	if !RefusedAddr(netip.Addr{}) {
		t.Error("no address isn't refused")
	}
	for _, a := range []string{"10.0.0.5", "192.168.1.1", "100.64.0.1", "172.17.0.2", "8.8.8.8", "255.255.255.254", "2001:db8::1", "fd00::5",
		"::ffff:10.0.0.5", "::10.0.0.5", "64:ff9b::a00:5", "2002:a00:5::1"} {
		if RefusedAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s is refused", a)
		}
	}
}

func TestDialHost(t *testing.T) {
	t.Parallel()
	host := Host{ID: "h1", Mode: ModeAgentless, Address: "db.example.com", Port: 2222}
	lost := errors.New("no route")
	for name, tc := range map[string]struct {
		host   Host
		ips    string
		fail   string
		dialed string
		err    error
	}{
		"the first that passes":            {host, "127.0.0.1 ::ffff:169.254.169.254 10.0.0.5 10.0.0.6", "", "10.0.0.5:2222", nil},
		"the next when one fails":          {host, "10.0.0.5 2001:db8::1", "10.0.0.5:2222", "10.0.0.5:2222 [2001:db8::1]:2222", nil},
		"a mapped one":                     {host, "::ffff:10.0.0.5", "", "10.0.0.5:2222", nil},
		"only refused ones":                {host, "127.0.0.1 64:ff9b::7f00:1", "", "", ErrAddressRefused},
		"a refused one and one that fails": {host, "127.0.0.1 10.0.0.5", "10.0.0.5:2222", "10.0.0.5:2222", lost},
		"all fail":                         {host, "10.0.0.5", "10.0.0.5:2222", "10.0.0.5:2222", lost},
		"an address isn't looked up":       {Host{Mode: ModeAgentless, Address: "10.0.0.9", Port: 22}, "10.0.0.5", "", "10.0.0.9:22", nil},
		"a refused address, from before":   {Host{Mode: ModeAgentless, Address: "0.0.0.1", Port: 22}, "", "", "", ErrAddressRefused},
	} {
		var dialed []string
		d := Dialer{Lookup: func(_ context.Context, network, name string) ([]netip.Addr, error) {
			if network != "ip" || name != host.Address {
				t.Errorf("looked up %s %s", network, name)
			}
			var out []netip.Addr
			for _, s := range strings.Fields(tc.ips) {
				out = append(out, netip.MustParseAddr(s))
			}
			return out, nil
		}, Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			if addr == tc.fail {
				return nil, lost
			}
			c, _ := net.Pipe()
			return c, nil
		}}
		c, err := d.DialHost(t.Context(), tc.host)
		if errors.Is(err, ErrAddressRefused) != (tc.err == ErrAddressRefused) || (c != nil) != (tc.err == nil) || !errors.Is(err, tc.err) || strings.Join(dialed, " ") != tc.dialed {
			t.Errorf("%s: dialed %q, %v", name, dialed, err)
		}
	}

	if _, err := (Dialer{}).DialHost(t.Context(), Host{Mode: ModeAgent}); err == nil {
		t.Error("a host without an address was dialed")
	}
	none := func(context.Context, string, string) ([]netip.Addr, error) { return nil, nil }
	if _, err := (Dialer{Lookup: none}).DialHost(t.Context(), host); err == nil || !strings.Contains(err.Error(), "no addresses") {
		t.Errorf("a name without addresses = %v", err)
	}
	// A connection that closed stops trying, and the system's resolver
	// and network are used by default.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	tries := 0
	two := func(context.Context, string, string) ([]netip.Addr, error) {
		return slices.Repeat([]netip.Addr{netip.MustParseAddr("10.0.0.5")}, 2), nil
	}
	if _, err := (Dialer{Lookup: two, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		tries++
		return nil, ctx.Err()
	}}).DialHost(ctx, host); !errors.Is(err, context.Canceled) || tries != 1 {
		t.Errorf("canceled = %v after %d tries", err, tries)
	}
	if _, err := (Dialer{}).DialHost(ctx, host); err == nil {
		t.Error("a canceled lookup connected")
	}
	if _, err := (Dialer{}).DialHost(ctx, Host{Mode: ModeAgentless, Address: "10.0.0.5", Port: 22}); err == nil {
		t.Error("a canceled dial connected")
	}
}
