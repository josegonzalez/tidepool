package gateway

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// hostEnv is an env whose sshd is also the agentless registered host
// db-1 with env=prod, at a name that resolves to an address first refused
// and then dialed, with its host key pinned as pasted. Ivy may log in to
// hosts with env=prod as deploy.
type hostEnv struct {
	*env
	svc    *hosts.Service
	host   hosts.Host
	web    hosts.Profile
	caller hosts.Caller
	ivy    auth.User
	key    ssh.Signer
	set    auth.PermissionSet
	// unreadable makes reading who connects fail.
	unreadable bool
	// lookup is what the host's name resolves to.
	lookup []string
	// started, when set, runs once a session read its recording policy.
	started func()
	// agent stands in for the host's agent once it is enrolled, and
	// accounts makes the users' own accounts with it.
	agent    fakeGuestAgent
	accounts *GuestAccounts
	// hop, when set, wraps the connections to hosts.
	hop func(net.Conn) net.Conn
}

// hostTap is the recorder as far as the gateway asks it for the policy
// each session starts under.
type hostTap struct{ h *hostEnv }

func (t hostTap) Open(_ context.Context, info TapInfo) SessionTap {
	return &hostSessionTap{h: t.h, target: info.Target, user: info.User.ID}
}

type hostSessionTap struct {
	noTap
	h      *hostEnv
	target Target
	user   string
	policy string
}

func (s *hostSessionTap) Request(fromUser bool, typ string, _ []byte) error {
	if !fromUser || !startRequests[typ] || !s.target.registered() {
		return nil
	}
	set, glass, err := s.h.svc.SessionSettings(s.h.ctx, s.user, s.target.Agent.ID, s.target.Login)
	if s.policy = set.Recording; glass {
		s.policy = PolicyEverything
	}
	if s.h.started != nil {
		s.h.started()
	}
	return err
}

func (s *hostSessionTap) Policy() string { return s.policy }

func prodLogins(logins ...string) permissions.Permissions {
	return permissions.Permissions{HostLogins: []permissions.HostLogin{{Labels: permissions.Labels{"env": "prod"}, Logins: logins}}}
}

func newHostEnv(t *testing.T, mods ...func(*envConfig)) *hostEnv {
	t.Helper()
	h := &hostEnv{lookup: []string{"127.0.0.1", "10.1.2.3"}}
	mods = append(mods, func(c *envConfig) {
		if c.tap == nil {
			c.tap = hostTap{h}
		}
		c.options = func(e *env, co *ConnectOptions, o *Options) {
			h.svc = hosts.New(hosts.Options{Store: e.st, Recorder: e.rec, Config: e.config, Clock: e.clock,
				TryName: func(ctx context.Context, host hosts.Host, login string) (bool, error) {
					return h.gw.TryHostName(ctx, host, login)
				},
				Creator: func(ctx context.Context, id string) (hosts.Caller, bool, error) {
					e.cfgMu.Lock()
					bad := h.unreadable
					e.cfgMu.Unlock()
					if bad {
						return hosts.Caller{}, false, errors.New("unreadable")
					}
					u, err := e.auth.GetUser(ctx, id)
					if err != nil || u.Disabled() {
						return hosts.Caller{}, false, err
					}
					p, err := e.auth.Permissions(ctx, id)
					return hosts.Caller{UserID: id, Admin: e.auth.StillAdmin(u), Perms: p, Login: vms.Login(u.Username, u.UID), UID: u.UID, GID: u.GID}, err == nil, err
				}})
			h.svc.SetTokens(enroll.New(enroll.Options{Store: e.st, Recorder: e.rec, Clock: e.clock, Hosts: h.svc}))
			co.Hosts, o.Hosts = h.svc, h.svc
			h.accounts = NewGuestAccounts(GuestOptions{Store: HostGuests{Service: h.svc,
				Open: func(userID, hostID string) []string { return h.gw.GrantsInUse(userID, hostID) }}, Agent: h.agent.do, Clock: e.clock, FullEvery: 2})
			o.HostAccount, o.HostDone = h.accounts.EnsureHost, h.accounts.Check
			d := hosts.Dialer{
				Lookup: func(context.Context, string, string) ([]netip.Addr, error) {
					var out []netip.Addr
					for _, a := range h.lookup {
						out = append(out, netip.MustParseAddr(a))
					}
					return out, nil
				},
				Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if addr != "10.1.2.3:2222" {
						return nil, errors.New("dialed " + addr)
					}
					return (&net.Dialer{}).DialContext(ctx, network, e.sshd.ln.Addr().String())
				},
			}
			dial := HostDialer(e.hub, e.sshd.port, d.DialHost)
			o.DialHost = func(ctx context.Context, host hosts.Host) (net.Conn, error) {
				nc, err := dial(ctx, host)
				if err == nil && h.hop != nil {
					nc = h.hop(nc)
				}
				return nc, err
			}
		}
	})
	h.env = accessEnv(t, mods...)
	h.svc.OnAccess(h.gw.HostChanged)
	h.svc.OnAccess(h.accounts.Check)
	h.auth.OnAccessChanged(h.accounts.AccessChanged)
	// A connection that closes can have the accounts checked.
	h.stopped = append(h.stopped, h.accounts.Wait)
	h.sshd.plain = true
	h.caller = hosts.Caller{UserID: h.admin.ID, Admin: true}
	var err error
	if h.web, err = h.svc.CreateProfile(h.ctx, h.admin.ID, "web", "{}"); err != nil {
		t.Fatal(err)
	}
	h.host = h.register("db-1", map[string]string{"env": "prod"}).Host
	h.ivy = h.user("ivy", auth.RoleDeveloper)
	h.key = h.env.key(h.ivy)
	h.set = h.permissionSet("prod", prodLogins("deploy"), h.ivy)
	return h
}

// register registers the sshd as an agentless host, confirming the others
// that have its key, as the server brave-otter does.
func (h *hostEnv) register(name string, labels map[string]string) hosts.Registered {
	h.t.Helper()
	n := hosts.NewHost{Name: name, Address: "host.example.com", Port: 2222, Profile: "web", Labels: labels,
		HostKey: h.sshd.authorizedHostKeys()[0]}
	r, err := h.svc.Register(h.ctx, h.caller, n)
	if se, ok := errors.AsType[*hostkeys.SharedError](err); ok {
		n.HostKeySharing = se.Sharing
		r, err = h.svc.Register(h.ctx, h.caller, n)
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return r
}

// enroll makes the host one with an agent, whose tunnel leads to the same
// sshd.
func (h *hostEnv) enroll() {
	h.t.Helper()
	if _, err := h.st.DB().Exec(`UPDATE hosts SET mode = 'agent', address = NULL`); err != nil {
		h.t.Fatal(err)
	}
	h.gw.o.DialHost = func(ctx context.Context, _ hosts.Host) (net.Conn, error) {
		return TunnelDialer(h.hub, h.sshd.port)(ctx, Target{Agent: pki.Identity{Kind: pki.KindVM, ID: vmID}})
	}
}

// allow replaces what ivy's permission set holds.
func (h *hostEnv) allow(p permissions.Permissions) {
	h.t.Helper()
	if _, err := h.auth.UpdatePermissionSet(h.ctx, h.set.ID, auth.PermissionSetInput{Permissions: &p}); err != nil {
		h.t.Fatal(err)
	}
}

// publish publishes a version of the host's profile.
func (h *hostEnv) publish(spec string) {
	h.t.Helper()
	s := config.HostProfileSpec(spec)
	if _, err := h.svc.UpdateProfile(h.ctx, h.admin.ID, h.web.ID, hosts.ProfileChange{Spec: &s}); err != nil {
		h.t.Fatal(err)
	}
}

// as runs whoami as login on the host and checks the account it ran in.
func (h *hostEnv) as(address string, key ssh.Signer, login string) {
	h.t.Helper()
	out, errOut, status := run(h.t, h.mustDial(address, key), "whoami")
	if out != login+"\n" || status != 0 {
		h.t.Errorf("%s: whoami = %q, %q, %d; want %s", address, out, errOut, status, login)
	}
}

func TestRegisteredHost(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	for _, a := range []string{"db-1", "deploy+db-1", "deploy+DB-1", h.host.ID, "deploy+" + h.host.ID} {
		h.as(a, h.key, "deploy")
	}
	certs, _, _ := h.sshd.recorded()
	c := certs[len(certs)-1]
	if !slices.Equal(c.ValidPrincipals, []string{"tidepool:host:" + h.host.ID + ":deploy"}) || len(c.CriticalOptions) != 0 || c.KeyId != "tidepool:ivy:host:"+h.host.ID ||
		len(c.Extensions) != 1 {
		t.Errorf("certificate = %+v", c)
	}
	if life := time.Unix(int64(c.ValidBefore), 0).Sub(start); life != time.Hour { //nolint:gosec // G115: a time
		t.Errorf("the certificate lasts %s", life)
	}
	want := "gateway.connect success  ivy " + h.host.ID
	if got := h.audited(); !slices.Contains(got, want) {
		t.Errorf("audited %q, want %q", got, want)
	}
	if d := h.connectDetails(); !strings.Contains(d[0], `"login":"deploy"`) {
		t.Errorf("details %q", d)
	}

	// Refusals.
	for address, want := range map[string]string{
		"root+db-1":    `you don't have the login "root" on host "db-1"; yours there: deploy`,
		"DROP it+db-1": `you don't have the login "DROP it" on host "db-1"`,
		"+db-1":        "no server",
		"deploy+db-9":  "no server",
		"db-1~host":    `you have no server named "db-1"`,
		"db_9.x":       "you have no server named",
		"a~b":          "you have no server named",
	} {
		if msg := h.refused(address, h.key); !strings.Contains(msg, want) {
			t.Errorf("%s: %q, want %q", address, msg, want)
		}
	}

	// Another user sees no such host, and one who only approves access
	// there has no login.
	eve := h.user("eve", auth.RoleDeveloper)
	eveKey := h.env.key(eve)
	if msg := h.refused("deploy+db-1", eveKey); !strings.Contains(msg, "no server") {
		t.Errorf("a host eve can't see: %q", msg)
	}
	h.permissionSet("approver", permissions.Permissions{ApproveAccess: []permissions.ApproveAccess{{Labels: permissions.Labels{"env": "prod"}}}}, eve)
	for _, a := range []string{"db-1", "deploy+db-1"} {
		if msg := h.refused(a, eveKey); !strings.Contains(msg, "ask an admin for") {
			t.Errorf("%s without a login there: %q", a, msg)
		}
	}

	// An admin uses any login they name, and none is picked for them.
	ada := h.env.key(h.admin)
	h.as("root+db-1", ada, "root")
	if msg := h.refused("db-1", ada); !strings.Contains(msg, `name the login to use on host "db-1", as <login>+db-1`) {
		t.Errorf("an admin's plain address: %q", msg)
	}

	// The user's own server of the name comes first.
	h.server(h.ivy, "db-1", vms.StateFailed)
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, `server "db-1" failed`) {
		t.Errorf("an own server of the name: %q", msg)
	}
	h.as("deploy+db-1", h.key, "deploy")
}

// A host name holds what a server's can't, and a missing server isn't
// created in its place.
func TestRegisteredHostNames(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.setConnect("create", "start")
	h.register("DB_2.prod", map[string]string{"env": "prod"})
	h.as("db_2.prod", h.key, "deploy")
	h.as("deploy+DB_2.prod", h.key, "deploy")
	h.as("db-1", h.key, "deploy")
	// The user's own name is what ssh sends when none is given.
	h.register("ivy", map[string]string{"env": "prod"})
	tm := shell(t, h.mustDial("ivy", h.key))
	tm.expect("Registered hosts you have a login on")
	h.as("deploy+ivy", h.key, "deploy")
}

func TestRegisteredHostChoosesALogin(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.allow(prodLogins("deploy", "ubuntu"))
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, `you have several logins on host "db-1" (deploy, ubuntu); connect as <login>+db-1`) {
		t.Errorf("without a terminal: %q", msg)
	}
	tm := shell(t, h.mustDial("db-1", h.key))
	tm.expect("Your logins on host db-1:")
	tm.send("2\r")
	tm.send("hello\r")
	tm.expect("hello")
	certs, _, _ := h.sshd.recorded()
	if got := certs[len(certs)-1].ValidPrincipals; !slices.Equal(got, []string{"tidepool:host:" + h.host.ID + ":ubuntu"}) {
		t.Errorf("chose %q", got)
	}
	// Taken away while the question waits.
	tm = shell(t, h.mustDial("db-1", h.key))
	tm.expect("Your logins on host db-1:")
	h.allow(prodLogins("deploy"))
	tm.send("2\r")
	tm.expect(`you don't have the login "ubuntu" on host "db-1"`)
	h.allow(prodLogins("deploy", "ubuntu"))
	tm = shell(t, h.mustDial("db-1", h.key))
	tm.expect("Your logins")
	tm.send("\x03")
	tm.expect("closed without connecting")
}

func TestRegisteredHostMenu(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t, func(c *envConfig) { c.maxListed = 2 })
	h.serverID(h.ivy, "eeeeeeeeeeeeeeeeeeeeeeeeee", "calm-heron", vms.StateFailed)
	pick := func(answer string) {
		t.Helper()
		tm := shell(t, h.mustDial("ivy", h.key))
		tm.expect("Registered hosts you have a login on")
		tm.expect("  2  db-1  deploy")
		tm.send(answer + "\r")
		tm.send("hello\r")
		tm.expect("hello")
	}
	pick("2")
	pick("deploy+db-1")
	if d := h.connectDetails(); len(d) != 2 || !strings.Contains(d[1], `"connect":"menu"`) {
		t.Errorf("details %q", d)
	}
	h.register("db-2", map[string]string{"env": "prod"})
	h.register("db-3", map[string]string{"env": "prod"})
	h.register("db-4", map[string]string{"env": "dev"})
	h.allow(prodLogins("deploy", "ubuntu"))
	tm := shell(t, h.mustDial("ivy", h.key))
	tm.expect("and more, not listed; connect to one with ssh <login>+<host>@<gateway>")
	if strings.Contains(tm.out.String(), "db-3") || strings.Contains(tm.out.String(), "db-4") {
		t.Errorf("the menu lists %q", tm.out.String())
	}
	tm.send("root+db-1\r")
	tm.expect(`You don't have the login "root" on host "db-1"`)
	tm.send("3\r")
	tm.expect("Your logins on host db-2:")
	tm.send("1\r")
	tm.send("hello\r")
	tm.expect("hello")

	// What can't be read ends the menu.
	h.setUnreadable(true)
	tm = shell(t, h.mustDial("ivy", h.key))
	tm.expect("the gateway couldn't look up the server")
	h.setUnreadable(false)
	tm = shell(t, h.mustDial("ivy", h.key))
	tm.expect("db-1")
	h.setUnreadable(true)
	tm.send("db-1\r")
	tm.expect("the gateway couldn't look up the server")
}

func (h *hostEnv) setUnreadable(b bool) {
	h.cfgMu.Lock()
	defer h.cfgMu.Unlock()
	h.unreadable = b
}

// ssh -J gateway deploy@db-1 logs in as deploy, and another name, which
// ssh may send by itself, as the only login there is.
func TestRegisteredHostJump(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	c := h.mustDial("ivy", h.key)
	for dest, want := range map[string]string{"db-1:22": "deploy", "deploy+db-1:22": "deploy"} {
		if out, _, status := run(t, h.mustJump(c, dest, h.key), "whoami"); out != want+"\n" || status != 0 {
			t.Errorf("%s: %q, %d", dest, out, status)
		}
	}
	h.allow(prodLogins("deploy", "anyone"))
	if out, _, status := run(t, h.mustJump(c, "db-1:22", h.key), "whoami"); out != "anyone\n" || status != 0 {
		t.Errorf("with the SSH user name a login: %q, %d", out, status)
	}
	h.register("db_2", map[string]string{"env": "prod"})
	if out, _, status := run(t, h.mustJump(c, "db_2:22", h.key), "whoami"); out != "anyone\n" || status != 0 {
		t.Errorf("a name no server has: %q, %d", out, status)
	}
	if _, err := h.jumpTo(c, "db-9:22", h.key); err == nil {
		t.Error("jumped to no host")
	}
}

// Every way ivy loses the login closes her connection at once, with no
// sweep, and a change that keeps it doesn't.
func TestLosingAHostLoginCloses(t *testing.T) {
	t.Parallel()
	profile, address := "other", "elsewhere.example.com"
	for name, tc := range map[string]struct {
		lose func(h *hostEnv)
		why  string
		// again is set when she can connect again.
		again bool
	}{
		"the set loses the login": {func(h *hostEnv) { h.allow(prodLogins("ubuntu")) }, "no longer has the login", false},
		"the set loses the hosts": {func(h *hostEnv) { h.allow(permissions.Permissions{}) }, "no longer sees it", false},
		"the host loses the label": {func(h *hostEnv) {
			_, _ = h.svc.SetLabels(h.ctx, h.caller, h.host.ID, hosts.LabelChange{Remove: []string{"env"}})
		}, "no longer sees it", false},
		"standing access is turned off": {func(h *hostEnv) { h.publish(`{"standing_access": false}`) }, "no longer has the login", false},
		"no mapped logins":              {func(h *hostEnv) { h.publish(`{"login_mode": "created"}`) }, "no longer has the login", false},
		"another profile": {func(h *hostEnv) {
			_, _ = h.svc.CreateProfile(h.ctx, h.admin.ID, profile, `{"standing_access": false}`)
			_, _ = h.svc.Update(h.ctx, h.caller, h.host.ID, hosts.HostChange{Profile: &profile})
		}, "no longer has the login", false},
		"the host defaults break the profile": {func(h *hostEnv) {
			h.cfgMu.Lock()
			h.cfg.HostDefaults.Enforcement = "sometimes"
			h.cfgMu.Unlock()
			h.svc.ConfigReloaded()
		}, "no longer has the login", false},
		"the host is deregistered": {func(h *hostEnv) { _, _ = h.svc.Deregister(h.ctx, h.caller, h.host.ID, hosts.DeregisterOptions{}) }, "the host is gone", false},
		"the host's address changes": {func(h *hostEnv) {
			_, _ = h.svc.Update(h.ctx, h.caller, h.host.ID, hosts.HostChange{Address: &address})
		}, "the host's address changed", true},
		"more is recorded": {func(h *hostEnv) { h.publish(`{"recording": "output_input"}`) }, "recorded more now", true},
		"the access can't be read": {func(h *hostEnv) {
			h.setUnreadable(true)
			h.gw.HostChanged("")
			h.setUnreadable(false)
		}, "can't be read", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHostEnv(t)
			h.publish(`{"recording": "output"}`)
			c := h.mustDial("db-1", h.key)
			tm := command(t, c, "hang")
			h.noted("output")
			// Changes that keep the login, and one to another host.
			h.allow(prodLogins("deploy", "ubuntu"))
			h.publish(`{"recording": "off"}`)
			h.publish(`{"recording": "output"}`)
			h.gw.HostChanged("another")
			_, _ = h.svc.SetLabels(h.ctx, h.caller, h.host.ID, hosts.LabelChange{Set: map[string]string{"tier": "db"}})
			if out, _, status := run(t, c, "whoami"); out != "deploy\n" || status != 0 {
				t.Fatalf("after changes that keep the login: %q, %d", out, status)
			}
			tc.lose(h)
			waitClosed(t, c)
			if !strings.Contains(h.logs.String(), tc.why) {
				t.Errorf("the close wasn't logged as %q", tc.why)
			}
			tm.expect(`host "db-1"`)
			tm.expect("so this connection closed")
			if msg, status := whoami(t, h.env, "deploy+db-1", h.key); (status == 0) != tc.again {
				t.Errorf("connecting again: %q, %d", msg, status)
			}
		})
	}
}

// noted waits until the sessions open on ivy's connections are recorded
// under the policies, in order.
func (h *hostEnv) noted(policies ...string) {
	h.t.Helper()
	slices.Sort(policies)
	eventually(h.t, "sessions recorded as "+strings.Join(policies, ", "), func() bool {
		got := []string{}
		for _, c := range h.gw.userConns(h.ivy.ID, "") {
			if reg, ok := c.hostOf(); ok {
				for _, p := range reg.policies {
					got = append(got, p)
				}
			}
		}
		slices.Sort(got)
		return slices.Equal(got, policies)
	})
}

// A connection closes when one of its open sessions is recorded less than
// the profile says now, whatever the connection opened under.
func TestASessionRecordedLessCloses(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.publish(`{"recording": "output_input"}`)
	c := h.mustDial("db-1", h.key)
	_ = command(t, c, "hang")
	h.noted("output_input")
	h.publish(`{"recording": "off"}`)
	// One that ended leaves nothing unrecorded.
	if out, _, status := run(t, c, "whoami"); out != "deploy\n" || status != 0 {
		t.Fatalf("under off: %q, %d", out, status)
	}
	h.noted("output_input")
	h.publish(`{"recording": "output_input"}`)
	if out, _, status := run(t, c, "whoami"); out != "deploy\n" || status != 0 {
		t.Fatalf("with no session under off: %q, %d", out, status)
	}
	h.publish(`{"recording": "off"}`)
	_ = command(t, c, "hang")
	h.noted("off", "output_input")
	h.publish(`{"recording": "output_input"}`)
	waitClosed(t, c)

	// The profile changes as a session starts, after it read its policy.
	h.publish(`{"recording": "off"}`)
	c = h.mustDial("db-1", h.key)
	var once sync.Once
	h.started = func() { once.Do(func() { h.publish(`{"recording": "output"}`) }) }
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	// It may close before the command's request is answered.
	_ = sess.Start("hang")
	waitClosed(t, c)
}

// blockedChannel is a session channel whose client reads nothing.
type blockedChannel struct {
	ssh.Channel
	stop chan struct{}
}

func (b blockedChannel) Stderr() io.ReadWriter { return b }
func (b blockedChannel) Read([]byte) (int, error) {
	return 0, io.EOF
}

func (b blockedChannel) Write([]byte) (int, error) {
	<-b.stop
	return 0, io.EOF
}

// While a client that doesn't read holds up the message, nothing reaches
// the host: not a new session, input to an open one, or a forward.
func TestLosingAHostCutsItOffFirst(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t, func(c *envConfig) {
		// A forward to a host's loopback goes through its sshd, as the
		// login, and never to a devcontainer through an agent.
		c.containerDial = func(context.Context, Target, string, int) (net.Conn, error) {
			t.Error("a forward on a registered host went to a devcontainer")
			return nil, errors.New("no devcontainer")
		}
	})
	p := prodLogins("deploy")
	p.PortForwarding = true
	h.allow(p)
	c := h.mustDial("db-1", h.key)
	tm := shell(t, c)
	tm.send("before\r")
	tm.expect("before")
	fwd, err := c.Dial("tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	conn := h.gw.userConns(h.ivy.ID, "")[0]
	stop := make(chan struct{})
	defer close(stop)
	defer conn.addHostSession(&tapped{down: blockedChannel{stop: stop}})()
	_, _, before := h.sshd.recorded()
	h.allow(prodLogins("ubuntu"))
	if conn.closedBy.Load() != byGateway {
		t.Fatal("the connection isn't closing")
	}
	// The connection is still up: the clock, which ends the wait, stands.
	if s, err := c.NewSession(); err == nil {
		t.Error("a new session opened")
		_ = s.Close()
	} else if !strings.Contains(err.Error(), "closing this connection") {
		t.Errorf("a new session: %v", err)
	}
	if nc, err := c.Dial("tcp", "127.0.0.1:81"); err == nil {
		t.Error("a new forward opened")
		_ = nc.Close()
	}
	if ok, _, err := c.SendRequest(reqTCPIPForward, true, ssh.Marshal(struct {
		Addr string
		Port uint32
	}{"127.0.0.1", 0})); ok || err != nil {
		t.Errorf("a remote forward: %v, %v", ok, err)
	}
	// Typed into a session that may have closed by now.
	_, _ = io.WriteString(tm.in, "after\r")
	if _, err := fwd.Read(make([]byte, 1)); err == nil {
		t.Error("the open forward still answers")
	}
	tm.expect("so this connection closed")
	if strings.Contains(tm.out.String(), "after") {
		t.Error("the open shell still ran what was typed")
	}
	if _, _, got := h.sshd.recorded(); len(got) != len(before) {
		t.Errorf("the host got more channels: %q", got[len(before):])
	}
	closed := make(chan struct{})
	go func() { _ = c.Wait(); close(closed) }()
	eventually(t, "the close", func() bool {
		h.clock.Advance(closeNoticeWait)
		select {
		case <-closed:
			return true
		default:
			return false
		}
	})
}

// A client that doesn't read why its connection closes holds the close up
// for closeNoticeWait at most, and a file transfer isn't told at all.
func TestTellingAHostSessionIsBounded(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	c := h.mustDial("db-1", h.key)
	_, _, _ = run(t, c, "whoami")
	conn := h.gw.userConns(h.ivy.ID, "")[0]
	eventually(t, "the command's end", func() bool {
		conn.mu.Lock()
		defer conn.mu.Unlock()
		return len(conn.hostSessions) == 0
	})
	sftp := &tapped{down: blockedChannel{}}
	sftp.quiet.Store(true)
	defer conn.addHostSession(sftp)()
	if got := conn.holdHostSessions(); len(got) != 0 || tellHost(got, "no") != nil {
		t.Error("a file transfer was told")
	}
	stop := make(chan struct{})
	defer close(stop)
	defer conn.addHostSession(&tapped{down: blockedChannel{stop: stop}})()
	h.allow(prodLogins("ubuntu"))
	closed := make(chan struct{})
	go func() { _ = c.Wait(); close(closed) }()
	eventually(t, "the close", func() bool {
		h.clock.Advance(closeNoticeWait)
		select {
		case <-closed:
			return true
		default:
			return false
		}
	})
}

// Another user names the server they share after a host: the host keeps
// its name wherever it is typed, and the server's id reaches the server.
func TestSharedServerWithAHostsName(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	owner := h.user("deploy", auth.RoleDeveloper)
	pairing := h.env.set("pairing", permissions.ServerConnect)
	db, own := h.sharedServer(owner, vmID, "db-1", vms.StateRunning), h.sharedServer(owner, otherID, "ivy", vms.StateRunning)
	h.share(db, owner, auth.SubjectUser, h.ivy.ID, pairing.ID)
	h.share(own, owner, auth.SubjectUser, h.ivy.ID, pairing.ID)
	for address, want := range map[string]string{"db-1": "deploy", "deploy+db-1": "deploy", vmID: "ivy", "deploy+" + vmID: "ivy"} {
		h.as(address, h.key, want)
		outer := h.mustDial("nobody+x", h.key)
		if out, _, status := run(t, h.mustJump(outer, address+":22", h.key), "whoami"); out != want+"\n" || status != 0 {
			t.Errorf("a jump to %s: %q, %d", address, out, status)
		}
	}
	if msg := h.refused("db-1~host", h.key); !strings.Contains(msg, `you have no server named "db-1"`) {
		t.Errorf("the host itself: %q", msg)
	}

	// The menu says what reaches the server. A host that has the user's
	// own name opens it, whoever shares a server of that name.
	h.register("ivy", map[string]string{"env": "prod"})
	onHost := "tidepool:host:" + h.host.ID + ":deploy"
	for answer, want := range map[string]string{"db-1": onHost, "deploy+db-1": onHost, vmID: vms.Principal(vmID, "ivy")} {
		tm := shell(t, h.mustDial("ivy", h.key))
		tm.expect("deploy+db-1: a registered host is named db-1 too; ssh " + vmID + "@<gateway> reaches the server")
		tm.expect("Type a number")
		tm.send(answer + "\r")
		tm.send("hello\r")
		tm.expect("hello")
		certs, _, _ := h.sshd.recorded()
		if got := certs[len(certs)-1].ValidPrincipals; !slices.Equal(got, []string{want}) {
			t.Errorf("the menu's %s logged in as %q", answer, got)
		}
	}

	// Without a login on the host the refusal names the server's id, and
	// one who can't see the host gets the server.
	eve, sam := h.user("eve", auth.RoleDeveloper), h.user("sam", auth.RoleDeveloper)
	h.share(db, owner, auth.SubjectUser, eve.ID, pairing.ID)
	h.share(db, owner, auth.SubjectUser, sam.ID, pairing.ID)
	h.permissionSet("approver", permissions.Permissions{ApproveAccess: []permissions.ApproveAccess{{Labels: permissions.Labels{"env": "prod"}}}}, eve)
	if msg := h.refused("db-1", h.env.key(eve)); !strings.Contains(msg, `A server "deploy" shared with you has the same name; its id reaches it: `+vmID) {
		t.Errorf("without a login: %q", msg)
	}
	h.as("db-1", h.env.key(sam), "sam")

	// The host's own refusal names it too, for an admin, whose any login
	// is one there, and one who chose a login.
	h.sshd.mu.Lock()
	h.sshd.refuseLogin = "deploy"
	h.sshd.mu.Unlock()
	hint := `A server "deploy" shared with you has the same name; its id reaches it: ` + vmID
	if msg := h.refused("deploy+db-1", h.key); !strings.Contains(msg, "didn't accept") || !strings.Contains(msg, hint) {
		t.Errorf("refused by the host: %q", msg)
	}
	h.allow(prodLogins("deploy", "ubuntu"))
	tm := shell(t, h.mustDial("db-1", h.key))
	tm.expect("Your logins on host db-1:")
	tm.send("1\r")
	tm.expect("its id reaches it: " + vmID)
}

// On a connection to a server or a host, the plain name of a host is that
// machine's to forward to, and <login>+<host> still jumps.
func TestForwardToAHostsName(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.serverID(h.ivy, vmID, "web", vms.StateRunning)
	p := prodLogins("deploy")
	p.PortForwarding = true
	h.allow(p)
	echoes := func(c *ssh.Client, dest string) {
		t.Helper()
		nc, err := c.Dial("tcp", dest)
		if err != nil {
			t.Errorf("a forward to %s: %v", dest, err)
			return
		}
		defer func() { _ = nc.Close() }()
		// A jump would answer with the gateway's SSH version.
		_, _ = nc.Write([]byte("ping"))
		b := make([]byte, 4)
		if _, err := io.ReadFull(nc, b); err != nil || string(b) != "ping" {
			t.Errorf("%s answered %q, %v", dest, b, err)
		}
	}
	jumps := func(c *ssh.Client, dest string) *ssh.Client {
		t.Helper()
		nested := h.mustJump(c, dest, h.key)
		if out, _, status := run(t, nested, "whoami"); out != "deploy\n" || status != 0 {
			t.Errorf("a jump to %s: %q, %d", dest, out, status)
		}
		return nested
	}
	web := h.mustDial("web", h.key)
	echoes(web, "db-1:22")
	echoes(web, h.host.ID+":22")
	jumps(web, "deploy+db-1:22")
	h.as("web", h.key, "ivy")

	// A user without a login there forwards to it all the same.
	h.allow(permissions.Permissions{PortForwarding: true, ApproveAccess: []permissions.ApproveAccess{{Labels: permissions.Labels{"env": "prod"}}}})
	echoes(h.mustDial("web", h.key), "db-1:22")

	// Through a host, and once a connection that could have been a jump's
	// is on a server.
	h.allow(p)
	h.servers.set(func(f *fakeFleet) { f.list[0].Name = "ivy" })
	outer := h.mustDial("ivy", h.key)
	echoes(jumps(outer, "db-1:22"), "db-1:22")
	on := h.mustDial("ivy", h.key)
	_, _, _ = run(t, on, "whoami")
	echoes(on, "db-1:22")
}

// A login the host's sshd doesn't take isn't worth another try.
func TestHostRefusesTheLogin(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.sshd.mu.Lock()
	h.sshd.refuseLogin = "deploy"
	h.sshd.mu.Unlock()
	msg := h.refused("db-1", h.key)
	for _, want := range []string{`host "db-1" didn't accept the login "deploy"`, "the account exists", "TrustedUserCAKeys"} {
		if !strings.Contains(msg, want) {
			t.Errorf("%q doesn't say %q", msg, want)
		}
	}
	if strings.Contains(msg, "try again") {
		t.Errorf("told to try again: %q", msg)
	}
}

// TestTurnedAway: an sshd that closes the connection before SSH starts,
// as it does for a while after failed logins, is said to do that, and to
// be worth another try later.
func TestTurnedAway(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	for _, said := range []string{"Not allowed at this time\r\n", "Exceeded MaxStartups\r\n", "-"} {
		h.sshd.mu.Lock()
		h.sshd.turnAway = said
		h.sshd.mu.Unlock()
		msg := h.refused("db-1", h.key)
		for _, want := range []string{"the host's sshd takes no new connections from Tidepool right now", "try again in a minute", "PerSourcePenalties"} {
			if !strings.Contains(msg, want) {
				t.Errorf("%q: %q doesn't say %q", said, msg, want)
			}
		}
	}
	// One that began SSH, or that isn't sshd, is another failure.
	for _, said := range []string{"SSH-2.0-x\r\n", "hello\r\nSSH-2.0-x\r\n", strings.Repeat("x", 2*maxGreeting)} {
		h.sshd.mu.Lock()
		h.sshd.turnAway = said
		h.sshd.mu.Unlock()
		if msg := h.refused("db-1", h.key); strings.Contains(msg, "takes no new connections") {
			t.Errorf("%q: %q", said, msg)
		}
	}
}

// TestTunnelLostInHandshake: a tunnel that ends before a server's sshd
// said anything isn't said to be its sshd turning the gateway away.
func TestTunnelLostInHandshake(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	key := e.key(vera)
	const away = "takes no new connections"
	e.sshd.mu.Lock()
	e.sshd.turnAway = "-"
	e.sshd.mu.Unlock()
	if msg := e.refused("brave-otter", key); !strings.Contains(msg, away) {
		t.Errorf("turned away: %q", msg)
	}
	tun, _ := e.hub.Get(pki.Identity{Kind: pki.KindVM, ID: vmID})
	e.sshd.mu.Lock()
	e.sshd.before = func() { _ = tun.Close() }
	e.sshd.mu.Unlock()
	if msg := e.refused("brave-otter", key); strings.Contains(msg, away) || !strings.Contains(msg, "couldn't connect to server") {
		t.Errorf("a lost tunnel: %q", msg)
	}
}

func TestHostSessionLimitMessages(t *testing.T) {
	t.Parallel()
	var h *hostEnv
	h = newHostEnv(t, func(c *envConfig) {
		c.policy = func(ctx context.Context, tg Target) (SessionPolicy, error) {
			return PolicyByKind(nil, h.svc, h.config)(ctx, tg)
		}
	})
	h.publish(`{"sessions": {"max_duration": "2h"}}`)
	tm := command(t, h.mustDial("db-1", h.key), "hang")
	h.noted("output_input")
	h.clock.Advance(time.Hour + 50*time.Minute)
	tm.expect("sessions to this host last at most 2h")
	h.clock.Advance(10 * time.Minute)
	tm.expect("the longest sessions to this host may last")
}

// An admin who is demoted loses the logins no rule gives them, and keeps
// the others.
func TestDemotedAdminLosesHostLogins(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	bo := h.user("bo", auth.RoleAdmin)
	key := h.env.key(bo)
	h.permissionSet("ops", prodLogins("ubuntu"), bo)
	root, ubuntu := h.mustDial("root+db-1", key), h.mustDial("ubuntu+db-1", key)
	for _, c := range []*ssh.Client{root, ubuntu} {
		_, _, _ = run(t, c, "whoami")
	}
	role := auth.RoleDeveloper
	if _, err := h.auth.UpdateUser(h.ctx, &auth.Principal{User: h.admin, Role: auth.RoleAdmin}, bo.ID, auth.UserChange{Role: &role}); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, root)
	if msg := h.refused("root+db-1", key); !strings.Contains(msg, `you don't have the login "root"`) {
		t.Errorf("root after the demotion: %q", msg)
	}
	h.as("ubuntu+db-1", key, "ubuntu")
}

// The sweep closes what no change told of.
func TestHostSweep(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	c := h.mustDial("db-1", h.key)
	_, _, _ = run(t, c, "whoami")
	ctx, stop := context.WithCancel(h.ctx)
	done := make(chan struct{})
	go func() { h.gw.RunHostSweep(ctx); close(done) }()
	if _, err := h.st.DB().Exec(`DELETE FROM host_labels`); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() { _ = c.Wait(); close(closed) }()
	eventually(t, "the sweep", func() bool {
		h.clock.Advance(hostSweepEvery)
		select {
		case <-closed:
			return true
		default:
			return false
		}
	})
	stop()
	<-done
}

// racingHosts changes the access each time the hop read it.
type racingHosts struct {
	Hosts
	after func()
}

func (r racingHosts) Access(ctx context.Context, userID, id string) (hosts.Access, error) {
	a, err := r.Hosts.Access(ctx, userID, id)
	r.after()
	return a, err
}

func TestHostAccessChangesDuringTheHop(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	conns := func() (out []*conn) { return h.gw.userConns(h.ivy.ID, "") }
	// A change as the access is read makes the hop read it again.
	n := 0
	h.gw.o.Hosts = racingHosts{h.svc, func() {
		if n++; n == 1 {
			for _, c := range conns() {
				c.hostChanged()
			}
		}
	}}
	h.as("db-1", h.key, "deploy")
	if n != 2 {
		t.Errorf("the access was read %d times", n)
	}
	h.gw.o.Hosts = racingHosts{h.svc, func() {
		for _, c := range conns() {
			c.hostChanged()
		}
	}}
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, `access to host "db-1" changed just now`) {
		t.Errorf("access that keeps changing: %q", msg)
	}
	// The host goes between the route and the hop.
	h.gw.o.Hosts = goneHosts{h.svc}
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, `there is no host "db-1" that you can reach`) {
		t.Errorf("a host that went: %q", msg)
	}
	h.gw.o.Hosts = racingHosts{h.svc, func() {}}
	h.gw.o.DialHost = nil
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, "reaches no registered hosts") {
		t.Errorf("without a dialer: %q", msg)
	}
}

type goneHosts struct{ Hosts }

func (goneHosts) Access(context.Context, string, string) (hosts.Access, error) {
	return hosts.Access{}, hosts.ErrNotFound
}

// A host is refused when what decides about it can't be read, when its
// address leads elsewhere, and when its key isn't the pinned one.
func TestRegisteredHostRefused(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.setUnreadable(true)
	if msg := h.refused("deploy+db-1", h.key); !strings.Contains(msg, "couldn't look up") {
		t.Errorf("unreadable: %q", msg)
	}
	if msg := h.refused("db_1", h.key); !strings.Contains(msg, "couldn't look up") {
		t.Errorf("unreadable: %q", msg)
	}
	h.setUnreadable(false)
	n := h.sshd.connCount()
	h.lookup = []string{"127.0.0.1", "64:ff9b::a9fe:a9fe"}
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, `the address of host "db-1" leads to one Tidepool doesn't connect to`) {
		t.Errorf("a refused address: %q", msg)
	}
	if !strings.Contains(h.logs.String(), "64:ff9b::a9fe:a9fe") {
		t.Error("the refused address wasn't logged")
	}
	h.lookup = []string{"10.9.9.9"}
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, `the gateway couldn't connect to host "db-1"`) {
		t.Errorf("an address that doesn't answer: %q", msg)
	}
	h.lookup = []string{"10.1.2.3"}
	h.publish(`{"standing_access": false}`)
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, `host "db-1" allows no standing access`) {
		t.Errorf("no standing access: %q", msg)
	}
	h.publish(`{"login_mode": "created"}`)
	if msg := h.refused("deploy+db-1", h.key); !strings.Contains(msg, `host "db-1" allows only accounts Tidepool makes, and has no agent to make them`) {
		t.Errorf("no mapped logins: %q", msg)
	}
	h.cfgMu.Lock()
	h.cfg.HostDefaults.Enforcement = "sometimes"
	h.cfgMu.Unlock()
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, `the profile of host "db-1" has problems`) {
		t.Errorf("a profile with problems: %q", msg)
	}
	h.cfgMu.Lock()
	h.cfg.HostDefaults.Enforcement = "gateway_only"
	h.cfgMu.Unlock()
	h.publish(`{}`)
	if h.sshd.connCount() != n {
		t.Error("a refused connection logged in")
	}

	_, other := newSigner(t)
	h.sshd.setHostKeys(other)
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, `host "db-1" presented an SSH host key that doesn't match`) {
		t.Errorf("another key: %q", msg)
	}
	// Without a pinned key the first connection goes no further, and
	// neither does the next.
	if _, err := h.st.DB().Exec(`DELETE FROM host_keys WHERE target_kind = 'host'`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if msg := h.refused("db-1", h.key); !strings.Contains(msg, `host "db-1" presented an SSH host key Tidepool hasn't pinned`) {
			t.Errorf("no key: %q", msg)
		}
	}
	var state sql.NullString
	if err := h.st.DB().QueryRow(`SELECT state FROM host_keys WHERE target_kind = 'host'`).Scan(&state); err != nil || state.String != "pending" {
		t.Errorf("the key is %q, %v", state.String, err)
	}
	if h.sshd.connCount() != n {
		t.Error("a refused key was given a certificate")
	}
}

// An agent-enrolled host is reached through its tunnel, never at an
// address, and its certificate is good for the tunnel alone.
func TestEnrolledHostThroughItsTunnel(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	if _, err := h.st.DB().Exec(`UPDATE hosts SET mode = 'agent', address = NULL`); err != nil {
		t.Fatal(err)
	}
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, `host "db-1" is not connected to Tidepool right now`) {
		t.Errorf("without a tunnel: %q", msg)
	}
	dial := h.gw.o.DialHost
	h.gw.o.DialHost = func(ctx context.Context, host hosts.Host) (net.Conn, error) {
		if _, err := dial(ctx, host); err == nil {
			t.Error("a host without a tunnel answered")
		}
		// The env's one tunnel leads to the same sshd.
		return TunnelDialer(h.hub, h.sshd.port)(ctx, Target{Agent: pki.Identity{Kind: pki.KindVM, ID: vmID}})
	}
	h.as("db-1", h.key, "deploy")
	certs, _, _ := h.sshd.recorded()
	if got := certs[len(certs)-1].CriticalOptions["source-address"]; got != "127.0.0.1/32,::1/128" {
		t.Errorf("source-address = %q", got)
	}
}

// Mosh's session goes to the same login on the host.
func TestRegisteredHostMosh(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(&MoshOpen{Term: "xterm", Cols: 80, Rows: 24})
	h := newHostEnv(t, func(c *envConfig) { c.mosh, c.tap = m, newFakeTap() })
	h.allow(prodLogins("deploy", "ubuntu"))
	c := h.mustDial("ubuntu+db-1", h.key)
	_, _, _ = run(t, c, "mosh-server new")
	select {
	case s := <-m.sessions:
		_ = s.Close()
	case err := <-m.openErrs:
		t.Fatal(err)
	}
	certs, _, _ := h.sshd.recorded()
	if got := certs[len(certs)-1].ValidPrincipals; !slices.Equal(got, []string{"tidepool:host:" + h.host.ID + ":ubuntu"}) {
		t.Errorf("mosh logged in as %q", got)
	}
}

func TestPolicyByKind(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	servers := func(context.Context, Target) (SessionPolicy, error) { return SessionPolicy{MaxPerUser: 7}, nil }
	p := PolicyByKind(servers, h.svc, h.config)
	vm := Target{Agent: pki.Identity{Kind: pki.KindVM, ID: vmID}}
	if got, err := p(h.ctx, vm); err != nil || got.MaxPerUser != 7 {
		t.Errorf("a server's = %+v, %v", got, err)
	}
	h.publish(`{"sessions": {"max_duration": "2h", "idle_disconnect": "10m"}}`)
	host := Target{Agent: pki.Identity{Kind: pki.KindHost, ID: h.host.ID}}
	got, err := p(h.ctx, host)
	if err != nil || got.MaxPerUser != DefaultMaxSessionsPerUser || got.MaxDuration != 2*time.Hour || got.IdleDisconnect != 10*time.Minute ||
		!slices.Equal(got.Warnings, DefaultSessionPolicy().Warnings) {
		t.Errorf("a host's = %+v, %v", got, err)
	}
	host.Agent.ID = "gone"
	if _, err := p(h.ctx, host); err == nil {
		t.Error("a host that is gone has a policy")
	}
}

func TestTargetAddress(t *testing.T) {
	t.Parallel()
	for want, tg := range map[string]Target{
		"v":        {Agent: pki.Identity{Kind: pki.KindVM, ID: "v"}, Login: "ivy"},
		"v~host":   {Agent: pki.Identity{Kind: pki.KindVM, ID: "v"}, Host: true},
		"deploy+h": {Agent: pki.Identity{Kind: pki.KindHost, ID: "h"}, Login: "deploy"},
	} {
		if got := tg.address(); got != want {
			t.Errorf("address = %q, want %q", got, want)
		}
	}
}

// agentHost makes db-1 a host with an agent, whose tunnel leads to the
// sshd, with its key pinned as its agent reported it.
func (h *hostEnv) agentHost() {
	h.t.Helper()
	if _, err := h.st.DB().Exec(`UPDATE hosts SET mode = 'agent', address = NULL; UPDATE host_keys SET source = 'agent', decided_by = 'agent'
		WHERE target_kind = 'host'`); err != nil {
		h.t.Fatal(err)
	}
	h.gw.o.DialHost = func(ctx context.Context, _ hosts.Host) (net.Conn, error) {
		return TunnelDialer(h.hub, h.sshd.port)(ctx, Target{Agent: pki.Identity{Kind: pki.KindVM, ID: vmID}})
	}
}

// A host whose agent reports the key of another that only its own agent
// vouches for closes the connections to that one, and nobody connects to
// either until an admin accepts the key for one (§7.11.7). An agent's new
// key leaves the connections open.
func TestHeldHostKeyCloses(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.agentHost()
	h.keys.OnChange(func(id pki.Identity) { h.gw.HostChanged(id.ID) })
	c := h.mustDial("db-1", h.key)
	if out, _, status := run(t, c, "whoami"); out != "deploy\n" || status != 0 {
		t.Fatalf("whoami = %q, %d", out, status)
	}
	who := pki.Identity{Kind: pki.KindHost, ID: h.host.ID}
	old := h.sshd.hostKeys()
	h.sshd.setHostKeys(ed25519Signer(t))
	h.clock.Advance(2 * hostkeys.ReportInterval)
	if err := h.keys.Report(h.ctx, who, h.sshd.authorizedHostKeys()); err != nil {
		t.Fatal(err)
	}
	h.gw.HostChanged(h.host.ID)
	if out, _, status := run(t, c, "whoami"); out != "deploy\n" || status != 0 {
		t.Errorf("after the host's key changed: %q, %d", out, status)
	}
	h.sshd.setHostKeys(old...)
	h.clock.Advance(2 * hostkeys.ReportInterval)
	if err := h.keys.Report(h.ctx, who, h.sshd.authorizedHostKeys()); err != nil {
		t.Fatal(err)
	}

	if _, err := h.st.DB().Exec(`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at, enrolled_by_admin)
		SELECT 'thief', 'thief', profile_id, 'agent', 'active', enrolled_by, enrolled_at, updated_at, 1 FROM hosts`); err != nil {
		t.Fatal(err)
	}
	if err := h.keys.Report(h.ctx, pki.Identity{Kind: pki.KindHost, ID: "thief"}, h.sshd.authorizedHostKeys()); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, c)
	if !strings.Contains(h.logs.String(), "the host's SSH key is held back") {
		t.Error("the close wasn't logged with its reason")
	}
	if msg, status := whoami(t, h.env, "db-1", h.key); status == 0 || !strings.Contains(msg, "review the key on Needs attention") {
		t.Errorf("a held key: %q, %d", msg, status)
	}
	ks, err := h.keys.List(h.ctx, pki.KindHost, h.host.ID)
	if err != nil || len(ks) != 1 {
		t.Fatalf("keys = %+v, %v", ks, err)
	}
	if _, err := h.keys.Accept(h.ctx, pki.KindHost, h.host.ID, ks[0].ID, h.seen(h.host.ID, ks[0])); err != nil {
		t.Fatal(err)
	}
	h.as("db-1", h.key, "deploy")
}

// seen is what an admin sees and confirms before they accept the key.
func (h *hostEnv) seen(host string, k hostkeys.Key) hostkeys.Confirm {
	h.t.Helper()
	ds, err := h.keys.Decisions(h.ctx, host)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, d := range ds {
		if d.Key.ID == k.ID {
			c := hostkeys.Confirm{Sharing: d.Sharing}
			for _, k := range d.Keys {
				c.Fingerprints = append(c.Fingerprints, k.Fingerprint)
			}
			return c
		}
	}
	h.t.Fatalf("no decision about %s", k.Fingerprint)
	return hostkeys.Confirm{}
}

// An agentless host registered without a key is reached only once an
// admin accepts the one it shows, and a changed key blocks it until an
// admin accepts or pastes the new one, or registers the host again.
func TestAgentlessHostKeys(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	r, err := h.svc.Register(h.ctx, h.caller, hosts.NewHost{Name: "bare", Address: "host.example.com", Port: 2222, Profile: "web",
		Labels: map[string]string{"env": "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	certs := h.sshd.certCount()
	refused := func(want string) {
		t.Helper()
		if msg, status := whoami(t, h.env, "bare", h.key); status == 0 || !strings.Contains(msg, want) {
			t.Errorf("connecting = %q, %d; want %q", msg, status, want)
		}
		if n := h.sshd.certCount(); n != certs {
			t.Error("a certificate was offered")
		}
	}
	accept := func() {
		t.Helper()
		ks, _ := h.keys.List(h.ctx, pki.KindHost, r.ID)
		if _, err := h.keys.Accept(h.ctx, pki.KindHost, r.ID, ks[len(ks)-1].ID, h.seen(r.ID, ks[len(ks)-1])); err != nil {
			t.Fatal(err)
		}
		h.as("bare", h.key, "deploy")
		certs = h.sshd.certCount()
	}
	refused("presented an SSH host key Tidepool hasn't pinned")
	accept()
	h.sshd.setHostKeys(ed25519Signer(t))
	refused("doesn't match")
	accept()
	h.sshd.setHostKeys(ecdsaSigner(t))
	refused("doesn't match")
	if _, err := h.svc.PinKey(h.ctx, h.caller, r.ID, h.sshd.authorizedHostKeys()[0], true, ""); err != nil {
		t.Fatal(err)
	}
	h.as("bare", h.key, "deploy")
	certs = h.sshd.certCount()
	h.sshd.setHostKeys(ed25519Signer(t))
	refused("doesn't match")
	if _, err := h.svc.Deregister(h.ctx, h.caller, r.ID, hosts.DeregisterOptions{}); err != nil {
		t.Fatal(err)
	}
	h.register("bare", map[string]string{"env": "prod"})
	h.as("bare", h.key, "deploy")
}

// A name that a user gave the host they enrolled, and that a server shared
// with someone has too, reaches neither, and the refusal says how to reach
// each. The user's own servers come first, whoever named the host.
func TestUserNamedHostAndSharedServer(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	if _, err := h.st.DB().Exec(`UPDATE hosts SET named_by_admin = 0`); err != nil {
		t.Fatal(err)
	}
	h.as("db-1", h.key, "deploy")
	owner, other := h.user("deploy", auth.RoleDeveloper), h.user("zed", auth.RoleDeveloper)
	pairing := h.env.set("pairing", permissions.ServerConnect)
	db := h.sharedServer(owner, vmID, "db-1", vms.StateRunning)
	h.share(db, owner, auth.SubjectUser, h.ivy.ID, pairing.ID)
	outer := h.mustDial("nobody+x", h.key)
	for address, login := range map[string]string{"db-1": "<login>", "deploy+db-1": "deploy"} {
		want := `names both a registered host and a server shared with you; connect to the server "deploy+db-1" shared with you as ` + vmID +
			`, or to the host "db-1" as ` + login + "+" + h.host.ID
		if msg := h.refused(address, h.key); !strings.Contains(msg, want) {
			t.Errorf("%s: %q, want %q", address, msg, want)
		}
		if _, errOut, status := run(t, h.mustJump(outer, address+":22", h.key), "whoami"); status == 0 || !strings.Contains(errOut, want) {
			t.Errorf("a jump to %s: %q, %d", address, errOut, status)
		}
	}
	h.as("deploy+"+h.host.ID, h.key, "deploy")
	h.as(vmID, h.key, "ivy")
	// The menu says so too.
	tm := shell(t, h.mustDial("ivy", h.key))
	tm.expect("Type a number")
	tm.send("db-1\r")
	tm.expect("names both a registered host and a server")
	// Several servers of the name are all listed.
	second := h.sharedServer(other, otherID, "db-1", vms.StateRunning)
	h.share(second, other, auth.SubjectUser, h.ivy.ID, pairing.ID)
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, `"deploy+db-1" shared with you as `+vmID) ||
		!strings.Contains(msg, `"zed+db-1" shared with you as `+otherID) || !strings.Contains(msg, "<login>+"+h.host.ID) {
		t.Errorf("two servers: %q", msg)
	}
}
