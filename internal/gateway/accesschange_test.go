package gateway

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/agent"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// accessEnv is an env whose forwarding comes from the auth service's
// permission sets, which tells the gateway when they change.
func accessEnv(t *testing.T, mods ...func(*envConfig)) *env {
	t.Helper()
	e := newEnv(t, mods...)
	e.gw.o.Permissions = e.auth.Permissions
	e.auth.OnAccessChanged(e.gw.AccessChanged)
	return e
}

// permissionSet makes a permission set of p, assigned to u.
func (e *env) permissionSet(name string, p permissions.Permissions, u auth.User) auth.PermissionSet {
	e.t.Helper()
	ps, err := e.auth.CreatePermissionSet(e.ctx, auth.PermissionSetInput{Name: &name, Permissions: &p})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.auth.SetAssigned(e.ctx, auth.SubjectUser, u.ID, ps.ID, true); err != nil {
		e.t.Fatal(err)
	}
	return ps
}

// Taking port_forwarding away closes the connections that had it, and
// their forwards end as the gateway's doing.
func TestLosingPortForwardingCloses(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	e := accessEnv(t, func(c *envConfig) { c.tap = tap })
	vera := e.user("vera", auth.RoleDeveloper)
	ps := e.permissionSet("forwarders", permissions.Permissions{PortForwarding: true}, vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	conn, err := c.Dial("tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, conn, "before")
	// A change that keeps the permission keeps the connection.
	desc := "still forwarding"
	if _, err := e.auth.UpdatePermissionSet(e.ctx, ps.ID, auth.PermissionSetInput{Description: &desc}); err != nil {
		t.Fatal(err)
	}
	echo(t, conn, "after")
	if err := e.auth.SetAssigned(e.ctx, auth.SubjectUser, vera.ID, ps.ID, false); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, c)
	_, _ = io.ReadAll(conn)
	if r := tap.waitClosed(t); r != EndGateway {
		t.Errorf("closed %q", r)
	}
	if !strings.Contains(e.logs.String(), "the user may no longer forward") {
		t.Error("the close wasn't logged")
	}
}

// Taking agent_forwarding away closes the connections that had it, and
// a demoted admin's.
func TestLosingAgentForwardingCloses(t *testing.T) {
	t.Parallel()
	e := accessEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	ps := e.permissionSet("agents", permissions.Permissions{AgentForwarding: true}, vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	if err := agent.ForwardToAgent(c, agent.NewKeyring()); err != nil {
		t.Fatal(err)
	}
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := agent.RequestAgentForwarding(s); err != nil {
		t.Fatal(err)
	}
	none := permissions.Permissions{}
	if _, err := e.auth.UpdatePermissionSet(e.ctx, ps.ID, auth.PermissionSetInput{Permissions: &none}); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, c)

	// An admin may forward anything; demoted, they may not.
	ann := e.user("ann", auth.RoleAdmin)
	e.server(ann, "calm-heron", vms.StateRunning)
	a := e.mustDial("calm-heron", e.key(ann))
	run(t, a, "whoami")
	dev := auth.RoleDeveloper
	if _, err := e.auth.UpdateUser(e.ctx, &auth.Principal{User: e.admin, Role: auth.RoleAdmin}, ann.ID,
		auth.UserChange{Role: &dev}); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, a)
}

// usersAndGetter is a Users that reads users too.
type usersAndGetter struct {
	usersFunc
	get func(ctx context.Context, id string) (auth.User, error)
}

func (u usersAndGetter) GetUser(ctx context.Context, id string) (auth.User, error) {
	return u.get(ctx, id)
}

// What a user may forward now is read with the user again when the
// Users can, nothing when that fails, and with the user as it was
// otherwise.
func TestCurrentForwarding(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := auth.User{ID: "u1", Username: "vera", Role: auth.RoleAdmin}
	s := &Server{o: Options{Users: usersFunc(nil)}, log: e.gw.log}
	if p := s.currentForwarding(e.ctx, vera, ""); !p.port || !p.agent {
		t.Errorf("as it was: %+v", p)
	}
	s.o.Users = usersAndGetter{get: func(context.Context, string) (auth.User, error) { return auth.User{}, errors.New("gone") }}
	if p := s.currentForwarding(e.ctx, vera, ""); p.port || p.agent {
		t.Errorf("unreadable: %+v", p)
	}
	if !strings.Contains(e.logs.String(), "reading a user after their access changed") {
		t.Error("the failure wasn't logged")
	}
	// On a server shared with the user it is their grants' there to
	// give: nothing without them, or when they can't be read.
	gus := auth.User{ID: "u2", Username: "gus", Role: auth.RoleDeveloper}
	if p := s.forwarding(e.ctx, gus, "v1"); p.port || p.agent {
		t.Errorf("without the grants: %+v", p)
	}
	s.o.Sharing = sharingFunc(func(context.Context, string, string) (auth.ServerAccess, error) {
		return auth.ServerAccess{}, errors.New("locked")
	})
	if p := s.forwarding(e.ctx, gus, "v1"); p.port || p.agent || !strings.Contains(e.logs.String(), "reading a shared server's access; refusing forwarding") {
		t.Errorf("with the grants unreadable: %+v", p)
	}
	s.o.Sharing = sharingFunc(func(context.Context, string, string) (auth.ServerAccess, error) {
		return auth.ServerAccess{Shared: true, Permissions: permissions.Permissions{PortForwarding: true, AgentForwarding: true}}, nil
	})
	if p := s.forwarding(e.ctx, gus, "v1"); !p.port || p.agent {
		t.Errorf("with a grant that forwards: %+v", p)
	}
	// A user without connections, or named twice, is no trouble.
	e.gw.AccessChanged([]string{"nobody", "nobody"})
}

// sharingFunc reads a shared server's access with a function.
type sharingFunc func(ctx context.Context, userID, vmID string) (auth.ServerAccess, error)

func (f sharingFunc) ServerAccess(ctx context.Context, userID, vmID string) (auth.ServerAccess, error) {
	return f(ctx, userID, vmID)
}

func (f sharingFunc) SharedServers(context.Context, string) (map[string]auth.ServerAccess, error) {
	return nil, nil
}

// Losing host_shell, or admin, closes the connections to a server
// itself (§7.20.3), and keeps the others.
func TestLosingHostShellCloses(t *testing.T) {
	t.Parallel()
	e := accessEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	ps := e.permissionSet("hosts", permissions.Permissions{HostShell: true}, vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	host := e.mustDial("brave-otter~host", e.key(vera))
	run(t, host, "whoami")
	plain := e.mustDial("brave-otter", e.key(vera))
	run(t, plain, "whoami")
	desc := "still hosts"
	if _, err := e.auth.UpdatePermissionSet(e.ctx, ps.ID, auth.PermissionSetInput{Description: &desc}); err != nil {
		t.Fatal(err)
	}
	run(t, host, "whoami")
	if err := e.auth.SetAssigned(e.ctx, auth.SubjectUser, vera.ID, ps.ID, false); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, host)
	run(t, plain, "whoami")
	if !strings.Contains(e.logs.String(), "may no longer connect to the server itself") {
		t.Error("the close wasn't logged")
	}

	ann := e.user("ann", auth.RoleAdmin)
	e.server(ann, "calm-heron", vms.StateRunning)
	a := e.mustDial("calm-heron~host", e.key(ann))
	run(t, a, "whoami")
	dev := auth.RoleDeveloper
	if _, err := e.auth.UpdateUser(e.ctx, &auth.Principal{User: e.admin, Role: auth.RoleAdmin}, ann.ID,
		auth.UserChange{Role: &dev}); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, a)
}

// A user who can't be read, or Users that can't read one, may not
// reach a server itself; nor may anyone without the permissions read.
func TestMayHostShell(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := &Server{o: Options{Users: usersFunc(nil)}, log: e.gw.log}
	if s.mayHostShell(e.ctx, "u1") {
		t.Error("without a getter")
	}
	s.o.Users = usersAndGetter{get: func(context.Context, string) (auth.User, error) { return auth.User{}, errors.New("gone") }}
	if s.mayHostShell(e.ctx, "u1") || !strings.Contains(e.logs.String(), "whether they may connect to the server itself") {
		t.Error("unreadable")
	}
	s.o.Users = usersAndGetter{get: func(context.Context, string) (auth.User, error) { return auth.User{Role: auth.RoleDeveloper}, nil }}
	if s.mayHostShell(e.ctx, "u1") {
		t.Error("without permissions")
	}
}

// An admin demoted, or a user whose host_shell is taken away, while
// their connection to a server itself waits for the server to start is
// refused once it runs.
func TestLosingHostShellDuringStart(t *testing.T) {
	t.Parallel()
	e := accessEnv(t)
	e.setConnect("", "start")
	ann, vera := e.user("ann", auth.RoleAdmin), e.user("vera", auth.RoleDeveloper)
	ps := e.permissionSet("hosts", permissions.Permissions{HostShell: true}, vera)
	annID, veraID := "dddddddddddddddddddddddddd", "eeeeeeeeeeeeeeeeeeeeeeeeee"
	e.serverID(ann, annID, "calm-heron", vms.StateStopped)
	e.serverID(vera, veraID, "sly-fox", vms.StateStopped)
	dev := auth.RoleDeveloper
	lose := map[string]func() error{
		annID: func() error {
			_, err := e.auth.UpdateUser(e.ctx, &auth.Principal{User: e.admin, Role: auth.RoleAdmin}, ann.ID, auth.UserChange{Role: &dev})
			return err
		},
		veraID: func() error { return e.auth.SetAssigned(e.ctx, auth.SubjectUser, vera.ID, ps.ID, false) },
	}
	e.servers.set(func(f *fakeFleet) {
		f.onStart = func(v vms.VM) {
			go func() {
				if err := lose[v.ID](); err != nil {
					t.Error(err)
				}
				f.boot(v.ID)
			}()
		}
	})
	for addr, u := range map[string]auth.User{"calm-heron~host": ann, "sly-fox~host": vera} {
		if msg := e.refused(addr, e.key(u)); !strings.Contains(msg, "host_shell") {
			t.Errorf("%s: %q", addr, msg)
		}
	}
	if certs, _, _ := e.sshd.recorded(); len(certs) != 0 {
		t.Errorf("%d hops opened", len(certs))
	}
}

// demotedDuringStart is an env with ann, an admin, whose stopped server
// calm-heron starts on connect, and who is demoted as it starts.
func demotedDuringStart(t *testing.T, mods ...func(*envConfig)) (*env, auth.User) {
	t.Helper()
	e := accessEnv(t, mods...)
	e.setConnect("", "start")
	ann := e.user("ann", auth.RoleAdmin)
	e.serverID(ann, vmID, "calm-heron", vms.StateStopped)
	e.servers.set(func(f *fakeFleet) {
		f.onStart = func(v vms.VM) {
			go func() {
				e.demote(ann)
				f.boot(v.ID)
			}()
		}
	})
	return e, ann
}

// demote makes u a developer.
func (e *env) demote(u auth.User) {
	dev := auth.RoleDeveloper
	if _, err := e.auth.UpdateUser(e.ctx, &auth.Principal{User: e.admin, Role: auth.RoleAdmin}, u.ID, auth.UserChange{Role: &dev}); err != nil {
		e.t.Error(err)
	}
}

// An admin demoted while their connection waits for the server to start
// forwards neither ports nor their agent once it runs.
func TestDemotedDuringStartMayNotForward(t *testing.T) {
	t.Parallel()
	e, ann := demotedDuringStart(t)
	c := e.mustDial("calm-heron", e.key(ann))
	if out, _, _ := run(t, c, "whoami"); !strings.Contains(out, "ann") {
		t.Errorf("whoami = %q", out)
	}
	for _, addr := range []string{"127.0.0.1:3000", "10.0.0.5:80"} {
		if conn, err := c.Dial("tcp", addr); err == nil {
			_ = conn.Close()
			t.Errorf("%s: a demoted admin forwarded", addr)
		} else if !strings.Contains(err.Error(), "port_forwarding permission") {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if _, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Error("a demoted admin's remote forward was granted")
	}
	if err := agent.ForwardToAgent(c, agent.NewKeyring()); err != nil {
		t.Fatal(err)
	}
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := agent.RequestAgentForwarding(s); err == nil {
		t.Error("a demoted admin forwarded their agent")
	}
	certs, _, _ := e.sshd.recorded()
	for _, ext := range []string{"permit-port-forwarding", "permit-agent-forwarding"} {
		if _, ok := certs[0].Extensions[ext]; ok {
			t.Errorf("the hop's certificate has %s", ext)
		}
	}
}

// A create on connect uses the templates the user may use once they
// answered its prompts, not those they could as they signed in, and
// makes nothing when they can't be read.
func TestDemotedDuringCreatePrompt(t *testing.T) {
	t.Parallel()
	e := accessEnv(t)
	ann := e.user("ann", auth.RoleAdmin)
	key := e.key(ann)
	e.servers.template("tpl1", "go-dev", "", "local")
	tm := shell(t, e.mustDial("new-one", key))
	tm.expect("Create it?")
	e.demote(ann)
	tm.send("y\r")
	tm.expect(`Creating server "new-one"`)
	tm.send("\x03")
	tm.status()
	e.servers.set(func(f *fakeFleet) {
		if len(f.creator) != 1 || len(f.creator[0].Perms.Templates) != 0 || f.creator[0].UserID != ann.ID {
			t.Errorf("created for %+v", f.creator)
		}
	})

	reads := 0
	c := newConnector(ConnectOptions{Fleet: e.servers, Templates: fleetTemplates{e.servers}, Permissions: e.auth.Permissions,
		Config: e.config, User: func(context.Context, string) (auth.User, error) {
			if reads++; reads > 1 {
				return auth.User{}, errors.New("db down")
			}
			return e.admin, nil
		}})
	term := &Term{PTY: true, w: io.Discard}
	ctx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	defer cancel()
	if _, err := c.create(ctx, term, e.admin, "other", false, false); err == nil || err.Error() != "db down" {
		t.Errorf("create = %v", err)
	}
	if _, created := e.servers.recorded(); len(created) != 1 {
		t.Errorf("created %+v", created)
	}
}

// A user whose stop permission on a shared server is taken away while
// they are asked whether to start it doesn't start it.
func TestLosingStopDuringStartPrompt(t *testing.T) {
	t.Parallel()
	s := newSharingEnv(t, vms.StateStopped, []string{permissions.ServerConnect, permissions.ServerStop})
	s.setConnect("prompt", "prompt")
	tm := shell(t, s.mustDial("olga+brave-otter", s.gusKey))
	tm.expect("Start it?")
	p := permissions.Permissions{Server: []string{permissions.ServerConnect}}
	if _, err := s.auth.UpdatePermissionSet(s.ctx, s.pairing.ID, auth.PermissionSetInput{Permissions: &p}); err != nil {
		t.Fatal(err)
	}
	tm.send("y\r")
	tm.expect("shared with you without the stop permission")
	tm.status()
	if started, _ := s.servers.recorded(); len(started) != 0 {
		t.Errorf("started %q", started)
	}
}
