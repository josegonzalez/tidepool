package gateway

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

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
