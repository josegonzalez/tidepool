package gateway

import (
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/devcontainer"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// TestHostConnection: an address ending in ~host reaches the server
// itself (§7.20.3), its hop's certificate marked with the host
// extension, for admins and users whose sets have host_shell; others
// are refused. A guest is on the server itself anyway, so it changes
// nothing for them.
func TestHostConnection(t *testing.T) {
	t.Parallel()
	s := newSharingEnv(t, vms.StateRunning, []string{permissions.ServerConnect})
	olgaKey := s.key(s.olga)
	// lastExt are the extensions of the newest hop's certificate.
	lastExt := func() map[string]string {
		t.Helper()
		certs, _, _ := s.sshd.recorded()
		if len(certs) == 0 {
			t.Fatal("no certificate")
		}
		return certs[len(certs)-1].Extensions
	}
	run := func(login string) {
		t.Helper()
		tm := command(t, s.mustDial(login, olgaKey), "whoami")
		tm.expect("olga\n")
		if st := tm.status(); st != 0 {
			t.Errorf("%s: status %d", login, st)
		}
	}
	// Without host_shell the owner is refused.
	if msg := s.refused("brave-otter~host", olgaKey); !strings.Contains(msg, "needs the host_shell permission") {
		t.Errorf("without host_shell: %q", msg)
	}
	// A plain connection has no mark.
	run("brave-otter")
	if _, ok := lastExt()[devcontainer.HostExtension]; ok {
		t.Error("a plain connection asked for the host")
	}
	name := "host"
	p := permissions.Permissions{HostShell: true}
	ps, err := s.auth.CreatePermissionSet(s.ctx, auth.PermissionSetInput{Name: &name, Permissions: &p})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.auth.SetAssigned(s.ctx, auth.SubjectUser, s.olga.ID, ps.ID, true); err != nil {
		t.Fatal(err)
	}
	for _, login := range []string{"brave-otter~host", "olga+brave-otter~host", vmID + "~host"} {
		run(login)
		if _, ok := lastExt()[devcontainer.HostExtension]; !ok {
			t.Errorf("%s isn't marked: %v", login, lastExt())
		}
	}
	if d := s.connectDetails(); !strings.Contains(d[len(d)-1], `"host":true`) || strings.Contains(d[0], `"host"`) {
		t.Errorf("gateway.connect details %q", d)
	}
	// An address naming no server.
	if msg := s.refused("olga~host", olgaKey); !strings.Contains(msg, "name the server whose host") {
		t.Errorf("the menu: %q", msg)
	}
	if msg := s.refused("nothing+x~host", olgaKey); !strings.Contains(msg, "no server") {
		t.Errorf("no server: %q", msg)
	}
	// One naming a server the user doesn't have creates none, whatever
	// connect.on_missing says; nor does one ending in ~host twice reach
	// a server.
	for _, addr := range []string{"new-name~host", "brave-otter~host~host"} {
		if msg := s.refused(addr, olgaKey); !strings.Contains(msg, "no server") {
			t.Errorf("%s: %q", addr, msg)
		}
	}
	// A guest gets their own account on the server itself, unmarked,
	// whatever their sets allow.
	tm := command(t, s.mustDial("olga+brave-otter~host", s.gusKey), "whoami")
	tm.expect("gus\n")
	tm.status()
	if _, ok := lastExt()[devcontainer.HostExtension]; ok {
		t.Error("a guest's connection is marked")
	}
}

// TestHostConnectionAdmin: an admin needs no set.
func TestHostConnectionAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.serverID(e.admin, vmID, "calm-heron", vms.StateRunning)
	tm := command(t, e.mustDial("calm-heron~host", e.key(e.admin)), "whoami")
	tm.expect("ada\n")
	tm.status()
	certs, _, _ := e.sshd.recorded()
	if _, ok := certs[len(certs)-1].Extensions[devcontainer.HostExtension]; !ok {
		t.Error("an admin's connection isn't marked")
	}
}

// TestHostConnectionStarts: a stopped server started on connect keeps
// the mark, and the permission is checked once it is running.
func TestHostConnectionStarts(t *testing.T) {
	t.Parallel()
	s := newEnv(t)
	s.serverID(s.admin, vmID, "calm-heron", vms.StateStopped)
	s.setConnect("", "start")
	s.servers.set(func(f *fakeFleet) { f.onStart = func(v vms.VM) { go f.boot(v.ID) } })
	tm := command(t, s.mustDial("calm-heron~host", s.key(s.admin)), "whoami")
	tm.expect("ada\n")
	tm.status()
	certs, _, _ := s.sshd.recorded()
	if _, ok := certs[len(certs)-1].Extensions[devcontainer.HostExtension]; !ok {
		t.Error("a started server's connection isn't marked")
	}
	// A developer without host_shell, whose server is stopped, is
	// refused once it runs.
	dev := s.user("dev", auth.RoleDeveloper)
	devKey := s.key(dev)
	s.serverID(dev, "eeeeeeeeeeeeeeeeeeeeeeeeee", "sly-fox", vms.StateStopped)
	if msg := s.refused("sly-fox~host", devKey); !strings.Contains(msg, "host_shell") {
		t.Errorf("stopped without host_shell: %q", msg)
	}
}

// TestHostConnectionMosh: a mosh session started over a host
// connection reaches the server itself too.
func TestHostConnectionMosh(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(&MoshOpen{Term: "xterm", Cols: 80, Rows: 24})
	e := newEnv(t, func(c *envConfig) { c.mosh = m })
	key := e.key(e.admin)
	e.server(e.admin, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter~host", key)
	if _, errOut, status := run(t, c, "mosh-server 'new'"); status != 0 {
		t.Fatalf("bootstrap: %d %q", status, errOut)
	}
	_ = c.Close()
	w := <-m.sessions
	out := readWeb(w)
	_, _ = w.Write([]byte("typed"))
	out.waitFor(t, "typed")
	certs, _, _ := e.sshd.recorded()
	if len(certs) == 0 {
		t.Fatal("no certificate")
	}
	if _, ok := certs[len(certs)-1].Extensions[devcontainer.HostExtension]; !ok {
		t.Error("the mosh session isn't marked")
	}
	_ = w.Close()
	out.waitEnd(t)
}
