package gateway

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// An access change while a connection is routed, between reading its
// user's permissions and noting them, makes it read them again, so the
// permission taken away isn't kept.
func TestAccessChangeWhileRouting(t *testing.T) {
	t.Parallel()
	var gw atomic.Pointer[Server]
	var calls atomic.Int32
	e := newEnv(t, func(c *envConfig) {
		c.perms = func(_ context.Context, id string) (permissions.Permissions, error) {
			if calls.Add(1) == 1 {
				// The change lands after this read and before it is
				// noted.
				gw.Load().AccessChanged([]string{id})
				return permissions.Permissions{PortForwarding: true}, nil
			}
			return permissions.Permissions{}, nil
		}
	})
	gw.Store(e.gw)
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	if _, _, status := run(t, c, "whoami"); status != 0 {
		t.Fatalf("whoami status %d", status)
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("permissions read %d times", n)
	}
	certs, _, _ := e.sshd.recorded()
	if _, ok := certs[0].Extensions["permit-port-forwarding"]; ok {
		t.Errorf("certificate extensions %v", certs[0].Extensions)
	}
	if _, err := c.Dial("tcp", "127.0.0.1:80"); err == nil || !strings.Contains(err.Error(), "port_forwarding permission") {
		t.Errorf("direct-tcpip = %v", err)
	}
}

// Access that keeps changing while a connection is routed allows no
// forwarding.
func TestAccessKeepsChangingWhileRouting(t *testing.T) {
	t.Parallel()
	var gw atomic.Pointer[Server]
	e := newEnv(t, func(c *envConfig) {
		c.perms = func(_ context.Context, id string) (permissions.Permissions, error) {
			gw.Load().AccessChanged([]string{id})
			return permissions.Permissions{PortForwarding: true, AgentForwarding: true}, nil
		}
	})
	gw.Store(e.gw)
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	run(t, c, "whoami")
	certs, _, _ := e.sshd.recorded()
	if len(certs[0].Extensions) != 1 {
		t.Errorf("certificate extensions %v", certs[0].Extensions)
	}
}

// The web terminal never forwards: its hop's certificate permits no
// forwarding whatever the user may do, and losing a forwarding
// permission doesn't close it.
func TestWebTerminalNeverForwards(t *testing.T) {
	t.Parallel()
	var revoked atomic.Bool
	e, vera, _ := webEnv(t, func(c *envConfig) {
		c.perms = func(context.Context, string) (permissions.Permissions, error) {
			if revoked.Load() {
				return permissions.Permissions{}, nil
			}
			return permissions.Permissions{PortForwarding: true, AgentForwarding: true}, nil
		}
	})
	w, err := e.openWeb(e.ctx, vera, vmID)
	if err != nil {
		t.Fatal(err)
	}
	out := readWeb(w)
	_, _ = w.Write([]byte("one"))
	out.waitFor(t, "one")
	certs, _, _ := e.sshd.recorded()
	if len(certs) != 1 || len(certs[0].Extensions) != 1 {
		t.Errorf("certificate extensions %v", certs[0].Extensions)
	}
	revoked.Store(true)
	e.gw.AccessChanged([]string{vera.ID})
	_, _ = w.Write([]byte("two"))
	out.waitFor(t, "onetwo")
	if e.gw.Conns() != 1 {
		t.Errorf("conns = %d", e.gw.Conns())
	}
	_ = w.Close()
}
