package gateway

import (
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// crowd opens connections as address with each key in turn until one is
// refused, which must be for the target's connections, or the user has as
// many as a user may, and returns how many each got.
func (e *env) crowd(address string, keys ...ssh.Signer) []int {
	e.t.Helper()
	got := make([]int, len(keys))
	for i, key := range keys {
		for got[i] < DefaultMaxPerUser {
			_, errOut, status := run(e.t, e.mustDial(address, key), "whoami")
			if status != 0 {
				if !strings.Contains(errOut, "has too many connections open") {
					e.t.Fatalf("connection %d of user %d: %q", got[i], i, errOut)
				}
				break
			}
			got[i]++
		}
	}
	return got
}

// letsIn checks that key gets a session on address.
func (e *env) letsIn(address string, key ssh.Signer) {
	e.t.Helper()
	if out, errOut, status := run(e.t, e.mustDial(address, key), "whoami"); status != 0 || out == "" {
		e.t.Errorf("%s: whoami = %q, %q, %d", address, out, errOut, status)
	}
}

// TestCrowdedServer: users a server is shared with who open as many
// connections as they get leave room for its owner, another user and the
// control server.
func TestCrowdedServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	bob := e.user("bob", auth.RoleDeveloper)
	srv := e.sharedServer(bob, vmID, "brave-otter", vms.StateRunning)
	dev := e.set("dev", permissions.ServerConnect)
	var keys []ssh.Signer
	for _, name := range []string{"cat", "dan", "eve", "fay"} {
		u := e.user(name, auth.RoleDeveloper)
		e.share(srv, bob, auth.SubjectUser, u.ID, dev.ID)
		keys = append(keys, e.key(u))
	}
	if got := e.crowd("bob+brave-otter", keys[:3]...); got[0] != 20 || got[1] != 20 || got[2] != 4 {
		t.Errorf("the users got %v connections, want 20, 20 and 4", got)
	}
	e.letsIn("brave-otter", e.key(bob))
	e.letsIn("bob+brave-otter", keys[3])
	e.reachesAgent()
}

// TestCrowdedHost: the same on a registered host with an agent.
func TestCrowdedHost(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.enroll()
	keys := []ssh.Signer{h.key}
	for _, name := range []string{"jan", "kim", "lou"} {
		u := h.user(name, auth.RoleDeveloper)
		h.permissionSet("prod-"+name, prodLogins("deploy"), u)
		keys = append(keys, h.env.key(u))
	}
	if got := h.crowd("deploy+db-1", keys[:3]...); got[0] != 20 || got[1] != 20 || got[2] != 4 {
		t.Errorf("the users got %v connections, want 20, 20 and 4", got)
	}
	h.letsIn("deploy+db-1", keys[3])
	h.reachesAgent()
}

// reachesAgent checks that the control server's own requests reach the
// agent.
func (e *env) reachesAgent() {
	e.t.Helper()
	tn, ok := e.hub.Get(pki.Identity{Kind: pki.KindVM, ID: vmID})
	if !ok {
		e.t.Fatal("no tunnel")
	}
	c, err := tn.Dial(e.ctx, e.sshd.port)
	if err != nil {
		e.t.Fatalf("the control server's own stream: %v", err)
	}
	_ = c.Close()
}
