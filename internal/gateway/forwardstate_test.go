package gateway

import (
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/agent"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// unaskedRefused reports whether the server's unasked channel of typ was
// refused as nothing asked for it, the last time "unasked" ran.
func (e *env) unaskedRefused(typ string) bool {
	_, _, channels := e.sshd.recorded()
	return slices.ContainsFunc(channels, func(s string) bool {
		return strings.HasPrefix(s, typ+" refused") && strings.Contains(s, "nothing asked for this channel")
	})
}

// A remote forward the server refused, or that was canceled, doesn't let
// the server's forwarded channels through, and neither does an agent
// forward it refused.
func TestRefusedForwardsLetNothingThrough(t *testing.T) {
	t.Parallel()
	e := newEnv(t, grant(permissions.Permissions{PortForwarding: true, AgentForwarding: true}))
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	e.sshd.mu.Lock()
	e.sshd.denyAgent = true
	e.sshd.mu.Unlock()

	// The test sshd grants port 0 only: this one is refused.
	if _, err := c.Listen("tcp", "127.0.0.1:1234"); err == nil {
		t.Fatal("a refused forward was granted")
	}
	// A granted one, canceled.
	ln, err := c.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if ln.Addr().(*net.TCPAddr).Port != 4242 {
		t.Errorf("listening on %v", ln.Addr())
	}
	_ = ln.Close()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.RequestAgentForwarding(s); err == nil {
		t.Error("a refused agent forward was granted")
	}
	_ = s.Close()
	if _, _, status := run(t, c, "unasked"); status != 0 {
		t.Errorf("unasked status %d", status)
	}
	for _, typ := range []string{chanForwardedTCPIP, chanAgent} {
		if !e.unaskedRefused(typ) {
			t.Errorf("%s wasn't refused", typ)
		}
	}
}

// A forward the watch can't see is closed before anything is relayed.
func TestForwardTheWatchRefuses(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	tap.failReq = chanDirectTCPIP
	tap.reqFailed = errors.New("no row")
	e := newEnv(t, func(c *envConfig) { c.tap = tap })
	e.server(e.admin, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(e.admin))
	fwd, err := c.Dial("tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(fwd); len(b) != 0 {
		t.Errorf("read %q", b)
	}
	if r := tap.waitClosed(t); r != EndGateway {
		t.Errorf("closed %q", r)
	}
	for _, s := range tap.seen() {
		if strings.HasPrefix(s, "in ") || strings.HasPrefix(s, "out ") {
			t.Errorf("the tap saw %q", s)
		}
	}
}
