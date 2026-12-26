package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// grant makes Options.Permissions allow p's forwarding.
func grant(p permissions.Permissions) func(*envConfig) {
	return func(c *envConfig) {
		c.perms = func(context.Context, string) (permissions.Permissions, error) { return p, nil }
	}
}

// echo writes s on c and reads it back.
func echo(t *testing.T, c io.ReadWriteCloser, s string) {
	t.Helper()
	if _, err := io.WriteString(c, s); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(s))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != s {
		t.Errorf("echoed %q, %v", buf, err)
	}
}

// forwardInfos are the forwarded channels the tap was told of.
func (f *fakeTap) forwards() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, i := range f.info {
		if i.Forward != "" {
			out = append(out, i.Forward+" "+i.Command)
		}
	}
	return out
}

func TestPortForwarding(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	e := newEnv(t, grant(permissions.Permissions{PortForwarding: true}), func(c *envConfig) { c.tap = tap })
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))

	// -L, to a port and to a Unix socket.
	conn, err := c.Dial("tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, conn, "hello -L")
	_ = conn.Close()
	sock, err := c.Dial("unix", "/run/app.sock")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, sock, "hello socket")
	_ = sock.Close()

	// -R: the server opens a channel for the forward it granted.
	ln, err := c.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if ln.Addr().(*net.TCPAddr).Port != 4242 {
		t.Errorf("listening on %v", ln.Addr())
	}
	go e.sshd.openRemote()
	rc, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	echo(t, rc, "hello -R")
	_ = rc.Close()
	_ = ln.Close()

	for range 3 {
		if r := tap.waitClosed(t); r != EndClient && r != EndTarget {
			t.Errorf("closed %q", r)
		}
	}
	got := tap.forwards()
	slices.Sort(got)
	if want := []string{"forward direct-streamlocal@openssh.com /run/app.sock", "forward direct-tcpip 127.0.0.1:80",
		"forward forwarded-tcpip 127.0.0.1:4242"}; !slices.Equal(got, want) {
		t.Errorf("forwards %q", got)
	}
	for _, s := range []string{"in hello -L", "out hello -L", "in hello -R", "out hello -R"} {
		if !slices.Contains(tap.seen(), s) {
			t.Errorf("the tap didn't see %q in %q", s, tap.seen())
		}
	}
	certs, requests, _ := e.sshd.recorded()
	if _, ok := certs[0].Extensions["permit-port-forwarding"]; !ok || len(certs[0].Extensions) != 2 {
		t.Errorf("certificate extensions %v", certs[0].Extensions)
	}
	if !slices.Contains(requests, reqTCPIPForward) || !slices.Contains(requests, reqTCPIPCancel) {
		t.Errorf("sshd requests %q", requests)
	}

	// Agent forwarding stays refused, and is audited.
	s, _ := c.NewSession()
	defer func() { _ = s.Close() }()
	if err := agent.RequestAgentForwarding(s); err == nil {
		t.Error("agent forwarding succeeded")
	}
	e.waitAudited("gateway.connect success  vera "+vmID, "gateway.refuse failure forwarding_not_allowed vera "+vmID)
}

func TestAgentForwarding(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	e := newEnv(t, grant(permissions.Permissions{AgentForwarding: true}), func(c *envConfig) { c.tap = tap })
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	keyring := agent.NewKeyring()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := keyring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	if err := agent.ForwardToAgent(c, keyring); err != nil {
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
	eventually(t, "the server to use the agent", func() bool {
		_, requests, _ := e.sshd.recorded()
		return slices.Contains(requests, "agent keys 1 <nil>")
	})
	if got := tap.forwards(); !slices.Equal(got, []string{"agent auth-agent@openssh.com"}) {
		t.Errorf("forwards %q", got)
	}
	certs, _, _ := e.sshd.recorded()
	if _, ok := certs[0].Extensions["permit-agent-forwarding"]; !ok || len(certs[0].Extensions) != 2 {
		t.Errorf("certificate extensions %v", certs[0].Extensions)
	}
	// Port forwarding stays refused.
	if _, err := c.Dial("tcp", "127.0.0.1:80"); err == nil || !strings.Contains(err.Error(), "port_forwarding permission") {
		t.Errorf("direct-tcpip = %v", err)
	}
	if _, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Error("tcpip-forward succeeded")
	}
}

// Admins may forward without a permission set, and a channel the server
// opens without being asked is refused.
func TestAdminsMayForward(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.server(e.admin, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(e.admin))
	conn, err := c.Dial("tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, conn, "hi")
	_ = conn.Close()
	if _, _, status := run(t, c, "unasked"); status != 0 {
		t.Errorf("unasked status %d", status)
	}
	_, _, channels := e.sshd.recorded()
	for _, typ := range []string{chanForwardedTCPIP, chanAgent} {
		if !slices.ContainsFunc(channels, func(s string) bool {
			return strings.HasPrefix(s, typ+" refused") && strings.Contains(s, "nothing asked for this channel")
		}) {
			t.Errorf("%s wasn't refused: %q", typ, channels)
		}
	}
	certs, _, _ := e.sshd.recorded()
	if len(certs[0].Extensions) != 3 {
		t.Errorf("certificate extensions %v", certs[0].Extensions)
	}
}

func TestForwardingRefusedIsAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) {
		c.perms = func(context.Context, string) (permissions.Permissions, error) {
			return permissions.Permissions{}, errors.New("db down")
		}
	})
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	if _, err := c.Dial("tcp", "127.0.0.1:80"); err == nil || !strings.Contains(err.Error(), "port_forwarding permission") {
		t.Errorf("direct-tcpip = %v", err)
	}
	if _, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Error("tcpip-forward succeeded")
	}
	// Cancelling a forward isn't audited, and other global requests are
	// answered false.
	if ok, _, err := c.SendRequest(reqTCPIPCancel, true, nil); ok || err != nil {
		t.Errorf("cancel = %v, %v", ok, err)
	}
	if ok, _, err := c.SendRequest("keepalive@openssh.com", true, nil); ok || err != nil {
		t.Errorf("keepalive = %v, %v", ok, err)
	}
	e.waitAudited("gateway.connect success  vera "+vmID, "gateway.refuse failure forwarding_not_allowed vera "+vmID)
	e.rec.Flush()
	var n int
	if err := e.st.ReadDB().QueryRow(`SELECT count(*) FROM audit_events WHERE error_code = 'forwarding_not_allowed'`).
		Scan(&n); err != nil || n != 2 {
		t.Errorf("%d refusals audited, %v", n, err)
	}
	if !strings.Contains(e.logs.String(), "refusing forwarding") {
		t.Error("the permissions error wasn't logged")
	}
}

// A remote forward asked for before the hop opens, as -R does right
// after authenticating, waits for it; on a refused connection it is
// answered false.
func TestRemoteForwardBeforeTheHop(t *testing.T) {
	t.Parallel()
	e := newEnv(t, grant(permissions.Permissions{PortForwarding: true}))
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateStopped)
	e.setConnect("refuse", "create")
	e.servers.set(func(f *fakeFleet) { f.onStart = func(v vms.VM) { e.servers.boot(v.ID) } })
	c := e.mustDial("brave-otter", key)
	// Other global requests are answered at once while nothing is held.
	if ok, _, err := c.SendRequest("keepalive@openssh.com", true, nil); ok || err != nil {
		t.Errorf("keepalive = %v, %v", ok, err)
	}
	listened := make(chan error, 1)
	go func() {
		ln, err := c.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			_ = ln.Close()
		}
		listened <- err
	}()
	tm := command(t, c, "hang")
	select {
	case err := <-listened:
		if err != nil {
			t.Errorf("listen = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the forward wasn't answered")
	}
	_ = tm.s.Close()

	// No server by that name: the forward is answered false.
	r := e.mustDial("nope", key)
	if _, err := r.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Error("listen on a refused connection succeeded")
	}
}

func TestForwardLimits(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	e, _, c := policyEnv(t, SessionPolicy{MaxPerUser: 5, MaxDuration: time.Hour, IdleDisconnect: time.Minute},
		grant(permissions.Permissions{PortForwarding: true}), func(c *envConfig) {
			c.tap = tap
			c.limits.MaxForwards = 1
		})
	e.settle(c)
	_ = tap.waitClosed(t)
	conn, err := c.Dial("tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, conn, "one")
	if _, err := c.Dial("tcp", "127.0.0.1:81"); err == nil || !strings.Contains(err.Error(), "at most 1 forwarded connections") {
		t.Errorf("a second forward = %v", err)
	}
	// Only the longest session's timer: a forward is never idle.
	e.waitTimers(time.Hour)
	e.clock.Advance(time.Hour)
	if _, err := io.ReadAll(conn); err != nil {
		t.Errorf("read = %v", err)
	}
	if r := tap.waitClosed(t); r != EndMaxDuration {
		t.Errorf("closed %q", r)
	}
}

// A forward whose watch fails is closed, and one the server refuses is
// refused with its reason.
func TestForwardFailures(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	tap.failIn = errors.New("disk full")
	e := newEnv(t, func(c *envConfig) { c.tap = tap })
	e.server(e.admin, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(e.admin))
	fwd, err := c.Dial("tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(fwd, "x")
	if _, err := io.ReadAll(fwd); err != nil {
		t.Errorf("read = %v", err)
	}
	_ = tap.waitClosed(t)
	// A tap that watches nothing still lets it through.
	tap.mu.Lock()
	tap.nilTap, tap.failIn = true, nil
	tap.mu.Unlock()
	fwd, err = c.Dial("tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, fwd, "untapped")
	_ = fwd.Close()

	// The server's sshd refuses it.
	f := newEnv(t, func(c *envConfig) {
		c.perms = func(context.Context, string) (permissions.Permissions, error) {
			return permissions.Permissions{PortForwarding: true}, nil
		}
	})
	vera := f.user("vera", auth.RoleDeveloper)
	f.server(vera, "brave-otter", vms.StateRunning)
	fc := f.mustDial("brave-otter", f.key(vera))
	f.sshd.mu.Lock()
	f.sshd.denyDirect = true
	f.sshd.mu.Unlock()
	if _, err := fc.Dial("tcp", "127.0.0.1:80"); err == nil || !strings.Contains(err.Error(), "port forwarding is not permitted") {
		t.Errorf("refused forward = %v", err)
	}
}

func TestForwardAddr(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		typ   string
		extra []byte
		want  string
	}{
		{chanDirectTCPIP, ssh.Marshal(struct {
			Addr     string
			Port     uint32
			OrigAddr string
			OrigPort uint32
		}{"::1", 22, "", 0}), "[::1]:22"},
		{chanDirectTCPIP, []byte{1}, "?"},
		{chanForwardedStream, ssh.Marshal(struct{ Path, Reserved string }{"/s", ""}), "/s"},
		{chanDirectStream, nil, "?"},
		{chanAgent, nil, ""},
		{"other", nil, "?"},
	} {
		if got := forwardAddr(c.typ, c.extra); got != c.want {
			t.Errorf("forwardAddr(%s) = %q, want %q", c.typ, got, c.want)
		}
	}
}

func TestForwardOrigin(t *testing.T) {
	t.Parallel()
	type stream struct {
		Path, From string
		Port       uint32
	}
	for name, tc := range map[string]struct {
		typ   string
		extra []byte
		want  string
	}{
		"a socket's":     {chanDirectStream, ssh.Marshal(stream{"/x", "id;", 7}), "id;:7"},
		"none":           {chanDirectStream, ssh.Marshal(stream{"/x", "", 0}), ""},
		"unreadable":     {chanDirectStream, []byte{1}, "?"},
		"unreadable too": {chanDirectTCPIP, []byte{1}, "?"},
		"a request":      {reqStreamForward, []byte{1}, ""},
	} {
		if got := forwardOrigin(tc.typ, tc.extra); got != tc.want {
			t.Errorf("%s = %q, want %q", name, got, tc.want)
		}
	}
	if got := forwardCommand(reqTCPIPForward, []byte{1}); got != reqTCPIPForward+" ?" {
		t.Errorf("an unreadable request = %q", got)
	}
}
