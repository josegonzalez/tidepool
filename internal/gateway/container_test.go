package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// containerDials is a ContainerDialer that answers with a connection
// that writes "container " before echoing, and records what it dialed.
type containerDials struct {
	mu    sync.Mutex
	dials []string
	err   error
}

func (d *containerDials) dial(_ context.Context, t Target, host string, port int) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dials = append(d.dials, fmt.Sprintf("%s %s %d", t.Name, host, port))
	if d.err != nil {
		return nil, d.err
	}
	a, b := net.Pipe()
	go func() {
		defer func() { _ = b.Close() }()
		_, _ = io.WriteString(b, "container ")
		_, _ = io.Copy(b, b)
	}()
	return a, nil
}

func (d *containerDials) seen() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.dials)
}

func (d *containerDials) fail(err error) {
	d.mu.Lock()
	d.err = err
	d.mu.Unlock()
}

// fromContainer reads the container's greeting on c.
func fromContainer(t *testing.T, c io.Reader) {
	t.Helper()
	buf := make([]byte, len("container "))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "container " {
		t.Errorf("read %q, %v", buf, err)
	}
}

// TestContainerForwarding: a local forward to a server's loopback goes
// to the port in its owner's devcontainer (§7.20.3); forwards to other
// addresses, Unix sockets, remote forwards and a connection to the
// server itself go through its sshd.
func TestContainerForwarding(t *testing.T) {
	t.Parallel()
	d := &containerDials{}
	tap := newFakeTap()
	e := newEnv(t, func(c *envConfig) { c.containerDial = d.dial; c.tap = tap })
	e.server(e.admin, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(e.admin))
	for _, addr := range []string{"127.0.0.1:3000", "localhost:3000", "[::1]:3000", "[0:0:0:0:0:0:0:1]:3000"} {
		conn, err := c.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		fromContainer(t, conn)
		echo(t, conn, "hello "+addr)
		_ = conn.Close()
	}
	if got := d.seen(); !slices.Equal(got, []string{"brave-otter 127.0.0.1 3000", "brave-otter localhost 3000",
		"brave-otter ::1 3000", "brave-otter ::1 3000"}) {
		t.Errorf("dialed %q", got)
	}
	// The tap sees them as forwards like any other.
	for range 4 {
		tap.waitClosed(t)
	}
	if got := tap.forwards(); !slices.Contains(got, "forward direct-tcpip 127.0.0.1:3000") {
		t.Errorf("forwards %q", got)
	}
	// Elsewhere, the loopback's other addresses included, and Unix
	// sockets: through sshd.
	for _, addr := range []string{"10.0.0.5:80", "127.0.0.2:3000", "[::ffff:127.0.0.1]:3000"} {
		conn, err := c.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		echo(t, conn, "sshd")
		_ = conn.Close()
	}
	sock, err := c.Dial("unix", "/run/app.sock")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, sock, "socket")
	_ = sock.Close()
	if got := d.seen(); len(got) != 4 {
		t.Errorf("dialed %q", got)
	}

	// The server itself: through sshd.
	h := e.mustDial("brave-otter~host", e.key(e.admin))
	conn, err := h.Dial("tcp", "127.0.0.1:3000")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, conn, "host")
	_ = conn.Close()
	if got := d.seen(); len(got) != 4 {
		t.Errorf("the host connection dialed the container: %q", got)
	}

	// Failures are the channel's.
	for _, f := range []struct {
		err  error
		want string
	}{
		{&tunnel.RefusedError{Reason: "nothing in the devcontainer listens on port 3000\x1b"},
			"nothing in the devcontainer listens on port 3000?; a service on the server itself is reached through brave-otter~host"},
		{tunnel.ErrTooManyForwards, "at most 16 forwarded connections into the devcontainer of server"},
		{tunnel.ErrTooManyStreams, "has too many connections open for another forward"},
		{tunnel.ErrNoTunnel, "is not connected to Tidepool"},
		{errors.New("boom"), "the other side refused the connection"},
	} {
		d.fail(f.err)
		if conn, err := c.Dial("tcp", "127.0.0.1:3000"); err == nil || !strings.Contains(err.Error(), f.want) {
			if conn != nil {
				_ = conn.Close()
			}
			t.Errorf("%v: %v", f.err, err)
		}
	}
}

// TestForwardingWithoutADevcontainer: with none running, a forward to
// the loopback goes through the server's sshd, to the address asked for.
func TestForwardingWithoutADevcontainer(t *testing.T) {
	t.Parallel()
	var hub *tunnel.Hub
	asked := make(chan string, 10)
	e := newEnv(t, func(c *envConfig) {
		c.containerDial = func(ctx context.Context, t Target, host string, port int) (net.Conn, error) {
			conn, err := TunnelContainerDialer(hub)(ctx, t, host, port)
			asked <- fmt.Sprint(err)
			return conn, err
		}
	})
	hub = e.hub
	e.server(e.admin, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(e.admin))
	for _, addr := range []string{"127.0.0.1:3000", "localhost:3000", "[::1]:3000"} {
		conn, err := c.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		echo(t, conn, "hello "+addr)
		_ = conn.Close()
		if got := <-asked; got != tunnel.ErrNoContainer.Error() {
			t.Errorf("%s: the agent answered %q", addr, got)
		}
	}
	if _, _, channels := e.sshd.recorded(); !slices.Contains(channels, "direct-tcpip") {
		t.Errorf("sshd's channels %q", channels)
	}
}

// TestForwardingOnAFullTunnel: a server without a devcontainer goes on
// forwarding through sshd when its tunnel has no stream left to ask with.
func TestForwardingOnAFullTunnel(t *testing.T) {
	t.Parallel()
	var hub *tunnel.Hub
	e := newEnv(t, func(c *envConfig) {
		c.containerDial = func(ctx context.Context, t Target, host string, port int) (net.Conn, error) {
			return TunnelContainerDialer(hub)(ctx, t, host, port)
		}
	})
	hub = e.hub
	e.server(e.admin, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(e.admin))
	forward := func() {
		t.Helper()
		conn, err := c.Dial("tcp", "localhost:3000")
		if err != nil {
			t.Fatal(err)
		}
		echo(t, conn, "through sshd")
		_ = conn.Close()
	}
	forward()
	tn := e.hub.All()[0]
	for i := 0; ; i++ {
		conn, err := tn.Dial(t.Context(), e.sshd.port)
		if errors.Is(err, tunnel.ErrTooManyStreams) {
			break
		}
		if err != nil || i > tunnel.MaxStreams {
			t.Fatalf("stream %d: %v", i, err)
		}
		t.Cleanup(func() { _ = conn.Close() })
	}
	forward()
}

// heldConn is a forward's connection to a service that never answers:
// closing its writing changes nothing.
type heldConn struct {
	net.Conn
	closed chan struct{}
	once   *sync.Once
}

func (heldConn) CloseWrite() error { return nil }

func (c heldConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// TestForwardEndsWithItsConnection: a forward into the devcontainer
// whose service says nothing is let go when its user disconnects.
func TestForwardEndsWithItsConnection(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = b.Close() })
	held := heldConn{a, make(chan struct{}), &sync.Once{}}
	tap := newFakeTap()
	e := newEnv(t, func(c *envConfig) {
		c.tap = tap
		c.containerDial = func(context.Context, Target, string, int) (net.Conn, error) { return held, nil }
	})
	e.server(e.admin, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(e.admin))
	if _, err := c.Dial("tcp", "127.0.0.1:3000"); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	select {
	case <-held.closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the forward outlived its connection")
	}
	tap.waitClosed(t)
}

// containerAgent serves container streams with an echo, answers
// refreshes and serves the rest on its loopback.
type containerAgent struct{ refreshed chan struct{} }

func (a containerAgent) ServeStream(ctx context.Context, h tunnel.Header, s *tunnel.Stream) {
	switch h.Type {
	case tunnel.TypeContainer:
		near, far := net.Pipe()
		go func() { _, _ = io.Copy(far, far); _ = far.Close() }()
		_ = s.Accept()
		s.ServeContainer(ctx, h, near)
	case tunnel.TypeRefresh:
		_ = s.Accept()
		a.refreshed <- struct{}{}
	default:
		tunnel.LoopbackDialer{}.ServeStream(ctx, h, s)
	}
}

// TestForwardsLeaveRoom fills a server's forwards into its devcontainer
// over two connections: the next is refused by name, while a session, a
// preview and a refresh of the agent's keys get through.
func TestForwardsLeaveRoom(t *testing.T) {
	t.Parallel()
	agent := containerAgent{make(chan struct{}, 1)}
	var hub *tunnel.Hub
	e := newEnv(t, func(c *envConfig) {
		c.streams = agent
		c.containerDial = func(ctx context.Context, t Target, host string, port int) (net.Conn, error) {
			return TunnelContainerDialer(hub)(ctx, t, host, port)
		}
	})
	hub = e.hub
	e.server(e.admin, "brave-otter", vms.StateRunning)
	key := e.key(e.admin)
	clients := []*ssh.Client{e.mustDial("brave-otter", key), e.mustDial("brave-otter", key)}
	for i := range tunnel.MaxContainerForwards {
		conn, err := clients[i%2].Dial("tcp", "localhost:3000")
		if err != nil {
			t.Fatalf("forward %d: %v", i, err)
		}
		echo(t, conn, "inside")
	}
	for _, c := range clients {
		if _, err := c.Dial("tcp", "localhost:3000"); err == nil || !strings.Contains(err.Error(), "at most 16 forwarded connections") {
			t.Errorf("one more = %v", err)
		}
	}
	if out, _, code := run(t, e.mustDial("brave-otter", key), "whoami"); code != 0 {
		t.Errorf("a session = %q, %d", out, code)
	}
	tn := e.hub.All()[0]
	preview, err := tn.DialPreview(t.Context(), 3000, false)
	if err != nil {
		t.Errorf("a preview = %v", err)
	} else {
		_ = preview.Close()
	}
	if err := tn.Refresh(t.Context()); err != nil {
		t.Errorf("a refresh = %v", err)
	}
	select {
	case <-agent.refreshed:
	case <-time.After(10 * time.Second):
		t.Error("the agent wasn't refreshed")
	}
}

// TestGuestForwardsStayOnTheServer: a guest's forwards never reach the
// owner's devcontainer.
func TestGuestForwardsStayOnTheServer(t *testing.T) {
	t.Parallel()
	d := &containerDials{}
	s := newSharingEnv(t, vms.StateRunning, nil, func(c *envConfig) { c.containerDial = d.dial })
	granted := permissions.Permissions{Server: []string{permissions.ServerConnect}, PortForwarding: true}
	if _, err := s.auth.UpdatePermissionSet(s.ctx, s.pairing.ID, auth.PermissionSetInput{Permissions: &granted}); err != nil {
		t.Fatal(err)
	}
	c := s.mustDial("olga+brave-otter", s.gusKey)
	conn, err := c.Dial("tcp", "127.0.0.1:3000")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, conn, "guest")
	_ = conn.Close()
	if got := d.seen(); len(got) != 0 {
		t.Errorf("a guest dialed the container: %q", got)
	}
}

func TestTunnelContainerDialer(t *testing.T) {
	t.Parallel()
	hub := tunnel.NewTunnelHub(tunnel.RegistryOptions{})
	if _, err := TunnelContainerDialer(hub)(t.Context(), Target{Name: "x"}, "localhost", 22); !errors.Is(err, tunnel.ErrNoTunnel) {
		t.Errorf("dial = %v", err)
	}
}

func TestConnChannel(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	released := func() bool { return true }
	c := connChannel{a, released}
	if ok, err := c.SendRequest("x", true, nil); ok || err != nil {
		t.Errorf("SendRequest = %v, %v", ok, err)
	}
	if n, err := c.Stderr().Write([]byte("x")); n != 1 || err != nil {
		t.Errorf("stderr write = %d, %v", n, err)
	}
	if _, err := c.Stderr().Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("stderr read = %v", err)
	}
	// A pipe has no half close, so it closes whole.
	if err := c.CloseWrite(); err != nil {
		t.Errorf("CloseWrite = %v", err)
	}
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the pipe's other end read %v after CloseWrite", err)
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcp.Close() }()
	go func() {
		s, err := tcp.Accept()
		if err == nil {
			_, _ = io.Copy(io.Discard, s)
			_ = s.Close()
		}
	}()
	tc, err := net.Dial("tcp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := (connChannel{tc, released}).CloseWrite(); err != nil {
		t.Errorf("TCP CloseWrite = %v", err)
	}
	_ = tc.Close()
}

// TestDemotedDuringStartMayNotReachContainer: an admin demoted while
// their connection waits for the server to start reaches no port of the
// devcontainer once it runs.
func TestDemotedDuringStartMayNotReachContainer(t *testing.T) {
	t.Parallel()
	d := &containerDials{}
	e, ann := demotedDuringStart(t, func(c *envConfig) { c.containerDial = d.dial })
	c := e.mustDial("calm-heron", e.key(ann))
	run(t, c, "whoami")
	if conn, err := c.Dial("tcp", "127.0.0.1:3000"); err == nil {
		_ = conn.Close()
		t.Error("a demoted admin forwarded")
	} else if !strings.Contains(err.Error(), "port_forwarding permission") {
		t.Error(err)
	}
	if got := d.seen(); len(got) != 0 {
		t.Errorf("dialed %q", got)
	}
}
