package gateway

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// jumpTo opens a ProxyJump to dest through c, as ssh -J does, and logs
// in to the nested connection with signers.
func (e *env) jumpTo(c *ssh.Client, dest string, signers ...ssh.Signer) (*ssh.Client, error) {
	e.t.Helper()
	nc, err := c.Dial("tcp", dest)
	if err != nil {
		return nil, err
	}
	cc, chans, reqs, err := ssh.NewClientConn(nc, dest, &ssh.ClientConfig{User: "anyone",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signers...)},
		HostKeyCallback: ssh.FixedHostKey(e.keyring.GatewayHostKey().PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	nested := ssh.NewClient(cc, chans, reqs)
	e.t.Cleanup(func() { _ = nested.Close() })
	return nested, nil
}

// mustJump is jumpTo that fails the test.
func (e *env) mustJump(c *ssh.Client, dest string, signers ...ssh.Signer) *ssh.Client {
	e.t.Helper()
	nested, err := e.jumpTo(c, dest, signers...)
	if err != nil {
		e.t.Fatal(err)
	}
	return nested
}

// auditedVia returns the "via" detail of the gateway's audit entries, in
// order.
func (e *env) auditedVia() []string {
	e.t.Helper()
	e.rec.Flush()
	rows, err := e.st.ReadDB().Query(`SELECT coalesce(json_extract(details, '$.via'), '') FROM audit_events
		WHERE action LIKE 'gateway.%' ORDER BY id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

func TestJumpReachesTheServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	// ssh -J sends the local user name, which opens the menu: the
	// connection carries the jump and asks for nothing else.
	c := e.mustDial("vera", key)
	for _, dest := range []string{"brave-otter:22", vmID + ":22"} {
		nested := e.mustJump(c, dest, key)
		if out, _, status := run(t, nested, "whoami"); out != "vera\n" || status != 0 {
			t.Errorf("%s: whoami = %q, %d", dest, out, status)
		}
		_ = nested.Close()
	}
	// The outer connection's menu never runs, nor is refused, however
	// long it waits for a session.
	e.clock.Advance(2 * DefaultRefusalTimeout)
	nested := e.mustJump(c, "brave-otter:22", key)
	if out, _, _ := run(t, nested, "whoami"); out != "vera\n" {
		t.Errorf("after a wait: whoami = %q", out)
	}
	want := []string{"gateway.connect success  vera " + vmID, "gateway.connect success  vera " + vmID, "gateway.connect success  vera " + vmID}
	if got := e.audited(); !slices.Equal(got, want) {
		t.Errorf("audited %q", got)
	}
	if got := e.auditedVia(); !slices.Equal(got, []string{jumpDetail, jumpDetail, jumpDetail}) {
		t.Errorf("via = %q", got)
	}
	// Its own sessions are refused: it carries jumps only.
	if _, err := c.NewSession(); err == nil || !strings.Contains(err.Error(), jumpOnlyRefused) {
		t.Errorf("a session on the jump connection = %v", err)
	}
	// Closing it closes the nested connections it carries.
	_ = c.Close()
	if err := nested.Wait(); err == nil {
		t.Error("the nested connection ended without an error")
	}
	eventually(t, "the connections to close", func() bool { return e.gw.Conns() == 0 })
}

func TestJumpNeedsTheSameKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key, other := e.key(vera), e.key(vera)
	bo := e.user("bo", auth.RoleDeveloper)
	bosKey := e.key(bo)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("vera", key)

	for _, k := range []ssh.Signer{other, bosKey} {
		if _, err := e.jumpTo(c, "brave-otter:22", k); err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
			t.Errorf("a jump with another key = %v", err)
		}
	}
	e.waitAudited("gateway.refuse failure " + CodeJumpKey + " vera ")
	// Offered after another key, the connection's key still works.
	nested := e.mustJump(c, "brave-otter:22", other, key)
	if out, _, _ := run(t, nested, "whoami"); out != "vera\n" {
		t.Errorf("whoami = %q", out)
	}
	// A certificate isn't the key, even for it.
	cert := &ssh.Certificate{Key: key.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"vera"},
		ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, key); err != nil {
		t.Fatal(err)
	}
	cs, _ := ssh.NewCertSigner(cert, key)
	if _, err := e.jumpTo(c, "brave-otter:22", cs); err == nil {
		t.Error("a jump with a certificate succeeded")
	}
}

func TestJumpIsNotPortForwarding(t *testing.T) {
	t.Parallel()
	// The user may not forward ports: a jump to their server goes
	// through, and nothing else does.
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	e.serverID(vera, "dddddddddddddddddddddddddd", "gone", vms.StateTerminated)
	bo := e.user("bo", auth.RoleDeveloper)
	e.serverID(bo, "cccccccccccccccccccccccccc", "bos-server", vms.StateRunning)
	c := e.mustDial("vera", key)

	nested := e.mustJump(c, "brave-otter:22", key)
	if out, _, _ := run(t, nested, "whoami"); out != "vera\n" {
		t.Errorf("whoami = %q", out)
	}
	cases := []struct{ dest, want string }{
		// Another port of a server is a port forward, refused before a
		// hop as any is.
		{"brave-otter:2222", jumpOnlyRefused},
		{"127.0.0.1:5432", jumpOnlyRefused},
		// Port 22 of anything but the user's servers names no server.
		{"localhost:22", `you have no server named "localhost" to jump to`},
		{"bos-server:22", `you have no server named "bos-server" to jump to`},
		{"cccccccccccccccccccccccccc:22", `you have no server named "cccccccccccccccccccccccccc" to jump to`},
		{"gone:22", `you have no server named "gone" to jump to`},
		{"Not_A_Name:22", `you have no server named "Not_A_Name" to jump to`},
	}
	for _, tc := range cases {
		if _, err := c.Dial("tcp", tc.dest); err == nil || !strings.Contains(err.Error(), strings.ReplaceAll(tc.want, `"`, `\"`)) {
			t.Errorf("%s = %v", tc.dest, err)
		}
	}
	// The nested connection is no more allowed to forward than its user.
	if _, err := nested.Dial("tcp", "127.0.0.1:5432"); err == nil || !strings.Contains(err.Error(), "port_forwarding") {
		t.Errorf("a forward on the nested connection = %v", err)
	}
	_, _, channels := e.sshd.recorded()
	if slices.Contains(channels, "direct-tcpip") {
		t.Error("sshd saw a direct-tcpip channel")
	}
	certs, _, _ := e.sshd.recorded()
	if _, ok := certs[0].Extensions["permit-port-forwarding"]; ok {
		t.Error("the nested connection's certificate permits port forwarding")
	}
	if got := e.audited(); !slices.Contains(got, "gateway.refuse failure "+CodeNoServer+" vera ") ||
		!slices.Contains(got, "gateway.refuse failure "+CodeForwardingNotAllowed+" vera "+vmID) {
		t.Errorf("audited %q", got)
	}
}

func TestJumpBesideARoutedConnection(t *testing.T) {
	t.Parallel()
	// A connection routed to a server carries jumps too, and once its hop
	// is open, port 22 of a host that isn't a server of the user's is a
	// port forward through it, for a user who may forward.
	e := newEnv(t, grant(permissions.Permissions{PortForwarding: true}))
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", key)
	if out, _, _ := run(t, c, "whoami"); out != "vera\n" {
		t.Errorf("whoami = %q", out)
	}
	nested := e.mustJump(c, "brave-otter:22", key)
	if out, _, _ := run(t, nested, "whoami"); out != "vera\n" {
		t.Errorf("nested whoami = %q", out)
	}
	fwd, err := c.Dial("tcp", "localhost:22")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, fwd, "through the hop")
	_ = fwd.Close()
	// The outer connection still has its sessions.
	if out, _, _ := run(t, c, "whoami"); out != "vera\n" {
		t.Errorf("whoami after = %q", out)
	}
}

func TestJumpAfterARefusedRoute(t *testing.T) {
	t.Parallel()
	// ssh -J sends the local user name, which may name nothing the
	// gateway reaches: the jump goes through and the refusal isn't
	// audited, as the client didn't ask for the route.
	e := newEnv(t)
	e.setConnect("refuse", "refuse")
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("Not_A_Name", key)
	nested := e.mustJump(c, "brave-otter:22", key)
	if out, _, _ := run(t, nested, "whoami"); out != "vera\n" {
		t.Errorf("whoami = %q", out)
	}
	if got := e.audited(); !slices.Equal(got, []string{"gateway.connect success  vera " + vmID}) {
		t.Errorf("audited %q", got)
	}

	// A refused route whose client opens a session first is refused as
	// before, the session shown why.
	c2 := e.mustDial("Not_A_Name", key)
	_, errOut, status := run(t, c2, "true")
	if status != 1 || !strings.Contains(errOut, `you have no server named "Not_A_Name"`) {
		t.Errorf("refused = %q, %d", errOut, status)
	}
	// And one that opens nothing is refused once its time is up.
	c3 := e.mustDial("Not_A_Name", key)
	before := len(e.audited())
	e.advanceUntilRefused(CodeNoServer, time.Second)
	if len(e.audited()) != before+1 {
		t.Errorf("audited %q", e.audited())
	}
	_ = c3.Close()
}

func TestJumpFollowsTheConnectModes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setConnect("refuse", "refuse")
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateStopped)
	c := e.mustDial("vera", key)
	nested := e.mustJump(c, "brave-otter:22", key)
	_, errOut, status := run(t, nested, "true")
	if status != 1 || !strings.Contains(errOut, "server \"brave-otter\" is stopped; start it with `tidepool start brave-otter`") {
		t.Errorf("a stopped server = %q, %d", errOut, status)
	}
	e.waitAudited("gateway.refuse failure " + CodeNotRunning + " vera " + vmID)

	// A server gone between the channel and the route names none.
	e.servers.setState(vmID, vms.StateRunning, "")
	nc, err := c.Dial("tcp", "brave-otter:22")
	if err != nil {
		t.Fatal(err)
	}
	e.servers.setState(vmID, vms.StateTerminated, "")
	cc, chans, reqs, err := ssh.NewClientConn(nc, "brave-otter", &ssh.ClientConfig{User: "vera", Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeyCallback: ssh.FixedHostKey(e.keyring.GatewayHostKey().PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	gone := ssh.NewClient(cc, chans, reqs)
	defer func() { _ = gone.Close() }()
	if _, errOut, status := run(t, gone, "true"); status != 1 || !strings.Contains(errOut, `you have no server named "brave-otter" to jump to`) {
		t.Errorf("a server gone = %q, %d", errOut, status)
	}
}

func TestJumpCountsAgainstTheUsersLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) {
		c.limits.MaxPerUser = 2
		c.policy = func(context.Context, Target) (SessionPolicy, error) {
			p := DefaultSessionPolicy()
			p.MaxPerUser = 1
			return p, nil
		}
	})
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("vera", key)
	nested := e.mustJump(c, "brave-otter:22", key)
	// The outer connection and the nested one are the user's two.
	if _, err := c.Dial("tcp", "brave-otter:22"); err == nil || !strings.Contains(err.Error(), "you have 2 connections open") {
		t.Errorf("a third connection = %v", err)
	}
	if _, err := e.dial("brave-otter", key); err == nil {
		t.Error("a third connection authenticated")
	}
	// The nested connection's session counts against the session limit.
	s, err := nested.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the session to count", func() bool { return e.gw.Sessions(vera.ID) == 1 })
	if _, err := nested.NewSession(); err == nil || !strings.Contains(err.Error(), "you have 1 sessions open") {
		t.Errorf("a second session = %v", err)
	}
	e.waitAudited("gateway.connect success  vera "+vmID, "gateway.refuse failure "+CodeTooMany+" vera ",
		"gateway.refuse failure "+CodeTooManySessions+" vera "+vmID)
}

func TestJumpEndsWithItsUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("vera", key)
	nested := e.mustJump(c, "brave-otter:22", key)
	if _, err := e.auth.SetDisabled(e.ctx, &auth.Principal{User: e.admin, Role: auth.RoleAdmin}, vera.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := nested.Wait(); err == nil {
		t.Error("the nested connection ended without an error")
	}
	eventually(t, "the connections to close", func() bool { return e.gw.Conns() == 0 })
}

func TestJumpLookupFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) {
		c.jump = func(JumpResolver) JumpResolver {
			return func(context.Context, auth.User, string) (Route, bool, error) {
				return Route{}, false, errors.New("the database is gone")
			}
		}
	})
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	c := e.mustDial("vera", key)
	if _, err := c.Dial("tcp", "brave-otter:22"); err == nil || !strings.Contains(err.Error(), lookupFailed) {
		t.Errorf("a jump = %v", err)
	}
	if !strings.Contains(e.logs.String(), "the database is gone") {
		t.Error("the failure wasn't logged")
	}
}

func TestAdmitJumpRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) { c.limits.MaxConns = 1 })
	outer := &conn{srv: e.gw, userID: "u"}
	raw := &chanConn{}
	// The gateway is full.
	e.gw.mu.Lock()
	e.gw.conns[outer] = struct{}{}
	e.gw.mu.Unlock()
	if _, r := e.gw.admitJump(outer, raw); r == nil || r.Code != CodeTooMany {
		t.Errorf("a full gateway = %+v", r)
	}
	// Its connection is closing.
	outer.gone = true
	if _, r := e.gw.admitJump(outer, raw); r == nil || r.Code != CodeUnavailable {
		t.Errorf("a closed connection = %+v", r)
	}
	e.gw.forget(outer)
}

func TestChanConn(t *testing.T) {
	t.Parallel()
	c := &chanConn{local: &net.TCPAddr{Port: 1}, remote: &net.TCPAddr{Port: 2}}
	if c.LocalAddr().String() != ":1" || c.RemoteAddr().String() != ":2" || c.SetDeadline(time.Time{}) != nil ||
		c.SetReadDeadline(time.Time{}) != nil || c.SetWriteDeadline(time.Time{}) != nil {
		t.Error("chanConn's addresses or deadlines")
	}
	// Closed before its channel is set, it closes the channel as it is.
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	ch := &closeChannel{}
	c.set(ch)
	if !ch.closed {
		t.Error("the channel wasn't closed")
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

// closeChannel is an ssh.Channel that notes being closed.
type closeChannel struct {
	ssh.Channel
	closed bool
}

func (c *closeChannel) Close() error { c.closed = true; return nil }
