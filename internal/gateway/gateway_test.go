package gateway

import (
	"context"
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
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms"
)

func TestConnectHopsWithACertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", key)

	if out, _, status := run(t, c, "whoami"); out != "vera\n" || status != 0 {
		t.Errorf("whoami = %q, %d", out, status)
	}
	if out, errOut, status := run(t, c, "fail"); out != "" || errOut != "boom\n" || status != 3 {
		t.Errorf("fail = %q, %q, %d", out, errOut, status)
	}

	// A shell with a pty, and a subsystem such as sftp, carry data both
	// ways.
	for _, kind := range []string{"shell", "sftp"} {
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if kind == "shell" {
			if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
				t.Fatal(err)
			}
			if err := s.Setenv("LANG", "C"); err != nil {
				t.Fatal(err)
			}
		}
		in, _ := s.StdinPipe()
		stdout, _ := s.StdoutPipe()
		if kind == "shell" {
			err = s.Shell()
		} else {
			err = s.RequestSubsystem("sftp")
		}
		if err != nil {
			t.Fatal(err)
		}
		if kind == "shell" {
			if err := s.WindowChange(40, 100); err != nil {
				t.Fatal(err)
			}
			// The gateway forwards requests and data apart, so the input
			// ending could close the server's session before it reads
			// the window-change.
			eventually(t, "the window-change at sshd", func() bool {
				_, requests, _ := e.sshd.recorded()
				return slices.Contains(requests, "window-change")
			})
		}
		_, _ = io.WriteString(in, "hello "+kind)
		_ = in.Close()
		if out, err := io.ReadAll(stdout); err != nil || string(out) != "hello "+kind {
			t.Errorf("%s echoed %q, %v", kind, out, err)
		}
		_ = s.Close()
	}

	certs, requests, channels := e.sshd.recorded()
	if len(certs) != 1 {
		t.Fatalf("sshd saw %d certificates", len(certs))
	}
	cert := certs[0]
	now := e.clock.Now()
	if cert.CertType != ssh.UserCert || !slices.Equal(cert.ValidPrincipals, []string{"tidepool:" + vmID + ":vera"}) ||
		cert.KeyId != "tidepool:vera:vm:"+vmID ||
		cert.ValidAfter != uint64(now.Add(-pki.UserCertSkew).Unix()) || cert.ValidBefore != uint64(now.Add(time.Hour).Unix()) {
		t.Errorf("certificate = %+v", cert)
	}
	if _, ok := cert.Extensions["permit-pty"]; !ok || len(cert.Extensions) != 1 ||
		len(cert.CriticalOptions) != 1 || cert.CriticalOptions["source-address"] != "127.0.0.1/32,::1/128" {
		t.Errorf("certificate permissions = %+v", cert.Permissions)
	}
	if string(cert.Key.Marshal()) == string(key.PublicKey().Marshal()) {
		t.Error("the certificate is for the user's own key")
	}
	for _, r := range []string{"exec", "pty-req", "env", "shell", "window-change", "subsystem"} {
		if !slices.Contains(requests, r) {
			t.Errorf("sshd didn't see %s in %v", r, requests)
		}
	}
	if slices.Contains(channels, "server opened forwarded-tcpip") {
		t.Error("the gateway took a channel the server opened")
	}
	if got := e.audited(); !slices.Equal(got, []string{"gateway.connect success  vera " + vmID}) {
		t.Errorf("audited %q", got)
	}
	// The connection's hop is one sshd connection, used by every
	// session.
	if n := e.sshd.connCount(); n != 1 {
		t.Errorf("sshd has %d connections", n)
	}
}

func TestForwardingIsRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))

	if _, err := c.Dial("tcp", "127.0.0.1:80"); err == nil || !strings.Contains(err.Error(), "port forwarding") {
		t.Errorf("direct-tcpip = %v", err)
	}
	if _, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Error("tcpip-forward succeeded")
	}
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := agent.RequestAgentForwarding(s); err == nil {
		t.Error("agent forwarding succeeded")
	}
	if ok, err := s.SendRequest("x11-req", true, nil); ok || err != nil {
		t.Errorf("x11-req = %v, %v", ok, err)
	}
	if ok, err := s.SendRequest("unknown@example.com", true, nil); ok || err != nil {
		t.Errorf("unknown request = %v, %v", ok, err)
	}
	_, requests, channels := e.sshd.recorded()
	for _, r := range []string{"auth-agent-req@openssh.com", "x11-req", "unknown@example.com"} {
		if slices.Contains(requests, r) {
			t.Errorf("sshd saw %s", r)
		}
	}
	if slices.Contains(channels, "direct-tcpip") {
		t.Error("sshd saw a direct-tcpip channel")
	}
}

func TestRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setConnect("refuse", "refuse")
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateStopped)
	e.serverID(vera, "bbbbbbbbbbbbbbbbbbbbbbbbbb", "offline", vms.StateRunning)
	bo := e.user("bo", auth.RoleDeveloper)
	e.serverID(bo, "cccccccccccccccccccccccccc", "bos-server", vms.StateRunning)

	cases := []struct {
		login, want, code string
		// menu is set for the menu's route, which needs a session
		// before it refuses anything.
		menu bool
	}{
		{"vera", "name a server to connect to", CodeNoServerNamed, true},
		{"nope", "you have no server named \"nope\"; create it with `tidepool create nope`", CodeNoServer, false},
		{"Not_A_Name", `you have no server named "Not_A_Name"`, CodeNoServer, false},
		{strings.Repeat("x", 100), `you have no server named "` + strings.Repeat("x", 64) + `..."`, CodeNoServer, false},
		{"bos-server", `you have no server named "bos-server"`, CodeNoServer, false},
		{"brave-otter", "server \"brave-otter\" is stopped; start it with `tidepool start brave-otter`", CodeNotRunning, false},
		{"offline", `server "offline" is not connected to Tidepool right now`, CodeAgentOffline, false},
	}
	for _, c := range cases {
		cl := e.mustDial(c.login, key)
		// A channel other than a session gets the message as its
		// refusal, or the menu's route refuses it as the proxy does.
		want := strings.ReplaceAll(c.want, `"`, `\"`)
		if c.menu {
			want = forwardingRefused
		}
		if _, err := cl.Dial("tcp", "127.0.0.1:80"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: direct-tcpip = %v", c.login, err)
		}
		s, err := cl.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		// Without a PTY the menu can't be shown.
		if !c.menu {
			if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
				t.Errorf("%s: pty-req = %v", c.login, err)
			}
		}
		if ok, _ := s.SendRequest("x11-req", true, nil); ok {
			t.Errorf("%s: x11-req accepted", c.login)
		}
		var errOut strings.Builder
		s.Stderr = &errOut
		err = s.Run("whoami")
		var ee *ssh.ExitError
		if !errors.As(err, &ee) || ee.ExitStatus() != 1 || !strings.HasPrefix(errOut.String(), "tidepool: "+c.want) ||
			!strings.HasSuffix(errOut.String(), "\r\n") {
			t.Errorf("%s: %v, stderr %q", c.login, err, errOut.String())
		}
		// The gateway waits for the client to end the connection, as
		// OpenSSH's does after the command.
		_ = cl.Close()
	}
	e.waitAudited("gateway.refuse failure no_server_named vera ", "gateway.refuse failure no_server vera ",
		"gateway.refuse failure not_running vera "+vmID, "gateway.refuse failure agent_offline vera bbbbbbbbbbbbbbbbbbbbbbbbbb")
	if e.sshd.connCount() != 0 {
		t.Error("a refused connection reached sshd")
	}
}

func TestRefusalTimesOut(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	c := e.mustDial("nope", e.key(vera))
	e.waitTimerAfterAuth(vera.ID)
	e.clock.Advance(DefaultRefusalTimeout)
	waitClosed(t, c)
	// A client that asks only for a pty and then ends the session.
	c2 := e.mustDial("nope", e.key(vera))
	s, err := c2.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	_ = c2.Wait()
}

func TestAuthenticationFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	_, stranger := newSigner(t)

	if _, err := e.dial("brave-otter", stranger); err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
		t.Errorf("an unknown key = %v", err)
	}
	// A certificate isn't a key of the user's.
	cert := &ssh.Certificate{Key: key.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"vera"},
		ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, key); err == nil {
		cs, _ := ssh.NewCertSigner(cert, key)
		if _, err := e.dial("brave-otter", cs); err == nil {
			t.Error("a certificate authenticated")
		}
	}
	// A client that leaves before offering a key isn't audited.
	raw, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()

	// A disabled user gets the plain failure, and is audited as
	// refused.
	if _, err := e.auth.SetDisabled(e.ctx, &auth.Principal{User: e.admin, Role: auth.RoleAdmin}, vera.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.dial("brave-otter", key); err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
		t.Errorf("a disabled user = %v", err)
	}
	e.waitAudited("gateway.auth_failure failure auth_failed anonymous ", "gateway.refuse failure user_disabled vera ")
}

func TestProxyUsersMustSignInThroughTheProxy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	pat := e.user("pat", auth.RoleDeveloper)
	key := e.key(pat)
	e.server(pat, "brave-otter", vms.StateRunning)
	if _, err := e.st.DB().Exec(`UPDATE users SET source = 'proxy', last_proxy_sign_in_at = ? WHERE id = ?`,
		e.clock.Now().Add(-8*24*time.Hour), pat.ID); err != nil {
		t.Fatal(err)
	}
	c := e.mustDial("brave-otter", key)
	if _, errOut, status := run(t, c, "whoami"); status != 1 || !strings.Contains(errOut, "sign in to Tidepool through it again") {
		t.Errorf("stale proxy user = %q, %d", errOut, status)
	}
	if _, err := e.st.DB().Exec(`UPDATE users SET last_proxy_sign_in_at = ? WHERE id = ?`, e.clock.Now(), pat.ID); err != nil {
		t.Fatal(err)
	}
	c = e.mustDial("brave-otter", key)
	if out, _, status := run(t, c, "whoami"); out != "pat\n" || status != 0 {
		t.Errorf("fresh proxy user = %q, %d", out, status)
	}
}

func TestAllowErrorRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) {
		c.allow = func(context.Context, auth.User) error { return errors.New("not today") }
	})
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	if _, errOut, status := run(t, c, "whoami"); status != 1 || errOut != "tidepool: not today\r\n" {
		t.Errorf("refused = %q, %d", errOut, status)
	}
}

func TestEndings(t *testing.T) {
	t.Parallel()
	t.Run("user disabled", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		vera := e.user("vera", auth.RoleDeveloper)
		e.server(vera, "brave-otter", vms.StateRunning)
		c := e.mustDial("brave-otter", e.key(vera))
		run(t, c, "whoami")
		if _, err := e.auth.SetDisabled(e.ctx, &auth.Principal{User: e.admin, Role: auth.RoleAdmin}, vera.ID, true); err != nil {
			t.Fatal(err)
		}
		waitClosed(t, c)
	})
	t.Run("sshd ends", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		vera := e.user("vera", auth.RoleDeveloper)
		e.server(vera, "brave-otter", vms.StateRunning)
		c := e.mustDial("brave-otter", e.key(vera))
		run(t, c, "whoami")
		e.sshd.closeAll()
		waitClosed(t, c)
	})
	t.Run("tunnel closes", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		vera := e.user("vera", auth.RoleDeveloper)
		e.server(vera, "brave-otter", vms.StateRunning)
		c := e.mustDial("brave-otter", e.key(vera))
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Start("hang"); err != nil {
			t.Fatal(err)
		}
		// As the agent's certificate being revoked does.
		e.hub.Revoked([]string{"3"})
		waitClosed(t, c)
	})
	t.Run("user leaves a hanging session", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		vera := e.user("vera", auth.RoleDeveloper)
		e.server(vera, "brave-otter", vms.StateRunning)
		c := e.mustDial("brave-otter", e.key(vera))
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Start("hang"); err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		eventually(t, "the connection to end", func() bool { return e.gw.Conns() == 0 })
	})
}

// waitTimerAfterAuth waits for the timer the user's only connection
// starts once it has authenticated, the refusal's or the hop's, so an
// Advance can fire it. The client sees its authentication succeed
// before the gateway stops the handshake's timer, so waiting only for a
// timer can find that one instead.
func (e *env) waitTimerAfterAuth(userID string) {
	e.t.Helper()
	eventually(e.t, "the connection to authenticate", func() bool {
		e.gw.mu.Lock()
		defer e.gw.mu.Unlock()
		return len(e.gw.byUser[userID]) == 1
	})
	ctx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	defer cancel()
	if err := e.clock.BlockUntil(ctx, 1); err != nil {
		e.t.Fatalf("waiting for the timer after authentication: %v", err)
	}
}

// waitClosed waits for the gateway to close c.
func waitClosed(t *testing.T, c *ssh.Client) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		_ = c.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection stayed open")
	}
}
