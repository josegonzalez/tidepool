//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// trustingSSHD starts an sshd in dir that trusts the SSH CA, as a server's
// with the principal, or as a registered host's when it is empty. It
// returns its port and its host key.
func trustingSSHD(t *testing.T, bin, dir string, keyring *pki.PKI, principal, login string) (string, ssh.PublicKey) {
	t.Helper()
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	writeKey(t, filepath.Join(dir, "ssh_host_ed25519_key"), hostKey)
	if err := os.WriteFile(filepath.Join(dir, "ca.pub"), []byte(keyring.SSHCAPublicKey()), 0o600); err != nil {
		t.Fatal(err)
	}
	if principal != "" {
		_ = os.MkdirAll(filepath.Join(dir, "principals"), 0o755)
		if err := os.WriteFile(filepath.Join(dir, "principals", login), []byte(principal+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, port, _ := net.SplitHostPort(startSSHD(t, bin, dir, filepath.Join(dir, "sshd.log")))
	pub, _ := ssh.NewPublicKey(hostKey.Public())
	return port, pub
}

// TestServerAndHostCertificatesDontMix: a server's sshd takes no
// certificate for a registered host, and a registered host's none for a
// server, even with the same login and both reached at loopback. A server
// whose key a host's agent reports is safe because of this (PRD §7.11.7).
func TestServerAndHostCertificatesDontMix(t *testing.T) {
	t.Parallel()
	sshdBin, sshBin := lookBin(t, "sshd", "/usr/sbin"), lookBin(t, "ssh")
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := pki.Load(t.Context(), pki.Options{Source: pkitest.Keys(t), Store: storetest.New(t)})
	if err != nil {
		t.Fatal(err)
	}
	principal := vms.Principal(gatewayVM, me.Username)
	server, _ := trustingSSHD(t, sshdBin, t.TempDir(), keyring, principal, me.Username)
	host, _ := trustingSSHD(t, sshdBin, t.TempDir(), keyring, "", "")

	dir := t.TempDir()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	pub, _ := ssh.NewPublicKey(key.Public())
	login := func(port, principal string) error {
		t.Helper()
		cert, err := keyring.SignUserCert(pki.UserCertRequest{Key: pub, Principal: principal,
			CriticalOptions: map[string]string{"source-address": "127.0.0.1/32,::1/128"}})
		if err != nil {
			t.Fatal(err)
		}
		id := filepath.Join(dir, "id_"+port+"_"+strings.ReplaceAll(principal, ":", "_"))
		writeKey(t, id, key)
		if err := os.WriteFile(id+"-cert.pub", ssh.MarshalAuthorizedKey(cert), 0o600); err != nil {
			t.Fatal(err)
		}
		return command(t, sshBin, "-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
			"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes", "-i", id, "-p", port,
			me.Username+"@127.0.0.1", "true").Run()
	}
	for _, c := range []struct {
		where, port, principal string
		ok                     bool
	}{
		{"a server's certificate on the server", server, principal, true},
		{"a host's certificate on the host", host, me.Username, true},
		{"a host's certificate on the server", server, me.Username, false},
		{"a certificate that names a host on the server", server, "tidepool:host:" + gatewayVM + ":" + me.Username, false},
		{"a server's certificate on the host", host, principal, false},
	} {
		if err := login(c.port, c.principal); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.where, err)
		}
	}
}

// TestCopiedHostKeyAttack: root on the registered host x relays x's tunnel
// to the host y, where they have an account, and has x's agent report y's
// SSH host key. The gateway doesn't take it for x, so the login they were
// given on x is not offered to y (PRD §7.11.7), whether an admin accepted
// y's key or only its agent reported it. Accepting the key for x too lets
// them in, which shows that the relay works and that the check is what
// stops it.
func TestCopiedHostKeyAttack(t *testing.T) {
	t.Parallel()
	sshdBin, sshBin := lookBin(t, "sshd", "/usr/sbin"), lookBin(t, "ssh")
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if !permissions.ValidLogin(me.Username) {
		t.Skipf("the account %q isn't a login a permission set can name", me.Username)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	logs := &logBuffer{}
	log := slog.New(slog.NewJSONHandler(logs, nil))
	st := storetest.New(t)
	rec := audit.New(audit.Options{Store: st, Logger: log})
	cfg := func() *config.Config { return config.Default() }
	authSvc, err := auth.New(ctx, auth.Options{Store: st, Recorder: rec, Config: cfg, Logger: log,
		HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := pki.Load(ctx, pki.Options{Source: pkitest.Keys(t), Store: st})
	if err != nil {
		t.Fatal(err)
	}
	mallory, err := authSvc.CreateUser(ctx, auth.NewUser{Username: "mallory", Role: auth.RoleDeveloper, Password: "a temporary password"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	_, userKey, _ := ed25519.GenerateKey(rand.Reader)
	userPub, _ := ssh.NewPublicKey(userKey.Public())
	if _, err := authSvc.AddKey(ctx, mallory.ID, string(ssh.MarshalAuthorizedKey(userPub)), "test"); err != nil {
		t.Fatal(err)
	}
	writeKey(t, filepath.Join(dir, "id_user"), userKey)

	// Both hosts were enrolled by an admin, which vouches the most for x.
	hostKeys := hostkeys.New(hostkeys.Options{Store: st, Recorder: rec, Logger: log})
	perms := permissions.Permissions{HostLogins: []permissions.HostLogin{{Labels: permissions.Labels{"env": "x"}, Logins: []string{me.Username}}}}
	hostSvc := hosts.New(hosts.Options{Store: st, Recorder: rec, Config: cfg, Logger: log, Keys: hostKeys,
		Creator: func(_ context.Context, id string) (hosts.Caller, bool, error) {
			return hosts.Caller{UserID: id, Perms: perms}, true, nil
		}})
	profile, err := hostSvc.CreateProfile(ctx, mallory.ID, "web", "{}")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"x", "y"} {
		if _, err := st.DB().Exec(`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at, named_by_admin,
			enrolled_by_admin) VALUES (?1, 'host-' || ?1, ?2, 'agent', 'active', 'admin', ?3, ?3, 1, 1);`, id, profile.ID, time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := st.DB().Exec(`INSERT INTO host_labels (host_id, key, value, source) VALUES (?1, 'env', ?1, 'ui')`, id); err != nil {
			t.Fatal(err)
		}
	}
	yDir := t.TempDir()
	port, yKey := trustingSSHD(t, sshdBin, yDir, keyring, "", "")
	yLine := string(ssh.MarshalAuthorizedKey(yKey))
	portNum, _ := strconv.Atoi(port)

	// x's tunnel, whose dials end at y's sshd, from y's loopback.
	hub := tunnel.NewTunnelHub(tunnel.RegistryOptions{Logger: log})
	t.Cleanup(hub.Close)
	ca := newGatewayTLSCA(t)
	ts := httptest.NewUnstartedServer(tunnel.Handler(tunnel.HandlerOptions{Hub: hub, Agent: agentOf(pki.KindHost), Recorder: rec, Logger: log,
		Check: func(context.Context, *x509.Certificate) error { return nil }}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{ca.issue(t, 2, "server", true)}, ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs: ca.pool, MinVersion: tls.VersionTLS13}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	agent, err := tunnel.Dial(ctx, tunnel.DialOptions{URL: ts.URL, Logger: log, Hello: tunnel.Hello{Version: "1.0.0"},
		TLS: &tls.Config{RootCAs: ca.pool, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ca.issue(t, 3, "x", false)}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agent.Close() })
	go agent.Serve(ctx, tunnel.LoopbackDialer{})

	fleet := &servers{hub: events.New(events.Options{})}
	t.Cleanup(fleet.hub.Close)
	co := gateway.ConnectOptions{Fleet: fleet, Hosts: hostSvc, Templates: noTemplates{}, Config: cfg, Logger: log,
		Permissions: func(context.Context, string) (permissions.Permissions, error) { return perms, nil }}
	gw, err := gateway.New(gateway.Options{HostKey: keyring.GatewayHostKey(), CA: keyring, Users: authSvc, Resolve: gateway.Connector(co),
		Jump: gateway.Jumper(co), Dial: gateway.TunnelDialer(hub, portNum), Hosts: hostSvc, HostKeys: hostKeys, Recorder: rec, Logger: log,
		DialHost: gateway.HostDialer(hub, portNum, func(context.Context, hosts.Host) (net.Conn, error) { return nil, net.ErrClosed })})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- gw.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("Serve = %v", err)
		}
	})
	gwHost, gwPort, _ := net.SplitHostPort(ln.Addr().String())
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, ok := hub.Get(pki.Identity{Kind: pki.KindHost, ID: "x"}); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("x's tunnel didn't open")
		}
	}
	connect := func() (string, error) {
		out, err := command(t, sshBin, "-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
			"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes", "-i", filepath.Join(dir, "id_user"), "-p", gwPort,
			me.Username+"+host-x@"+gwHost, "id", "-un").CombinedOutput()
		return string(out), err
	}
	x, y := pki.Identity{Kind: pki.KindHost, ID: "x"}, pki.Identity{Kind: pki.KindHost, ID: "y"}
	refused := func(when string) {
		t.Helper()
		if out, err := connect(); err == nil || !strings.Contains(out, "SSH host key") {
			t.Errorf("%s: %v\n%s", when, err, out)
		}
		if b, _ := os.ReadFile(filepath.Join(yDir, "sshd.log")); strings.Contains(string(b), "Accepted") {
			t.Errorf("%s: y's sshd let someone in:\n%s", when, b)
		}
	}
	report := func(id pki.Identity) {
		t.Helper()
		if err := hostKeys.Report(ctx, id, []string{yLine}); err != nil {
			t.Fatal(err)
		}
	}
	waiting := func(id pki.Identity) string {
		t.Helper()
		ks, err := hostKeys.List(ctx, id.Kind, id.ID)
		if err != nil || len(ks) != 1 || ks[0].State != hostkeys.StatePending {
			t.Fatalf("%s: keys = %+v, %v", id, ks, err)
		}
		return ks[0].ID
	}
	seen := func(id pki.Identity) hostkeys.Confirm {
		t.Helper()
		ds, err := hostKeys.Decisions(ctx, id.ID)
		if err != nil || len(ds) != 1 || ds[0].Sharing == "" {
			t.Fatalf("%s: decisions = %+v, %v", id, ds, err)
		}
		return hostkeys.Confirm{Fingerprints: []string{ds[0].Key.Fingerprint}, Sharing: ds[0].Sharing}
	}
	report(y)
	report(x)
	refused("with y's agent's word alone")
	if _, err := hostKeys.Accept(ctx, y.Kind, y.ID, waiting(y), seen(y)); err != nil {
		t.Fatal(err)
	}
	report(x)
	refused("with y's key accepted")
	if _, err := hostKeys.Accept(ctx, x.Kind, x.ID, waiting(x), seen(x)); err != nil {
		t.Fatal(err)
	}
	if out, err := connect(); err != nil || !strings.Contains(out, me.Username) {
		t.Errorf("with the key accepted for both, the relay = %v\n%s\n%s", err, out, logs.String())
	}
}
