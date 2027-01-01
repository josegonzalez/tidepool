package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

var start = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

// The test server's id, as the tunnel names its agent.
const vmID = "aaaaaaaaaaaaaaaaaaaaaaaaaa"

// env is a gateway in front of a Go sshd that trusts the SSH CA as
// TrustedUserCAKeys with AuthorizedPrincipalsFile does, reached through
// a real agent tunnel.
type env struct {
	t       *testing.T
	ctx     context.Context
	cancel  context.CancelFunc
	clock   *clock.Fake
	st      *store.Store
	rec     *audit.Recorder
	cfg     *config.Config
	auth    *auth.Service
	keyring *pki.PKI
	logs    *logtest.Buffer
	hub     *tunnel.Hub
	servers *fakeFleet
	cfgMu   sync.Mutex
	sshd    *testSSHD
	gw      *Server
	addr    string
	served  chan error
	// stopGateway ends Serve alone, with the tunnels still up.
	stopGateway func()
	admin       auth.User
	agent       *tunnel.Client
	// keys pins and checks host keys; the sshd's are pinned as its agent
	// reported them.
	keys *hostkeys.Service
	// guests makes and ends the accounts of the users servers are
	// shared with, through guestAgent (sharing_test.go).
	guests     *GuestAccounts
	guestAgent *fakeGuestAgent
	// stopped are called once the gateway stopped, before the hub does.
	stopped []func()
}

type envConfig struct {
	limits Limits
	dial   Dialer
	// hostKeys replaces the real host key checks.
	hostKeys func(HostKeys) HostKeys
	// unpinned leaves the sshd's host keys unreported.
	unpinned bool
	allow    func(context.Context, auth.User) error
	sign     Signer
	users    func(Users) Users
	// random replaces admit's random numbers; 1, which never drops a
	// connection, when nil.
	random func() float64
	// reply replaces how the gateway answers a request that it passed on.
	reply func(req *ssh.Request, ok bool, payload []byte) error
	// maxListed is ConnectOptions.MaxListed.
	maxListed int
	tap       Tap
	// mosh is Options.Mosh.
	mosh Mosh
	// policy and perms are Options.Policy and Options.Permissions.
	policy func(context.Context, Target) (SessionPolicy, error)
	perms  func(context.Context, string) (permissions.Permissions, error)
	// jump replaces Options.Jump.
	jump func(JumpResolver) JumpResolver
	// activity is Options.Activity.
	activity Activity
	// notice is Options.Notice.
	notice func(context.Context, Target) string
	// liveChanged is Options.LiveChanged.
	liveChanged func(string)
	// containerDial is Options.ContainerDial.
	containerDial ContainerDialer
	// streams serves the agent's streams, on its loopback when nil.
	streams tunnel.StreamHandler
	// noGuests leaves Options.Guest unset.
	noGuests bool
	// listen, when set, wraps the gateway's listener.
	listen func(net.Listener) net.Listener
	// options changes the gateway's and the connector's options last.
	options func(e *env, co *ConnectOptions, o *Options)
}

// config is a copy of the configuration, for the connector, which reads
// it while tests change it with setConnect.
func (e *env) config() *config.Config {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	c := *e.cfg
	return &c
}

// setConnect sets connect.on_missing and connect.on_stopped.
func (e *env) setConnect(onMissing, onStopped string) {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	e.cfg.Connect = config.Connect{OnMissing: onMissing, OnStopped: onStopped}
}

func newEnv(t *testing.T, mods ...func(*envConfig)) *env {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e := &env{t: t, ctx: ctx, cancel: cancel, clock: clock.NewFake(start), st: storetest.New(t), cfg: config.Default(),
		logs: &logtest.Buffer{}, served: make(chan error, 1)}
	t.Cleanup(cancel)
	log := slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	e.rec = audit.New(audit.Options{Store: e.st, Clock: e.clock, Logger: log})
	var err error
	e.auth, err = auth.New(ctx, auth.Options{Store: e.st, Recorder: e.rec, Config: func() *config.Config { return e.cfg },
		Clock: e.clock, Logger: log, HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	e.keyring, err = pki.Load(ctx, pki.Options{Source: pkitest.Keys(t), Store: e.st, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	e.admin = e.user("ada", auth.RoleAdmin)
	e.sshd = newTestSSHD(t, e.keyring.SSHCA().PublicKey(), e.clock)
	e.hub = tunnel.NewTunnelHub(tunnel.RegistryOptions{Logger: log})
	ec := envConfig{dial: TunnelDialer(e.hub, e.sshd.port)}
	for _, m := range mods {
		m(&ec)
	}
	e.agent = e.connectAgent(log, ec.streams)
	e.keys = hostkeys.New(hostkeys.Options{Store: e.st, Recorder: e.rec, Clock: e.clock, Logger: log})
	if !ec.unpinned {
		e.report()
	}
	e.servers = newFakeFleet(e.clock)
	co := ConnectOptions{Fleet: e.servers, Templates: fleetTemplates{e.servers}, Permissions: e.auth.Permissions,
		User: e.auth.GetUser, Config: e.config, MaxListed: ec.maxListed, Sharing: e.auth, Clock: e.clock, Logger: log}
	e.guestAgent = &fakeGuestAgent{}
	e.guests = NewGuestAccounts(GuestOptions{Store: ServerGuests{e.auth}, Agent: e.guestAgent.do, Logger: log})
	var o Options
	if ec.options != nil {
		ec.options(e, &co, &o)
	}
	jump := Jumper(co)
	if ec.jump != nil {
		jump = ec.jump(jump)
	}
	o = Options{Hosts: o.Hosts, DialHost: o.DialHost, HostAccount: o.HostAccount, HostDone: o.HostDone, HostKey: e.keyring.GatewayHostKey(), CA: e.keyring, Users: e.auth, Resolve: Connector(co), Jump: jump,
		Dial: ec.dial, ContainerDial: ec.containerDial, HostKeys: e.keys, Recorder: e.rec, Limits: ec.limits, Tap: ec.tap, Mosh: ec.mosh,
		Policy: ec.policy, Permissions: ec.perms, Activity: ec.activity, Notice: ec.notice, LiveChanged: ec.liveChanged, Sharing: e.auth, Clock: e.clock, Logger: log}
	if !ec.noGuests {
		o.Guest = e.guests.Ensure
	}
	if ec.sign != nil {
		o.CA = ec.sign
	}
	o.Allow = RequireProxySignIn(e.auth.ProxySignInStale)
	if ec.allow != nil {
		o.Allow = ec.allow
	}
	if ec.hostKeys != nil {
		o.HostKeys = ec.hostKeys(e.keys)
	}
	if ec.users != nil {
		o.Users = ec.users(e.auth)
	}
	e.gw, err = New(o)
	if err != nil {
		t.Fatal(err)
	}
	e.gw.random = func() float64 { return 1 }
	if ec.random != nil {
		e.gw.random = ec.random
	}
	if ec.reply != nil {
		e.gw.reply = ec.reply
	}
	e.auth.OnUserDisabled(e.gw.UserDisabled)
	e.auth.OnKeyDeleted(e.gw.KeyDeleted)
	e.auth.OnProxyUnlinked(e.gw.ProxyUnlinked)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.addr = ln.Addr().String()
	if ec.listen != nil {
		ln = ec.listen(ln)
	}
	serving, stop := context.WithCancel(ctx)
	e.stopGateway = stop
	go func() { e.served <- e.gw.Serve(serving, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-e.served; err != nil {
			t.Errorf("Serve = %v", err)
		}
		for _, fn := range e.stopped {
			fn()
		}
		e.hub.Close()
	})
	return e
}

// user makes a user.
func (e *env) user(name, role string) auth.User {
	e.t.Helper()
	u, err := e.auth.CreateUser(e.ctx, auth.NewUser{Username: name, Role: role, Password: "a temporary password"})
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

// key registers a new key for u and returns its signer.
func (e *env) key(u auth.User) ssh.Signer {
	e.t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	if _, err := e.auth.AddKey(e.ctx, u.ID, string(ssh.MarshalAuthorizedKey(k)), ""); err != nil {
		e.t.Fatal(err)
	}
	s, _ := ssh.NewSignerFromSigner(priv)
	return s
}

// server adds a server of u's.
func (e *env) server(u auth.User, name string, state vms.State) {
	e.serverID(u, vmID, name, state)
}

// serverID adds a server of u's with the id.
func (e *env) serverID(u auth.User, id, name string, state vms.State) {
	e.servers.add(vms.VM{ID: id, OwnerID: u.ID, OwnerName: u.Username, Name: name, State: state})
}

// cheapKex has a connection agree on its keys with P-256. The race
// detector slows X25519, which the defaults use, down so much that it took
// an eighth of these tests' CPU time. Tests that are about the handshake,
// or the gateway's limits before a login, dial with the defaults.
var cheapKex = ssh.Config{KeyExchanges: []string{ssh.KeyExchangeECDHP256}}

// dial connects to the gateway as login with signers.
func (e *env) dial(login string, signers ...ssh.Signer) (*ssh.Client, error) {
	return ssh.Dial("tcp", e.addr, &ssh.ClientConfig{Config: cheapKex, User: login, Auth: []ssh.AuthMethod{ssh.PublicKeys(signers...)},
		HostKeyCallback: ssh.FixedHostKey(e.keyring.GatewayHostKey().PublicKey()), Timeout: 5 * time.Second})
}

// mustDial is dial that fails the test.
func (e *env) mustDial(login string, signers ...ssh.Signer) *ssh.Client {
	e.t.Helper()
	c, err := e.dial(login, signers...)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = c.Close() })
	return c
}

// run runs cmd in a new session and returns its stdout, stderr and exit
// status.
func run(t *testing.T, c *ssh.Client, cmd string) (string, string, int) {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	var out, errOut strings.Builder
	s.Stdout, s.Stderr = &out, &errOut
	err = s.Run(cmd)
	status := 0
	var ee *ssh.ExitError
	switch {
	case errors.As(err, &ee):
		status = ee.ExitStatus()
	case err != nil:
		t.Fatalf("running %q: %v", cmd, err)
	}
	return out.String(), errOut.String(), status
}

// keyMaterial matches a public key or certificate in its authorized_keys
// form: the base64 of its length-prefixed type ("ssh-..." or
// "ecdsa-..."), which a random id can't hold by chance as it can "AAAA".
var keyMaterial = regexp.MustCompile(`AAAA[A-Za-z0-9+/]{2}NzaC1|AAAAE2VjZHNh`)

// audited returns the audit entries as "action outcome code actor
// target".
func (e *env) audited() []string {
	e.t.Helper()
	e.rec.Flush()
	rows, err := e.st.ReadDB().Query(`SELECT action, outcome, coalesce(error_code, ''), actor_name, coalesce(target_id, ''),
		coalesce(client_ip, ''), coalesce(details, '') FROM audit_events WHERE action LIKE 'gateway.%' ORDER BY id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a, o, c, n, tg, ip, d string
		if err := rows.Scan(&a, &o, &c, &n, &tg, &ip, &d); err != nil {
			e.t.Fatal(err)
		}
		if ip != "127.0.0.1" {
			e.t.Errorf("%s audited from %q", a, ip)
		}
		if keyMaterial.MatchString(d) || strings.Contains(d, "BEGIN") {
			e.t.Errorf("%s details hold a key: %s", a, d)
		}
		out = append(out, strings.Join([]string{a, o, c, n, tg}, " "))
	}
	return out
}

// advanceUntilRefused advances the clock by d until one more refusal
// with code is audited, and no further: a refusal starts its
// RefusalTimeout after it is audited, and advancing past it would close
// the connection before the client reads the refusal. The loop can take
// one more step after the refusal lands, so d must be shorter than that
// timeout when the connection has to outlive the refusal.
func (e *env) advanceUntilRefused(code string, d time.Duration) {
	e.t.Helper()
	refused := func() int {
		n := 0
		for _, a := range e.audited() {
			if strings.HasPrefix(a, "gateway.refuse failure "+code+" ") {
				n++
			}
		}
		return n
	}
	before := refused()
	eventually(e.t, "a "+code+" refusal", func() bool {
		if refused() > before {
			return true
		}
		e.clock.Advance(d)
		return false
	})
}

// waitAudited waits until the distinct audit entries are want, in any
// order: repeated failures merge, so how many rows they make varies.
func (e *env) waitAudited(want ...string) {
	e.t.Helper()
	slices.Sort(want)
	var got []string
	deadline := time.Now().Add(10 * time.Second)
	for {
		got = slices.Compact(slices.Sorted(slices.Values(e.audited())))
		if slices.Equal(got, want) || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !slices.Equal(got, want) {
		e.t.Errorf("audited %q, want %q", got, want)
	}
}

// waitLimit is how long eventually and recv wait. Only a test that fails, or
// a machine that is very busy, takes that long.
const waitLimit = time.Minute

// eventually waits for cond, polling.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitLimit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// connectAgent opens a real tunnel for vmID whose agent serves dial
// streams on its loopback.
func (e *env) connectAgent(log *slog.Logger, streams tunnel.StreamHandler) *tunnel.Client {
	t := e.t
	t.Helper()
	ca := newTLSCA(t)
	h := tunnel.Handler(tunnel.HandlerOptions{
		Hub: e.hub,
		Agent: func(r *http.Request) (pki.Identity, string, bool) {
			if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
				return pki.Identity{}, "", false
			}
			c := r.TLS.VerifiedChains[0][0]
			return pki.Identity{Kind: pki.KindVM, ID: c.Subject.CommonName}, c.SerialNumber.String(), true
		},
		Check:    func(context.Context, *x509.Certificate) error { return nil },
		Recorder: e.rec,
		Logger:   log,
	})
	ts := httptest.NewUnstartedServer(h)
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{ca.issue(t, 2, "server", true)}, ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs: ca.pool, MinVersion: tls.VersionTLS13}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	cfg := &tls.Config{RootCAs: ca.pool, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ca.issue(t, 3, vmID, false)}}
	c, err := tunnel.Dial(e.ctx, tunnel.DialOptions{URL: ts.URL, TLS: cfg, Hello: tunnel.Hello{Version: "1.0.0"}, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if streams == nil {
		streams = tunnel.LoopbackDialer{}
	}
	go c.Serve(e.ctx, streams)
	eventually(t, "the tunnel", func() bool { _, ok := e.hub.Get(pki.Identity{Kind: pki.KindVM, ID: vmID}); return ok })
	return c
}

// testCA issues the tunnel's TLS certificates.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTLSCA(t *testing.T) *testCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{cert: c, key: k, pool: pool}
}

func (ca *testCA) issue(t *testing.T, serial int64, cn string, server bool) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	if server {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, k.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// testSSHD is a Go sshd configured like a server's: it trusts the SSH CA
// for user certificates whose principal is tidepool:<server>:<login>, as
// TrustedUserCAKeys and an AuthorizedPrincipalsFile of that one line do,
// and enforces their source-address.
type testSSHD struct {
	port int
	ln   net.Listener

	mu sync.Mutex
	// rejectSessions makes it refuse sessions.
	rejectSessions bool
	// plain makes it take a certificate whose principal is the login, as a
	// registered host's sshd without principals settings does, or one that
	// names any host, since a test's hosts share it.
	plain bool
	// named makes it take only certificates that name the host with this
	// id, as a registered host's sshd with principals settings does.
	named string
	// loginOnly makes it take only certificates that name the login, as one
	// without principals settings does.
	loginOnly bool
	// refuseLogin is an account it lets nobody log in to.
	refuseLogin string
	// turnAway, when set, has it write that to a new connection, unless
	// it is "-", and close it.
	turnAway string
	// before, when set, runs for a new connection once the client's
	// handshake began, before the sshd answers it.
	before func()
	// exec, when set, runs the commands the tiny shell doesn't know, and
	// returns their exit status.
	exec func(command string, ch ssh.Channel) uint32
	// rejectShell makes it refuse shell requests, and rejectPTY pty-req
	// requests.
	rejectShell bool
	rejectPTY   bool
	// denyDirect makes it refuse port forwards whatever the
	// certificate permits, and denyAgent agent forwarding.
	denyDirect bool
	// answer, when set, is how it answers a request for a remote forward or
	// for its end that wants an answer, and may take its time.
	answer func(*ssh.Request) (ok bool, reply []byte)
	// directEnded, when set, is told when a port forward ended.
	directEnded chan struct{}
	denyAgent   bool
	// remote is the connection of the last remote forward, for
	// openRemote.
	remote     *ssh.ServerConn
	remoteAddr string
	remotePort uint32
	certs      []*ssh.Certificate
	hosts      []ssh.Signer
	requests   []string
	channels   []string
	conns      []*ssh.ServerConn
	// events, when set, is told of each request on a session, by its type,
	// and of the end of a shell's or subsystem's input.
	events chan string
}

func newTestSSHD(t *testing.T, ca ssh.PublicKey, clk clock.Clock) *testSSHD {
	t.Helper()
	d := &testSSHD{}
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromSigner(hk)
	checker := &ssh.CertChecker{
		IsUserAuthority:          func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(ca.Marshal()) },
		SupportedCriticalOptions: []string{"source-address"},
		Clock:                    clk.Now,
	}
	cfg := &ssh.ServerConfig{Config: cheapKex, PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		cert, ok := key.(*ssh.Certificate)
		if !ok {
			return nil, errors.New("only certificates")
		}
		if !checker.IsUserAuthority(cert.SignatureKey) {
			return nil, errors.New("not the CA")
		}
		principal := vms.Principal(vmID, conn.User())
		d.mu.Lock()
		if d.loginOnly {
			principal = conn.User()
		} else if d.named != "" {
			principal = hosts.CertPrefix(d.named) + conn.User()
		} else if d.plain {
			for _, p := range cert.ValidPrincipals {
				if p == conn.User() || strings.HasPrefix(p, "tidepool:host:") && strings.HasSuffix(p, ":"+conn.User()) {
					principal = p
				}
			}
		}
		refused := conn.User() == d.refuseLogin
		d.mu.Unlock()
		if refused {
			return nil, errors.New("no such account")
		}
		if err := checker.CheckCert(principal, cert); err != nil {
			return nil, err
		}
		d.mu.Lock()
		d.certs = append(d.certs, cert)
		d.mu.Unlock()
		return &cert.Permissions, nil
	}}
	d.hosts = []ssh.Signer{host}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	d.ln = ln
	d.port = ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Each connection presents the host keys it has then.
			hc := *cfg
			for _, h := range d.hostKeys() {
				hc.AddHostKey(h)
			}
			go d.serve(c, &hc)
		}
	}()
	return d
}

// hostKeys are the sshd's host keys.
func (d *testSSHD) hostKeys() []ssh.Signer {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.hosts)
}

// setHostKeys replaces the sshd's host keys, for later connections.
func (d *testSSHD) setHostKeys(hs ...ssh.Signer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.hosts = hs
}

// authorizedHostKeys are the sshd's host keys in authorized_keys form,
// as its agent reports them.
func (d *testSSHD) authorizedHostKeys() []string {
	var out []string
	for _, h := range d.hostKeys() {
		out = append(out, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(h.PublicKey()))))
	}
	return out
}

func (d *testSSHD) serve(c net.Conn, cfg *ssh.ServerConfig) {
	d.mu.Lock()
	away, before := d.turnAway, d.before
	d.mu.Unlock()
	if before != nil {
		_, _ = c.Read(make([]byte, 1))
		before()
	}
	if away != "" {
		if away != "-" {
			_, _ = io.WriteString(c, away)
		}
		_ = c.Close()
		return
	}
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		_ = c.Close()
		return
	}
	d.mu.Lock()
	d.conns = append(d.conns, sc)
	d.mu.Unlock()
	// Ask the client something, as OpenSSH's hostkeys-00 does, and
	// offer it a channel, which it must refuse.
	go func() {
		_, _, _ = sc.SendRequest("hostkeys-00@openssh.com", false, nil)
		if ch, _, err := sc.OpenChannel("forwarded-tcpip", nil); err == nil {
			d.record(&d.channels, "server opened forwarded-tcpip")
			_ = ch.Close()
		}
	}()
	go d.globalRequests(sc, reqs)
	for nc := range chans {
		d.record(&d.channels, nc.ChannelType())
		if nc.ChannelType() == chanDirectTCPIP || nc.ChannelType() == chanDirectStream {
			d.direct(sc, nc)
			continue
		}
		d.mu.Lock()
		reject := d.rejectSessions
		d.mu.Unlock()
		if nc.ChannelType() != "session" || reject {
			_ = nc.Reject(ssh.Prohibited, "no sessions here")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go d.session(sc, ch, creqs)
	}
}

func (d *testSSHD) record(list *[]string, s string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	*list = append(*list, s)
}

// sawInputEnd is the event of the end of a session's input.
const sawInputEnd = "the input's end"

func (d *testSSHD) event(s string) {
	d.mu.Lock()
	events := d.events
	d.mu.Unlock()
	if events != nil {
		events <- s
	}
}

func (d *testSSHD) recorded() (certs []*ssh.Certificate, requests, channels []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]*ssh.Certificate(nil), d.certs...), append([]string(nil), d.requests...), append([]string(nil), d.channels...)
}

// connCount is how many connections the sshd took.
func (d *testSSHD) connCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.conns)
}

// newSigner makes a key that belongs to no one.
func newSigner(t *testing.T) (ssh.PublicKey, ssh.Signer) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromSigner(priv)
	return s.PublicKey(), s
}

// closeAll closes the sshd's connections, as sshd ending does.
func (d *testSSHD) closeAll() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.conns {
		_ = c.Close()
	}
}

// session runs a tiny shell: exec "whoami" prints the login, "fail"
// writes to stderr and exits 3, "hang" waits for the channel to close,
// "keepalive" asks the client for a keepalive and exits once answered;
// shell and subsystems echo their input.
func (d *testSSHD) session(sc *ssh.ServerConn, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	exit := func(status uint32) {
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
	}
	for req := range reqs {
		d.record(&d.requests, req.Type)
		d.event(req.Type)
		switch req.Type {
		case "exec":
			var cmd struct{ Command string }
			_ = ssh.Unmarshal(req.Payload, &cmd)
			_ = req.Reply(true, nil)
			switch cmd.Command {
			case "whoami":
				_, _ = fmt.Fprintln(ch, sc.User())
				exit(0)
			case "fail":
				_, _ = io.WriteString(ch.Stderr(), "boom\n")
				exit(3)
			case "hang":
				_, _ = io.Copy(io.Discard, ch)
				return
			case "unasked":
				// Open forwarded and agent channels nothing asked for.
				for _, typ := range []string{chanForwardedTCPIP, chanAgent, "x11"} {
					if ch, _, err := sc.OpenChannel(typ, nil); err != nil {
						d.record(&d.channels, typ+" refused: "+err.Error())
					} else {
						_ = ch.Close()
					}
				}
				exit(0)
			case "keepalive":
				// Ask the user something, and go on reading requests
				// while the answer comes.
				go func() {
					ok, err := ch.SendRequest("keepalive@openssh.com", true, nil)
					d.record(&d.requests, fmt.Sprintf("keepalive answered %v %v", ok, err))
					exit(0)
					_ = ch.Close()
				}()
				continue
			default:
				d.mu.Lock()
				run := d.exec
				d.mu.Unlock()
				if run == nil {
					exit(127)
					return
				}
				// The command's output is all sent before its status.
				status := run(cmd.Command, ch)
				_ = ch.CloseWrite()
				exit(status)
			}
			return
		case "shell", "subsystem":
			d.mu.Lock()
			noShell := d.rejectShell && req.Type == "shell"
			d.mu.Unlock()
			if noShell {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(true, nil)
			go func() {
				_, _ = io.Copy(ch, ch)
				d.event(sawInputEnd)
				_ = ch.CloseWrite()
				exit(0)
				_ = ch.Close()
			}()
		case "pty-req", "env", "window-change":
			d.mu.Lock()
			ok := !d.rejectPTY || req.Type != "pty-req"
			d.mu.Unlock()
			_ = req.Reply(ok, nil)
		case reqAgent:
			d.mu.Lock()
			deny := d.denyAgent
			d.mu.Unlock()
			if req.WantReply {
				_ = req.Reply(!deny, nil)
			}
			if !deny {
				go d.useAgent(sc)
			}
		case "break":
			// Never answered, as a server that hangs.
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// permits reports whether a connection's certificate has the extension.
func permits(sc *ssh.ServerConn, ext string) bool {
	_, ok := sc.Permissions.Extensions[ext]
	return ok
}

// globalRequests answers remote forwards when the certificate permits
// port forwarding, as sshd does: tcpip-forward is granted on port 4242
// for port 0, and refused for any other, and openRemote opens a channel
// for it.
func (d *testSSHD) globalRequests(sc *ssh.ServerConn, reqs <-chan *ssh.Request) {
	for req := range reqs {
		d.record(&d.requests, req.Type)
		ok := isForwardRequest(req.Type) && permits(sc, "permit-port-forwarding")
		var reply []byte
		if ok && req.Type == reqTCPIPForward {
			var m struct {
				Addr string
				Port uint32
			}
			_ = ssh.Unmarshal(req.Payload, &m)
			ok = m.Port == 0
			m.Port = 4242
			reply = ssh.Marshal(struct{ Port uint32 }{m.Port})
			d.mu.Lock()
			d.remote, d.remoteAddr, d.remotePort = sc, m.Addr, m.Port
			d.mu.Unlock()
		}
		d.mu.Lock()
		answer := d.answer
		d.mu.Unlock()
		if answer != nil && req.WantReply {
			ok, reply = answer(req)
		}
		if req.WantReply {
			_ = req.Reply(ok, reply)
		}
	}
}

// openRemote opens a forwarded-tcpip channel for the last remote
// forward, as a connection to its port does, which echoes what it gets.
func (d *testSSHD) openRemote() {
	d.mu.Lock()
	sc, addr, port := d.remote, d.remoteAddr, d.remotePort
	d.mu.Unlock()
	ch, creqs, err := sc.OpenChannel(chanForwardedTCPIP, ssh.Marshal(struct {
		Addr     string
		Port     uint32
		OrigAddr string
		OrigPort uint32
	}{addr, port, "10.0.0.5", 51234}))
	if err != nil {
		d.record(&d.channels, "forwarded-tcpip refused: "+err.Error())
		return
	}
	go ssh.DiscardRequests(creqs)
	_, _ = io.Copy(ch, ch)
	_ = ch.Close()
}

// direct accepts a direct-tcpip or direct-streamlocal channel that the
// certificate permits, and echoes what it gets.
func (d *testSSHD) direct(sc *ssh.ServerConn, nc ssh.NewChannel) {
	d.mu.Lock()
	deny := d.denyDirect
	d.mu.Unlock()
	if deny || !permits(sc, "permit-port-forwarding") {
		_ = nc.Reject(ssh.Prohibited, "port forwarding is not permitted")
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		_, _ = io.Copy(ch, ch)
		_ = ch.CloseWrite()
		_ = ch.Close()
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.directEnded != nil {
			d.directEnded <- struct{}{}
		}
	}()
}

// useAgent lists the keys of the user's forwarded agent, as a git push
// on the server would use them, when the certificate permits it.
func (d *testSSHD) useAgent(sc *ssh.ServerConn) {
	if !permits(sc, "permit-agent-forwarding") {
		d.record(&d.requests, "agent not permitted")
		return
	}
	ch, reqs, err := sc.OpenChannel(chanAgent, nil)
	if err != nil {
		d.record(&d.requests, "agent channel refused")
		return
	}
	go ssh.DiscardRequests(reqs)
	defer func() { _ = ch.Close() }()
	keys, err := agent.NewClient(ch).List()
	d.record(&d.requests, fmt.Sprintf("agent keys %d %v", len(keys), err))
}
