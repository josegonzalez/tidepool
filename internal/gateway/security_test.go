package gateway

import (
	"bufio"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// TestHopsLeaveNoGoroutines counts the process's goroutines, so it
// doesn't run in parallel with other tests.
func TestHopsLeaveNoGoroutines(t *testing.T) { //nolint:paralleltest // counts the process's goroutines
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", key)
	run(t, c, "whoami")
	_ = c.Close()
	eventually(t, "the first connection to end", func() bool { return e.gw.Conns() == 0 })
	before := runtime.NumGoroutine()
	const hops = 20
	for range hops {
		c := e.mustDial("brave-otter", key)
		run(t, c, "whoami")
		_ = c.Close()
	}
	eventually(t, "the connections to end", func() bool { return e.gw.Conns() == 0 })
	eventually(t, "the hops' goroutines to end", func() bool { return runtime.NumGoroutine() < before+hops })
}

func TestPreAuthNetworkLimit(t *testing.T) {
	t.Parallel()
	for _, lim := range []Limits{{MaxPreAuthPerNet: 1}, {MaxPreAuthPerBlock: 1}} {
		e := newEnv(t, func(c *envConfig) { c.limits = lim })
		vera := e.user("vera", auth.RoleDeveloper)
		key := e.key(vera)
		e.server(vera, "brave-otter", vms.StateRunning)
		idle := rawConn(t, e.addr)
		_, _ = bufio.NewReader(idle).ReadString('\n')
		if _, err := e.dial("brave-otter", key); err == nil {
			t.Errorf("%+v: a connection over the limit was taken", lim)
		}
	}
	for ip, want := range map[string][2]string{"192.0.2.7": {"192.0.2.0/24", "192.0.2.0/24"},
		"::ffff:192.0.2.7": {"192.0.2.0/24", "192.0.2.0/24"}, "2001:db8:1:2::7": {"2001:db8:1::/48", "2001:db8::/32"},
		"sock": {"sock", "sock"}} {
		if got := [2]string{netKey(ip, 48, 24), netKey(ip, 32, 24)}; got != want {
			t.Errorf("netKey(%q) = %q, want %q", ip, got, want)
		}
	}
}

func TestPreAuthRandomDrops(t *testing.T) {
	t.Parallel()
	// From 1 connection authenticating of 4, new ones are dropped with
	// a chance of 0, 1/3 and 2/3; a draw of 0.5 drops the third.
	e := newEnv(t, func(c *envConfig) {
		c.limits = Limits{MaxPreAuth: 4, PreAuthDropStart: 1}
		c.random = func() float64 { return 0.5 }
	})
	for range 3 {
		idle := rawConn(t, e.addr)
		_, _ = bufio.NewReader(idle).ReadString('\n')
	}
	idle := rawConn(t, e.addr)
	if !closedSoon(idle) {
		t.Error("the connection wasn't dropped")
	}
	if !strings.Contains(e.logs.String(), "dropping a connection while many are authenticating") {
		t.Error("the drop wasn't logged")
	}
	if got := (Limits{MaxPreAuth: 100}).withDefaults(); got.PreAuthDropStart != 50 || got.KexTimeout != DefaultKexTimeout ||
		got.LoginGraceTime != DefaultLoginGraceTime || got.MaxPreAuthPerBlock != DefaultMaxPreAuthPerBlock {
		t.Errorf("defaults = %+v", got)
	}
}

// slowPrompt is a host key check that waits for release, as a user
// reading their client's host key prompt, then answers with err.
func slowPrompt(asked chan<- struct{}, release <-chan struct{}, err error) ssh.HostKeyCallback {
	return func(string, net.Addr, ssh.PublicKey) error {
		close(asked)
		<-release
		return err
	}
}

// dialSlowly dials the gateway with key, its host key prompt answered
// with answer once release is closed; it returns the dial's result on
// done.
func (e *env) dialSlowly(key ssh.Signer, answer error) (asked, release chan struct{}, done chan error) {
	asked, release, done = make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		c, err := ssh.Dial("tcp", e.addr, &ssh.ClientConfig{User: "brave-otter", Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
			HostKeyCallback: slowPrompt(asked, release, answer), Timeout: 5 * time.Second})
		if err == nil {
			_ = c.Close()
		}
		done <- err
	}()
	return asked, release, done
}

func TestHandshakeTimeouts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)

	// A user who takes a while at the host key prompt has
	// LoginGraceTime from the key exchange to finish.
	asked, release, done := e.dialSlowly(key, nil)
	<-asked
	e.clock.Advance(DefaultLoginGraceTime - time.Second)
	close(release)
	if err := <-done; err != nil {
		t.Errorf("authenticating within LoginGraceTime = %v", err)
	}
	// One past it is closed.
	asked, release, done = e.dialSlowly(key, nil)
	<-asked
	e.clock.Advance(DefaultLoginGraceTime)
	close(release)
	if err := <-done; err == nil {
		t.Error("a client past LoginGraceTime authenticated")
	}
	// One that never finishes the key exchange is closed at KexTimeout.
	idle := rawConn(t, e.addr)
	_, _ = bufio.NewReader(idle).ReadString('\n')
	eventually(t, "the idle connection's timer", func() bool { return e.gw.Conns() == 1 })
	e.clock.Advance(DefaultKexTimeout)
	if !closedSoon(idle) {
		t.Error("the idle connection stayed open")
	}
}

func TestSlowPromptsDontBlockTheAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	// Five users behind one address are slow at their first host key
	// prompt and say no; the sixth gets in.
	for range 5 {
		asked, release, done := e.dialSlowly(key, errors.New("no"))
		<-asked
		e.clock.Advance(DefaultKexTimeout)
		close(release)
		if err := <-done; err == nil {
			t.Fatal("a refused host key connected")
		}
	}
	c := e.mustDial("brave-otter", key)
	if out, _, _ := run(t, c, "whoami"); out != "vera\n" {
		t.Errorf("the sixth = %q", out)
	}
}

func TestIdlingAfterTheKeyExchangeBlocksTheAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	// Clients that finish the key exchange, which costs nothing, then
	// hold their slot until LoginGraceTime without offering a key count
	// against the address, 10 at a time (MaxPreAuthPerAddr).
	for range 3 {
		var releases []chan struct{}
		var dones []chan error
		for range DefaultMaxPreAuthPerAddr {
			asked, release, done := e.dialSlowly(key, nil)
			<-asked
			releases, dones = append(releases, release), append(dones, done)
		}
		e.clock.Advance(DefaultLoginGraceTime)
		for i, release := range releases {
			close(release)
			if err := <-dones[i]; err == nil {
				t.Fatal("a client past LoginGraceTime authenticated")
			}
		}
		eventually(t, "the idle connections to end", func() bool { return e.gw.Conns() == 0 })
	}
	e.waitStalls(3 * DefaultMaxPreAuthPerAddr)
	if _, err := e.dial("brave-otter", key); err == nil || strings.Contains(err.Error(), "unable to authenticate") {
		t.Errorf("a blocked address = %v", err)
	}
}

func TestShortTimeoutUnderPressure(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) { c.limits = Limits{MaxPreAuth: 4, PreAuthDropStart: 1} })
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	// The first connection comes in with the slots empty and gets
	// LoginGraceTime; the second, with a quarter of them taken, gets
	// KexTimeout for everything.
	askedA, releaseA, doneA := e.dialSlowly(key, nil)
	<-askedA
	askedB, releaseB, doneB := e.dialSlowly(key, nil)
	<-askedB
	e.clock.Advance(DefaultKexTimeout)
	close(releaseB)
	if err := <-doneB; err == nil {
		t.Error("the connection admitted under pressure outlived KexTimeout")
	}
	close(releaseA)
	if err := <-doneA; err != nil {
		t.Errorf("the connection admitted before = %v", err)
	}
}

// addrConn is a net.Conn from addr.
type addrConn struct {
	net.Conn
	addr net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.addr }

func TestStallsCountPerNetworkForIPv6Only(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for ip, want := range map[string]string{"192.0.2.7": "", "2001:db8:1:2::7": "2001:db8:1::/48"} {
		a, b := net.Pipe()
		t.Cleanup(func() { _ = b.Close() })
		c, ok := e.gw.admit(addrConn{Conn: a, addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 22}})
		if !ok || c.stallNet != want {
			t.Errorf("%s: stalls count against %q, want %q", ip, c.stallNet, want)
		}
		e.gw.forget(c)
	}
}

// waitStalls waits for n stalled connections to be counted against
// their address. A connection leaves the gateway's count as its timer
// closes it, before its stall is counted, which it logs after.
func (e *env) waitStalls(n int) {
	e.t.Helper()
	eventually(e.t, "the stalls to be counted", func() bool {
		return strings.Count(e.logs.String(), "didn't offer a key in time") == n
	})
}

func TestStallingBlocksTheAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	// Connections that don't finish the key exchange count against the
	// address, 10 at a time (MaxPreAuthPerAddr).
	for range 3 {
		var idle []net.Conn
		for range DefaultMaxPreAuthPerAddr {
			c := rawConn(t, e.addr)
			_, _ = bufio.NewReader(c).ReadString('\n')
			idle = append(idle, c)
		}
		eventually(t, "the idle connections", func() bool { return e.gw.Conns() == DefaultMaxPreAuthPerAddr })
		e.clock.Advance(DefaultKexTimeout)
		for _, c := range idle {
			closedSoon(c)
		}
		eventually(t, "the idle connections to end", func() bool { return e.gw.Conns() == 0 })
	}
	e.waitStalls(3 * DefaultMaxPreAuthPerAddr)
	if _, err := e.dial("brave-otter", key); err == nil || strings.Contains(err.Error(), "unable to authenticate") {
		t.Errorf("a blocked address = %v", err)
	}
}

func TestWrongKeysBeforeTheRightOneDontBlock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	// Clients offering 5 keys the gateway doesn't know before the right
	// one, as users behind a busy NAT whose agents hold other keys,
	// connect 40 times; each has keys of its own, so no key is held
	// back.
	for i := range 40 {
		var signers []ssh.Signer
		for range 5 {
			_, s := newSigner(t)
			signers = append(signers, s)
		}
		c, err := e.dial("brave-otter", append(signers, key)...)
		if err != nil {
			t.Fatalf("connection %d = %v", i, err)
		}
		_ = c.Close()
		// The gateway stops counting a connection once its client
		// leaves, without waiting for its hop.
		eventually(t, "the connection to end", func() bool { return e.gw.Conns() == 0 })
	}
	if w := e.gw.limiter.AddrWait(auth.ClientKey("127.0.0.1"), netKey("127.0.0.1", 48, 24), e.clock.Now()); w != 0 {
		t.Errorf("the address is held back for %v", w)
	}
}

func TestSuccessKeepsFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	_, stranger := newSigner(t)
	for range 4 {
		if _, err := e.dial("brave-otter", stranger); err == nil {
			t.Fatal("an unknown key authenticated")
		}
	}
	c := e.mustDial("brave-otter", key)
	run(t, c, "whoami")
	// The fifth failure holds the key back, success or not between.
	if _, err := e.dial("brave-otter", stranger); err == nil {
		t.Fatal("an unknown key authenticated")
	}
	if e.gw.limiter.KeyWait(auth.ClientKey("127.0.0.1"), ssh.FingerprintSHA256(stranger.PublicKey()), e.clock.Now()) == 0 {
		t.Error("the key wasn't held back")
	}
}

func TestUnknownKeysAreTriedLikeKnownOnes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	_, stranger := newSigner(t)
	// The gateway asks for a signature from any key, so a client can't
	// learn which keys are registered: with a key that can't sign, the
	// attempt fails at the signature for both.
	for _, k := range []ssh.Signer{e.key(vera), stranger} {
		signed := false
		_, err := ssh.Dial("tcp", e.addr, &ssh.ClientConfig{User: "brave-otter",
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(watchSigner{Signer: k, signed: &signed})},
			HostKeyCallback: ssh.FixedHostKey(e.keyring.GatewayHostKey().PublicKey()), Timeout: 5 * time.Second})
		if err == nil || !signed {
			t.Errorf("the gateway didn't ask %s to sign: %v", ssh.FingerprintSHA256(k.PublicKey()), err)
		}
	}
}

// watchSigner notes that it was asked to sign, and refuses.
type watchSigner struct {
	ssh.Signer
	signed *bool
}

func (w watchSigner) Sign(_ io.Reader, _ []byte) (*ssh.Signature, error) {
	*w.signed = true
	return nil, errors.New("no")
}

func TestKeyDeletionAndUnlinkEndConnections(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	laptop, phone := e.key(vera), e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	a := e.mustDial("brave-otter", laptop)
	b := e.mustDial("brave-otter", phone)
	run(t, a, "whoami")
	run(t, b, "whoami")
	keys, err := e.auth.ListKeys(e.ctx, vera.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if k.Fingerprint == ssh.FingerprintSHA256(laptop.PublicKey()) {
			if err := e.auth.DeleteKey(e.ctx, vera.ID, k.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	waitClosed(t, a)
	if out, _, _ := run(t, b, "whoami"); out != "vera\n" {
		t.Errorf("the other key's connection = %q", out)
	}
	e.gw.ProxyUnlinked(vera.ID)
	waitClosed(t, b)
}

func TestChannelsPerUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) { c.limits.MaxChannelsPerUser = 1 })
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	a := e.mustDial("brave-otter", key)
	b := e.mustDial("brave-otter", key)
	s, err := a.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	// An open stdin keeps the command running.
	if _, err := s.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := s.Start("hang"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.NewSession(); err == nil || !strings.Contains(err.Error(), "at most 1 sessions are allowed at once over all your connections") {
		t.Errorf("a session over the user's limit = %v", err)
	}
	_ = s.Close()
	eventually(t, "the session's slot", func() bool {
		s2, err := b.NewSession()
		if err != nil {
			return false
		}
		_ = s2.Close()
		return true
	})
}

func TestRequestedIsCut(t *testing.T) {
	t.Parallel()
	if got := requested("brave-otter"); got != "brave-otter" {
		t.Errorf("requested = %q", got)
	}
	if got := requested(strings.Repeat("a", 200)); len(got) != maxRequested {
		t.Errorf("requested is %d bytes", len(got))
	}
	// A rune cut in two is dropped.
	if got := requested(strings.Repeat("a", maxRequested-1) + "é"); got != strings.Repeat("a", maxRequested-1) {
		t.Errorf("requested = %q", got)
	}
}

func TestRefusalWindowsArePruned(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for i := range 1024 {
		e.gw.auditRefusal(strconv.Itoa(i))
	}
	e.clock.Advance(refusalAuditWindow)
	if !e.gw.auditRefusal("new") {
		t.Error("a new user's refusal wasn't audited")
	}
	e.gw.mu.Lock()
	defer e.gw.mu.Unlock()
	if len(e.gw.refusals) != 1 {
		t.Errorf("%d refusal windows kept", len(e.gw.refusals))
	}
}

func TestKexSignerNotesSigning(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	signed := 0
	k, _ := e.gw.hostKey(func() { signed++ }).(ssh.AlgorithmSigner)
	if _, err := k.SignWithAlgorithm(rand.Reader, []byte("data"), ssh.KeyAlgoED25519); err != nil || signed != 1 {
		t.Errorf("SignWithAlgorithm = %v, noted %d", err, signed)
	}
	// A host key restricted to some algorithms stays restricted.
	ms, err := ssh.NewSignerWithAlgorithms(e.keyring.GatewayHostKey().(ssh.AlgorithmSigner), []string{ssh.KeyAlgoED25519})
	if err != nil {
		t.Fatal(err)
	}
	o := e.gw.o
	o.HostKey = ms
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := s.hostKey(func() {}).(ssh.MultiAlgorithmSigner); !ok || len(m.Algorithms()) != 1 {
		t.Error("the host key's algorithms were dropped")
	}
}

// plainSigner is a host key that isn't an ssh.AlgorithmSigner.
type plainSigner struct{ ssh.Signer }

func TestNewNeedsAnAlgorithmSigner(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	o := e.gw.o
	o.HostKey = plainSigner{o.HostKey}
	if _, err := New(o); err == nil || !strings.Contains(err.Error(), "AlgorithmSigner") {
		t.Errorf("New = %v", err)
	}
}

func TestServerKeepaliveDuringUserRequests(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ch.Close() }()
	if ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"keepalive"})); !ok || err != nil {
		t.Fatalf("exec = %v, %v", ok, err)
	}
	// Before answering the server's keepalive, the user sends more
	// requests than a channel queues; they must not hold up the answer.
	status := make(chan uint32, 1)
	go func() {
		for req := range reqs {
			switch req.Type {
			case "keepalive@openssh.com":
				for range 40 {
					_, _ = ch.SendRequest("window-change", false, ssh.Marshal(struct{ W, H, PW, PH uint32 }{80, 24, 0, 0}))
				}
				_ = req.Reply(true, nil)
			case "exit-status":
				var s struct{ Status uint32 }
				_ = ssh.Unmarshal(req.Payload, &s)
				status <- s.Status
			}
		}
	}()
	select {
	case s := <-status:
		if s != 0 {
			t.Errorf("exit status %d", s)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the session stalled")
	}
}
