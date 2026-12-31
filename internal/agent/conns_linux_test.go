package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// realSSHD is the variable that has TestEndConnectionsWithSSHD run: it
// changes the system's accounts and starts its sshd, so only a container
// of its own sets it (test/e2e).
const realSSHD = "TIDEPOOL_TEST_REAL_SSHD"

// realSSHDLogins is how many logins the test revokes as they succeed,
// 1000 when it isn't set. CI makes fewer.
const realSSHDLogins = "TIDEPOOL_TEST_REAL_SSHD_LOGINS"

// sshdLogin is the account TestEndConnectionsWithSSHD logs in to.
const sshdLogin = "alice"

// startRealSSHD makes the account and starts the system's sshd on port
// 22, and returns the account's uid, its key and the file sshd reads the
// key from. opts are further options for sshd.
func startRealSSHD(t *testing.T, opts ...string) (int, ssh.Signer, string) {
	t.Helper()
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %q: %v\n%s", name, args, err, out)
		}
	}
	run("useradd", "-m", "-s", "/bin/sh", "-p", "*", sshdLogin)
	run("ssh-keygen", "-A")
	if err := os.MkdirAll("/run/sshd", 0o755); err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keys := "/etc/ssh/test_keys"
	if err := os.WriteFile(keys, ssh.MarshalAuthorizedKey(key.PublicKey()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keys, 0o644); err != nil {
		t.Fatal(err)
	}
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-E", "/tmp/sshd.log", "-o", "PidFile=" + SSHDPIDFile, "-o", "AuthorizedKeysFile=" + keys + " " + AuthorizedKeysDir + "/%u", "-o", "AllowTcpForwarding=yes"}
	args = append(args, opts...)
	// From 9.8 on sshd turns away an address whose logins fail.
	if exec.Command(sshd, "-t", "-o", "PerSourcePenalties=no").Run() == nil { //nolint:gosec // G204: the system's sshd
		args = append(args, "-o", "PerSourcePenalties=no")
	}
	run(sshd, args...)
	t.Cleanup(func() {
		if t.Failed() {
			log, _ := os.ReadFile("/tmp/sshd.log")
			t.Logf("sshd's log ends with:\n%s", log[max(0, len(log)-4000):])
		}
	})
	// sshd listens on its addresses one after the other.
	for _, addr := range []string{"127.0.0.1:22", "[::1]:22"} {
		eventually(t, "sshd listening on "+addr, func() bool {
			c, err := net.Dial("tcp", addr)
			if err == nil {
				_ = c.Close()
			}
			return err == nil
		})
	}
	u, err := user.Lookup(sshdLogin)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		t.Fatal(err)
	}
	return uid, key, keys
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// login connects to the real sshd with dial and logs in. The key exchange
// is a cheap one: most of the time of TestEndConnectionsWithSSHD goes into
// sshd's work for each login.
func login(dial dialFunc, key ssh.Signer) (*ssh.Client, error) {
	nc, err := dial(context.Background(), "tcp", "127.0.0.1:22")
	if err != nil {
		return nil, err
	}
	c, chans, reqs, err := ssh.NewClientConn(nc, "127.0.0.1:22", &ssh.ClientConfig{User: sshdLogin,
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeECDHP256}},
		Auth:   []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()}) // #nosec G106 -- the test's own sshd.
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// fromPort connects from the port, which may be another connection's as
// long as that one has other addresses. The kernel doesn't allow that
// for a port taken with bind, so it is given as the range to pick from.
func fromPort(port int) dialFunc {
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_LOCAL_PORT_RANGE, port<<16|port)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	return d.DialContext
}

// heldConn is a connection to the real sshd, with a session running cat
// unless it is idle, as with ssh -N.
type heldConn struct {
	*ssh.Client
	in  io.Writer
	out io.Reader
}

func hold(t *testing.T, dial dialFunc, key ssh.Signer, idle bool) heldConn {
	t.Helper()
	c, err := login(dial, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	h := heldConn{Client: c}
	if idle {
		return h
	}
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	h.in, _ = s.StdinPipe()
	h.out, _ = s.StdoutPipe()
	if err := s.Start("cat"); err != nil {
		t.Fatal(err)
	}
	if err := h.ping(); err != nil {
		t.Fatal(err)
	}
	return h
}

// ping checks that sshd answers on the connection and its cat runs.
func (h heldConn) ping() error {
	if _, _, err := h.SendRequest("keepalive@openssh.com", true, nil); err != nil || h.in == nil {
		return err
	}
	if _, err := io.WriteString(h.in, "ok\n"); err != nil {
		return err
	}
	_, err := io.ReadFull(h.out, make([]byte, 3))
	return err
}

// outlives counts the connections that are still open 10 seconds on.
func outlives(cs []*ssh.Client) int {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ended := make(chan struct{}, len(cs))
	for _, c := range cs {
		go func() { _ = c.Wait(); ended <- struct{}{} }()
	}
	for left := len(cs); left > 0; left-- {
		select {
		case <-ended:
		case <-ctx.Done():
			return left
		}
	}
	return 0
}

// command runs a command on a session of its own.
func command(c *ssh.Client) error {
	s, err := c.NewSession()
	if err != nil {
		return err
	}
	out, err := s.Output("echo ok")
	if err == nil && string(out) != "ok\n" {
		err = fmt.Errorf("the command printed %q", out)
	}
	return err
}

// TestEndConnectionsWithSSHD ends an account's direct connections to a
// real sshd, whose processes show what the container's capabilities
// allow: the gateway's connections stay, with their commands that are
// just starting, and no direct connection does, one made through a
// forward of the gateway's, from the port of one of the gateway's at ::1,
// or still logging in included.
func TestEndConnectionsWithSSHD(t *testing.T) { //nolint:paralleltest // one sshd, one account
	if os.Getenv(realSSHD) == "" {
		t.Skip("run in a container of its own, by the e2e suite")
	}
	// With one host key, sshd has less to do for each login.
	uid, key, keys := startRealSSHD(t, "-o", "MaxStartups=500", "-o", "HostKey=/etc/ssh/ssh_host_ed25519_key")
	g := newGatewayConns(HostSystem{}, clock.New(), slog.New(slog.NewTextHandler(t.Output(), nil)))
	end := func() {
		if r := g.revoke(sshdLogin, uid).finish(); r.unsure > 0 {
			t.Errorf("couldn't tell what %d processes are", r.unsure)
		}
	}
	direct := dialFunc((&net.Dialer{}).DialContext)

	// A direct connection from ::1, and then one of the gateway's from
	// the same port of 127.0.0.1.
	v6 := hold(t, func(ctx context.Context, _, _ string) (net.Conn, error) { return direct(ctx, "tcp6", "[::1]:22") }, key, false)
	port := v6.LocalAddr().(*net.TCPAddr).Port
	g.connect = fromPort(port)
	samePort := hold(t, g.dial, key, false)
	g.connect = nil
	if got := samePort.LocalAddr().(*net.TCPAddr).Port; got != port {
		t.Fatalf("connected from the port %d, want %d", got, port)
	}

	session, idle := hold(t, g.dial, key, false), hold(t, g.dial, key, true)
	alive := func(when string) {
		t.Helper()
		if err := session.ping(); err != nil {
			t.Errorf("the gateway's session ended %s: %v", when, err)
		}
		if err := samePort.ping(); err != nil {
			t.Errorf("the gateway's session from a direct one's port ended %s: %v", when, err)
		}
		if err := idle.ping(); err != nil {
			t.Errorf("the gateway's idle connection ended %s: %v", when, err)
		}
	}
	forwarded := func(_ context.Context, network, addr string) (net.Conn, error) { return idle.Dial(network, addr) }
	directs := []*ssh.Client{v6.Client, hold(t, direct, key, false).Client, hold(t, direct, key, true).Client,
		hold(t, forwarded, key, false).Client}
	end()
	if n := outlives(directs); n > 0 {
		t.Errorf("%d of %d direct connections weren't ended", n, len(directs))
	}
	alive("with the direct ones")

	// Short commands of the gateway's, on connections of their own and on
	// one they share, while direct connections are ended without a pause.
	stop, scans := make(chan struct{}), 0
	var scanning sync.WaitGroup
	scanning.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				end()
				scans++
			}
		}
	})
	const commands = 90
	died := 0
	for i := range commands {
		c, err := idle.Client, error(nil)
		if i%3 == 0 {
			if c, err = login(g.dial, key); err == nil {
				defer func() { _ = c.Close() }()
			}
		}
		if err == nil {
			err = command(c)
		}
		if err != nil {
			died++
			t.Logf("command %d: %v", i, err)
		}
	}
	close(stop)
	scanning.Wait()
	t.Logf("%d of the gateway's %d commands died in %d scans", died, commands, scans)
	if died > 0 {
		t.Errorf("%d of the gateway's %d commands died", died, commands)
	}
	alive("while commands ran")

	// Direct connections that log in together as their key goes, round
	// after round: some lose their monitor just as it forks.
	logins := 1000
	if s := os.Getenv(realSSHDLogins); s != "" {
		var err error
		if logins, err = strconv.Atoi(s); err != nil {
			t.Fatalf("%s: %v", realSSHDLogins, err)
		}
		if logins < 1 {
			t.Fatalf("%s is %d, want at least 1", realSSHDLogins, logins)
		}
	}
	allowed, err := os.ReadFile(keys)
	if err != nil {
		t.Fatal(err)
	}
	setKeys := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(keys, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	started, n, rounds, survived, left, orphans := time.Now(), 0, 0, 0, 0, 0
	for ; n < logins; rounds++ {
		setKeys(allowed)
		const together = 12
		clients := make(chan *ssh.Client, together)
		tried := make(chan struct{}, together)
		var loggingIn sync.WaitGroup
		for range together {
			loggingIn.Go(func() {
				if c, err := login(direct, key); err == nil {
					clients <- c
				}
				tried <- struct{}{}
			})
		}
		// The key goes at a point that differs each round, up to 4 ms
		// after a login.
		for range rounds%together + 1 {
			<-tried
		}
		for at := time.Now(); time.Since(at) < time.Duration(rounds%9)*500*time.Microsecond; {
			runtime.Gosched()
		}
		setKeys(nil)
		r := g.revoke(sshdLogin, uid).finish()
		left += r.left
		orphans += r.unsure
		loggingIn.Wait()
		close(clients)
		var in []*ssh.Client
		for c := range clients {
			in = append(in, c)
		}
		n += len(in)
		survived += outlives(in)
		for _, c := range in {
			_ = c.Close()
		}
	}
	setKeys(allowed)
	t.Logf("%d of %d logins outlived their key in %d rounds, %d processes were still there; %d had lost their monitor; took %s",
		survived, n, rounds, left, orphans, time.Since(started))
	if survived > 0 || left > 0 {
		t.Errorf("%d of %d logins outlived their key, %d processes were still there", survived, n, left)
	}
	alive("while logins were ended")

	// Direct connections that log in as their key goes.
	var mu sync.Mutex
	var in []*ssh.Client
	gone := make(chan struct{})
	var loggingIn sync.WaitGroup
	for range 8 {
		loggingIn.Go(func() {
			for {
				select {
				case <-gone:
					return
				default:
				}
				if c, err := login(direct, key); err == nil {
					mu.Lock()
					in = append(in, c)
					mu.Unlock()
				}
			}
		})
	}
	eventually(t, "logins", func() bool { mu.Lock(); defer mu.Unlock(); return len(in) >= 8 })
	if err := os.WriteFile(keys, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A login may lose its monitor as it gets a process of the account's,
	// which then can't be told from any other.
	g.revoke(sshdLogin, uid).finish()
	close(gone)
	loggingIn.Wait()
	n = outlives(in)
	t.Logf("%d of %d direct logins outlived the key", n, len(in))
	if n > 0 {
		t.Errorf("%d direct logins outlived the key", n)
	}
	alive("with the key")

	// One whose user stopped its process, which then takes no SIGTERM.
	setKeys(allowed)
	frozen := hold(t, direct, key, false)
	frozenPids := 0
	for _, p := range sshdProcesses(g.sys) {
		if p.uid == uid && !g.serves(g.chain(p)) && syscall.Kill(p.pid, syscall.SIGSTOP) == nil {
			frozenPids++
		}
	}
	if frozenPids == 0 {
		t.Fatal("found no process to stop")
	}
	setKeys(nil)
	end()
	if outlives([]*ssh.Client{frozen.Client}) > 0 {
		t.Error("a connection whose process was stopped wasn't ended")
	}
	alive("with a stopped one")

	endWithStuckRecorder(t, g, uid, key, alive)
}

// stuckSocket has TestStuckRecorderProcess be a recorder at that socket.
const stuckSocket = "TIDEPOOL_TEST_STUCK_SOCKET"

// TestStuckRecorderProcess is the process endWithStuckRecorder starts as
// the account: a recorder that sends and never reads.
func TestStuckRecorderProcess(t *testing.T) { //nolint:paralleltest // a process of its own
	socket := os.Getenv(stuckSocket)
	if socket == "" {
		t.Skip("started by TestEndConnectionsWithSSHD")
	}
	closed := stuckRecorder(t, socket)
	fmt.Println("stuck")
	<-closed
}

// endWithStuckRecorder takes a key away while a process of the account's
// has the agent's answers to it stuck, and then has an agent killed as it
// does so, which the next one finishes.
func endWithStuckRecorder(t *testing.T, g *gatewayConns, uid int, key ssh.Signer, alive func(string)) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	state, socket := t.TempDir(), "/run/tidepool-test/s.sock"
	agent := func(sys System) *directSessions {
		return newDirectSessions(sys, state, exe, socket, clock.New(), slog.New(slog.NewTextHandler(t.Output(), nil)), Backoff{})
	}
	d := agent(HostSystem{})
	d.gateway = g
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan struct{})
	go func() { d.run(ctx); close(stopped) }()
	eventually(t, "the socket", func() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.srv != nil })
	k := string(ssh.MarshalAuthorizedKey(key.PublicKey()))
	_ = d.apply(plan(sshdLogin, uid, gen.AgentBootstrapRecordingOff, false, false, k), "vm-1")
	conn := hold(t, dialFunc((&net.Dialer{}).DialContext), key, true)

	cmd := exec.Command(exe, "-test.run", "^TestStuckRecorderProcess$") // #nosec G204 -- this test.
	cmd.Env = []string{stuckSocket + "=" + socket}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid)}} // #nosec G115 -- the account's.
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if _, err := io.ReadFull(out, make([]byte, len("stuck\n"))); err != nil {
		t.Fatalf("the recorder didn't get stuck: %v", err)
	}

	start := time.Now()
	applied := make(chan struct{})
	go func() {
		_ = d.apply(plan(sshdLogin, uid, gen.AgentBootstrapRecordingOff, false, false), "vm-1")
		close(applied)
	}()
	waitFor(t, applied)
	t.Logf("the plan was applied in %s", time.Since(start))
	if outlives([]*ssh.Client{conn.Client}) > 0 {
		t.Error("the revoked connection outlived its key")
	}
	t.Logf("and the connection ended after %s", time.Since(start))
	alive("with a stuck recorder")
	d.ending.Wait()
	cancel()
	waitFor(t, stopped)

	_ = d.apply(plan(sshdLogin, uid, gen.AgentBootstrapRecordingOff, false, false, k), "vm-1")
	conn = hold(t, dialFunc((&net.Dialer{}).DialContext), key, true)
	killed := make(chan struct{})
	go func() {
		defer close(killed)
		_ = agent(killedSystem{}).apply(plan(sshdLogin, uid, gen.AgentBootstrapRecordingOff, false, false), "vm-1")
	}()
	waitFor(t, killed)
	if err := conn.ping(); err != nil {
		t.Fatalf("the connection ended with the agent: %v", err)
	}
	// The gateway's connections end with the agent that made them.
	d = agent(HostSystem{})
	d.finishRevoking()
	d.ending.Wait()
	if outlives([]*ssh.Client{conn.Client}) > 0 {
		t.Error("a revocation cut short wasn't finished by the next agent")
	}
}

// TestSinceBoot: a process's start time and sinceBoot are on one clock.
func TestSinceBoot(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	me := procID{pid: os.Getpid(), start: f[19]}
	now := sinceBoot()
	if now <= 0 || me.startedAfter(now) || !me.startedAfter(now-time.Hour) {
		t.Errorf("started at %s ticks, now %s", me.start, now)
	}
}
