package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// fakeSSHD is a machine whose /proc shows an sshd, its connections and
// their processes.
type fakeSSHD struct {
	*agenttest.Machine
	t    *testing.T
	logs *syncLog
	g    *gatewayConns
	clk  *clock.Fake

	mu       sync.Mutex
	rows     []string
	pid      int
	listener int
}

// syncLog is a log's text.
type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *syncLog) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

const (
	fakeUID   = 1000
	fakeLogin = "alice"
	// listenInode is the listener's listening socket.
	listenInode = 9
)

func newFakeSSHD(t *testing.T) *fakeSSHD {
	t.Helper()
	f := &fakeSSHD{Machine: agenttest.New(t), t: t, logs: &syncLog{}, clk: clock.NewFake(time.Unix(1700000000, 0)), pid: 1000}
	f.g = newGatewayConns(HostSystem{Root: f.Root, Kill: f.Kill}, f.clk, slog.New(slog.NewTextHandler(f.logs, nil)))
	// A monitor ends once its user's process has.
	f.OnKill = func(pid int, _ syscall.Signal) {
		p, _ := readSSHD(f.g.sys, pid)
		if up, ok := readSSHD(f.g.sys, p.ppid); ok && up.uid == 0 && p.ppid != f.listener {
			f.Exit(p.ppid)
		}
		f.Exit(pid)
	}
	f.socket("00000000:0016", "00000000:0000", tcpListen, listenInode)
	f.listener = f.process("sshd", 1, 0, "sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups", listenInode)
	return f
}

// socket adds a row to /proc/net/tcp.
func (f *fakeSSHD) socket(local, remote, state string, inode int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows = append(f.rows, fmt.Sprintf("   0: %s %s %s 00000000:00000000 00:00000000 00000000     0        0 %d 1", local, remote, state, inode))
	f.table()
}

func (f *fakeSSHD) table() {
	f.Write("/proc/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   1: short\n"+
		strings.Join(f.rows, "\n")+"\n")
}

// process adds a process holding the sockets. Sockets of -1 can't be
// read, as without CAP_SYS_PTRACE.
func (f *fakeSSHD) process(name string, ppid, uid int, title string, sockets ...int) int {
	f.t.Helper()
	f.mu.Lock()
	f.pid++
	pid := f.pid
	f.mu.Unlock()
	f.put(pid, name, ppid, uid, fmt.Sprint(5000+pid), title, sockets...)
	return pid
}

func (f *fakeSSHD) put(pid int, name string, ppid, uid int, start, title string, sockets ...int) {
	f.t.Helper()
	dir := fmt.Sprintf("/proc/%d", pid)
	f.RemoveAll(dir)
	f.Write(dir+"/status", fmt.Sprintf("Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n", name, uid, uid, uid, uid))
	f.Write(dir+"/cmdline", title+"      \x00")
	if err := os.MkdirAll(f.Path(dir+"/fd"), 0o755); err != nil {
		f.t.Fatal(err)
	}
	_ = os.Symlink("/dev/null", f.Path(dir+"/fd/0"))
	for i, s := range sockets {
		fd := f.Path(fmt.Sprintf("%s/fd/%d", dir, i+3))
		if s < 0 {
			f.Write(fmt.Sprintf("%s/fd/%d", dir, i+3), "")
			continue
		}
		_ = os.Symlink(fmt.Sprintf("socket:[%d]", s), fd)
	}
	f.Write(dir+"/stat", fmt.Sprintf("%d (%s) S %d 1 1 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 %s 1 1\n", pid, name, ppid, start))
}

// loopback is a loopback address of /proc/net/tcp.
func loopback(port int) string { return fmt.Sprintf("0100007F:%04X", port) }

// accept adds a connection from peer (an address of /proc/net/tcp) that
// sshd serves, up to its monitor, whose pid it returns.
func (f *fakeSSHD) accept(peer string) int {
	f.t.Helper()
	inode := f.pid + 100000
	f.socket("0100007F:0016", peer, tcpEstablished, inode)
	return f.process("sshd-session", f.listener, 0, "sshd-session: [accepted]", inode)
}

// logIn turns a monitor into one whose user logged in, whose sockets
// can't be read, and returns the pid of the user's process.
func (f *fakeSSHD) logIn(monitor int) int {
	f.t.Helper()
	f.put(monitor, "sshd-session", f.listener, 0, fmt.Sprint(5000+monitor), "sshd-session: "+fakeLogin+" [priv]", -1)
	return f.process("sshd-session", monitor, fakeUID, "sshd-session: "+fakeLogin+"@notty", -1)
}

// tcpConn is a TCP connection's end with the ports a test says.
type tcpConn struct {
	net.Conn
	local, remote int
}

func (c tcpConn) LocalAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.local} }
func (c tcpConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.remote}
}

// dialFrom makes a connection of the gateway's to sshd from the port
// local, and returns it and sshd's end.
func (f *fakeSSHD) dialFrom(local int) (*gatewayConn, net.Conn) {
	f.t.Helper()
	a, b := net.Pipe()
	f.g.connect = func(context.Context, string, string) (net.Conn, error) {
		return tcpConn{Conn: a, local: local, remote: sshdPort}, nil
	}
	c, err := f.g.dial(f.t.Context(), "tcp", "127.0.0.1:22")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = c.Close(); _ = b.Close() })
	return c.(*gatewayConn), b
}

// gateway makes a connection of the gateway's whose user logged in, and
// returns its monitor and the user's process.
func (f *fakeSSHD) gateway(local int) (monitor, user int, c *gatewayConn) {
	f.t.Helper()
	monitor = f.accept(loopback(local))
	c, _ = f.dialFrom(local)
	waitFor(f.t, c.ready)
	return monitor, f.logIn(monitor), c
}

// waiting waits until the search waits for its next look.
func (f *fakeSSHD) waiting() {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.t.Context(), 10*time.Second)
	defer cancel()
	if err := f.clk.BlockUntil(ctx, 1); err != nil {
		f.t.Fatal(err)
	}
}

func waitFor(t *testing.T, c <-chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out")
	}
}

// revoke ends the direct connections, whose processes go at once.
func (f *fakeSSHD) revoke() endedConnections {
	return f.g.revoke(fakeLogin, fakeUID).finish()
}

// ends checks which processes a revocation ends.
func (f *fakeSSHD) ends(unsure int, want ...int) {
	f.t.Helper()
	before := len(f.Ran())
	r := f.revoke()
	var wanted []string
	for _, pid := range want {
		wanted = append(wanted, fmt.Sprintf("kill terminated %d", pid))
	}
	got := f.Ran()[before:]
	slices.Sort(got)
	slices.Sort(wanted)
	if !slices.Equal(got, wanted) || r.ended != len(want) || r.unsure != unsure {
		f.t.Errorf("sent %q, want %q; %+v, want %d unsure", got, wanted, r, unsure)
	}
}

func TestEndConnections(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	monitor, user, _ := f.gateway(40000)
	// A command that is just starting, and one whose child forked again.
	child := f.process("sshd-session", user, fakeUID, "sshd-session: alice@notty")
	f.process("sshd-session", child, fakeUID, "sshd-session: alice@notty")
	// The monitor's own child, on its way to be the user's.
	f.process("sshd-session", monitor, 0, "sshd-session: alice [priv]")

	outside := f.logIn(f.accept("0B007BCB:C350"))
	forked := f.process("sshd-session", outside, fakeUID, "sshd-session: alice@notty")
	// From the server itself, as through a forward, from a port that
	// isn't the agent's.
	inside := f.logIn(f.accept(loopback(40001)))
	// Logging in, without a process of the user's yet.
	early := f.accept("0B007BCB:C351")
	f.put(early, "sshd-session", f.listener, 0, "1", "sshd-session: alice [priv]", -1)
	postauth := f.accept("0B007BCB:C352")
	f.put(postauth, "sshd-session", f.listener, 0, "1", "sshd-session: alice [postauth]", -1)

	// Not the account's, or not sshd's.
	other := f.accept("0B007BCB:C353")
	f.put(other, "sshd-session", f.listener, 0, "1", "sshd-session: alicex [priv]", -1)
	f.process("sshd-session", other, 1001, "sshd-session: alicex@notty", -1)
	f.accept("0B007BCB:C354")
	f.process("bash", user, fakeUID, "-bash")
	dead := f.process("sshd", f.listener, fakeUID, "")
	f.Write(fmt.Sprintf("/proc/%d/stat", dead), strings.Replace(f.Read(fmt.Sprintf("/proc/%d/stat", dead)), " S ", " Z ", 1))
	f.Write("/proc/self/stat", "x")

	f.ends(0, outside, forked, inside, early, postauth)
	f.ends(0)
	if f.logs.String() != "" {
		t.Errorf("logged %s", f.logs)
	}
	// Nothing is ended for root, whose processes include the listener.
	if r := f.g.revoke("root", 0).finish(); r != (endedConnections{}) {
		t.Errorf("for root: %+v", r)
	}
	f.RemoveAll("/proc")
	f.ends(0)
}

// titled adds a connection that isn't the gateway's, whose monitor is
// named for the account and has no process of the account's yet.
func (f *fakeSSHD) titled(peer string) int {
	f.t.Helper()
	pid := f.accept(peer)
	f.put(pid, "sshd-session", f.listener, 0, "1", "sshd-session: alice [priv]", -1)
	return pid
}

// finishing runs the rest of a revocation.
func finishing(v *revocation) <-chan endedConnections {
	done := make(chan endedConnections, 1)
	go func() { done <- v.finish() }()
	return done
}

func (f *fakeSSHD) finished(done <-chan endedConnections, want endedConnections) {
	f.t.Helper()
	select {
	case r := <-done:
		if r != want {
			f.t.Errorf("got %+v, want %+v", r, want)
		}
	case <-time.After(10 * time.Second):
		f.t.Fatal("timed out")
	}
}

// TestEndConnectionsLongFiles: a command line and a status longer than
// what is read of them tell as much as whole ones, and what only a whole
// one would show makes no process a monitor.
func TestEndConnectionsLongFiles(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.g.sys = limitedSystem{HostSystem: HostSystem{Root: f.Root, Kill: f.Kill}, t: t, read: map[string]int{}}
	pad := strings.Repeat(" ", 2*maxProcRead)
	title := func(pid int, s string) { f.Write(fmt.Sprintf("/proc/%d/cmdline", pid), s) }
	monitor := f.titled("0B007BCB:C350")
	title(monitor, "sshd-session: alice [priv]"+pad)
	other := f.titled("0B007BCB:C351")
	title(other, "sshd-session: bob"+pad+"sshd-session: alice [priv]")
	user := f.logIn(f.accept("0B007BCB:C352"))
	status := fmt.Sprintf("/proc/%d/status", user)
	f.Write(status, f.Read(status)+"Groups:\t"+strings.Repeat("4294967294 ", maxProcRead)+"\n")
	f.ends(0, monitor, user)
}

// untitledSystem is a machine whose processes' command lines can't be
// read.
type untitledSystem struct{ System }

func (s untitledSystem) ReadFileMax(p string, limit int64) ([]byte, error) {
	if strings.HasSuffix(p, "/cmdline") {
		return nil, os.ErrInvalid
	}
	return s.System.ReadFileMax(p, limit)
}

// TestEndConnectionsUntitled: a process whose command line can't be read
// is ended like the others, the user's and a monitor that may be the
// account's; only the gateway's and sshd's listener stay.
func TestEndConnectionsUntitled(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	_, _, _ = f.gateway(40000)
	f.g.sys = untitledSystem{f.g.sys}
	user := f.logIn(f.accept("0B007BCB:C350"))
	monitor := f.titled("0B007BCB:C351")
	done := make(chan struct{})
	go func() { defer close(done); f.ends(0, user, monitor) }()
	for range untitledTries {
		f.waiting()
		if ran := strings.Join(f.Ran(), "\n"); !strings.Contains(ran, fmt.Sprintf("terminated %d", user)) || strings.Contains(ran, fmt.Sprintf("terminated %d", monitor)) {
			t.Errorf("ran %q before the wait is over", ran)
		}
		f.clk.Advance(untitledWait)
	}
	waitFor(t, done)
}

// TestEndConnectionsTitledLater: a process of root's that has no title
// for a moment, as one that is running a new program, is judged by the
// one it gets: only the account's is ended.
func TestEndConnectionsTitledLater(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	titles := map[int]string{}
	for i, title := range []string{"sshd-session: alice [priv]", "sshd-session: bob [priv]", "/usr/lib/openssh/sshd-session\x00-R"} {
		pid := f.accept(fmt.Sprintf("0B007BCB:C35%d", i))
		f.Write(fmt.Sprintf("/proc/%d/cmdline", pid), "")
		titles[pid] = title
	}
	child := f.accept("0B007BCB:C359")
	f.Write(fmt.Sprintf("/proc/%d/cmdline", child), "")
	done := make(chan *revocation, 1)
	go func() { done <- f.g.revoke(fakeLogin, fakeUID) }()
	f.waiting()
	// The child a monitor of another user's forked.
	f.Write(fmt.Sprintf("/proc/%d/status", child), "Name:\tsshd-session\nUid:\t1001\t1001\t1001\t1001\n")
	want := ""
	for pid, title := range titles {
		f.Write(fmt.Sprintf("/proc/%d/cmdline", pid), title+"\x00")
		if strings.Contains(title, "alice") {
			want = fmt.Sprintf("kill terminated %d", pid)
		}
	}
	f.clk.Advance(untitledWait)
	v := <-done
	if ran := f.Ran(); len(ran) != 1 || ran[0] != want {
		t.Errorf("ran %q, want %q", ran, want)
	}
	// One that names the account only later read the keys as they are now.
	for pid := range titles {
		f.Write(fmt.Sprintf("/proc/%d/cmdline", pid), "sshd-session: alice [priv]\x00")
	}
	if r := v.finish(); r.ended != 1 {
		t.Errorf("ended %+v", r)
	}
}

// TestEndConnectionsBeforeLeftLater: a process that a monitor from before
// the moment left is ended however late it started, when it shows after
// the first listing. Those of later connections stay, with and without
// their monitors.
func TestEndConnectionsBeforeLeftLater(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	put := func(ppid, uid int, start, title string) int {
		pid := f.process("sshd-session", ppid, uid, "sshd-session: "+title, -1)
		f.put(pid, "sshd-session", ppid, uid, start, "sshd-session: "+title, -1)
		return pid
	}
	old := put(f.listener, 0, "6000", "alice [priv]")
	alone := put(1, fakeUID, "9000", "alice@notty")
	monitor := put(f.listener, 0, "9000", "alice [priv]")
	user := put(monitor, fakeUID, "9001", "alice@notty")
	v := f.g.revokeBefore(fakeLogin, fakeUID, 70*time.Second)
	// The new connection's monitor goes, and the old one's child shows.
	f.Exit(monitor)
	f.put(user, "sshd-session", 1, fakeUID, "9001", "sshd-session: alice@notty", -1)
	left := put(1, fakeUID, "9002", "alice@notty")
	done := finishing(v)
	f.waiting()
	f.clk.Advance(endMin)
	f.finished(done, endedConnections{ended: 2, unsure: 1})
	want := []string{fmt.Sprintf("kill terminated %d", old), fmt.Sprintf("kill terminated %d", left)}
	if ran := f.Ran(); !slices.Equal(ran, want) {
		t.Errorf("ran %q, want %q; %d and %d stay", ran, want, alone, user)
	}
}

// changingSystem has a process become the user's between two reads: it
// has the user's uid from the after-th read of one of its files on, and
// the user's title from then on too, or gap reads later.
type changingSystem struct {
	System
	pid        string
	after, gap int
	uid        func()
	title      func()
	reads      *int
}

func (s changingSystem) ReadFileMax(p string, limit int64) ([]byte, error) {
	if strings.HasPrefix(p, procDir+"/"+s.pid+"/") {
		if *s.reads == s.after {
			s.uid()
		}
		if *s.reads == s.after+s.gap {
			s.title()
		}
		*s.reads++
	}
	return s.System.ReadFileMax(p, limit)
}

// TestEndConnectionsChangingUID: the child a monitor forks is seen for
// what it is at whatever point it takes the user's uid and title while
// its files are read.
func TestEndConnectionsChangingUID(t *testing.T) {
	t.Parallel()
	for i := range 10 {
		after, gap := i/2, i%2
		f := newFakeSSHD(t)
		monitor := f.accept("0B007BCB:C350")
		f.put(monitor, "sshd-session", f.listener, 0, "1", "sshd-session: [accepted]", -1)
		child := f.process("sshd-session", 1, 0, "sshd-session: alice [priv]", -1)
		dir := fmt.Sprintf("/proc/%d", child)
		f.g.sys = changingSystem{System: f.g.sys, pid: fmt.Sprint(child), after: after, gap: gap, reads: new(int),
			uid: func() {
				f.Write(dir+"/status", fmt.Sprintf("Name:\tsshd-session\nUid:\t%d\t%d\t%d\t%d\n", fakeUID, fakeUID, fakeUID, fakeUID))
			},
			title: func() { f.Write(dir+"/cmdline", "sshd-session: alice@notty\x00") }}
		v := f.g.revoke(fakeLogin, fakeUID)
		if v.r.ended != 1 {
			t.Errorf("changing at read %d and %d: the first listing ended %+v", after, after+gap, v.r)
		}
	}
}

// TestEndConnectionsWhileForking: a monitor that gets the signal while it
// forks the user's process stays for a while, and the child shows only
// later, when the monitor is gone. The child is ended too, whether it
// runs as the account yet or not, and nothing is signalled twice.
func TestEndConnectionsWhileForking(t *testing.T) {
	t.Parallel()
	for name, uid := range map[string]int{"root's": 0, "the account's": fakeUID} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFakeSSHD(t)
			f.OnKill = nil
			_, _, _ = f.gateway(40000)
			monitor := f.titled("0B007BCB:C350")
			done := finishing(f.g.revoke(fakeLogin, fakeUID))
			f.waiting()
			f.clk.Advance(endMin)
			f.waiting()
			// The fork is done, and the monitor ends.
			child := f.process("sshd-session", 1, uid, "sshd-session: alice [priv]", -1)
			f.Exit(monitor)
			f.clk.Advance(endMax)
			f.waiting()
			// A login since, with a key that is still allowed, stays.
			f.logIn(f.accept("0B007BCB:C351"))
			f.titled("0B007BCB:C352")
			f.Exit(child)
			f.clk.Advance(endMax)
			want := endedConnections{ended: 2, unsure: 1}
			f.finished(done, want)
			sent := []string{fmt.Sprintf("kill terminated %d", monitor), fmt.Sprintf("kill terminated %d", child)}
			if got := f.Ran(); !slices.Equal(got, sent) {
				t.Errorf("sent %q, want %q", got, sent)
			}
		})
	}
}

// TestEndConnectionsUnderSSHD: where sshd is pid 1, as in a container, it
// gets the child a monitor left, which is ended all the same.
func TestEndConnectionsUnderSSHD(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.OnKill = nil
	f.Exit(f.listener)
	f.listener = 1
	f.put(1, "sshd", 0, 0, "1", "sshd: /usr/sbin/sshd -D [listener]", listenInode)
	f.gateway(40000)
	monitor := f.titled("0B007BCB:C350")
	done := finishing(f.g.revoke(fakeLogin, fakeUID))
	f.waiting()
	child := f.process("sshd-session", 1, fakeUID, "sshd-session: alice", -1)
	f.Exit(monitor)
	f.logIn(f.accept("0B007BCB:C351"))
	f.clk.Advance(endMin)
	f.waiting()
	f.Exit(child)
	f.clk.Advance(endMax)
	f.finished(done, endedConnections{ended: 2, unsure: 1})
}

// TestEndConnectionsForkedInTime: a child whose monitor is still there is
// ended as part of its connection.
func TestEndConnectionsForkedInTime(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.OnKill = nil
	monitor := f.titled("0B007BCB:C350")
	done := finishing(f.g.revoke(fakeLogin, fakeUID))
	f.waiting()
	child := f.process("sshd-session", monitor, fakeUID, "sshd-session: alice", -1)
	f.clk.Advance(endMin)
	f.waiting()
	f.Exit(child)
	f.Exit(monitor)
	f.clk.Advance(endMax)
	f.finished(done, endedConnections{ended: 2})
}

// TestEndConnectionsLimit: a revocation gives up on a process that
// doesn't end after endFor, and says how many are left.
func TestEndConnectionsLimit(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.OnKill = nil
	f.titled("0B007BCB:C350")
	done := finishing(f.g.revoke(fakeLogin, fakeUID))
	f.waiting()
	f.clk.Advance(endFor)
	f.finished(done, endedConnections{ended: 1, left: 1})

	f.Fail("kill", errors.New("no such process"), "")
	if r := f.revoke(); r != (endedConnections{}) {
		t.Errorf("ended %+v with kill failing", r)
	}
}

// TestEndConnectionsReusedPID: a process that got the pid of one of the
// gateway's monitors isn't taken for it, nor one that got the pid of a
// direct connection's process for that.
func TestEndConnectionsReusedPID(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	monitor, user, _ := f.gateway(40000)
	f.Exit(user)
	f.put(monitor, "sshd-session", f.listener, 0, "99999", "sshd-session: alice [priv]", -1)
	direct := f.process("sshd-session", monitor, fakeUID, "sshd-session: alice", -1)
	f.ends(0, direct)

	pid := f.logIn(f.accept("0B007BCB:C350"))
	f.Exit(monitor)
	f.g.sys = reusingSystem{System: f.g.sys, reuse: func() { f.put(pid, "sshd-session", f.listener, fakeUID, "99999", "") }}
	f.ends(0)
}

// reusingSystem gives a pid to another process just before each signal.
type reusingSystem struct {
	System
	reuse func()
}

func (s reusingSystem) SignalIf(pid int, sig syscall.Signal, ok func() bool) error {
	s.reuse()
	return s.System.SignalIf(pid, sig, ok)
}

// TestGatewayConnHoldsBytes: what the gateway sends waits until the
// monitor is found, past the moments when only the listener holds the
// connection, and when a child the monitor forked is listed before it.
func TestGatewayConnHoldsBytes(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	const local, inode = 40000, 77
	// Waiting for sshd to accept it, for longer than the bytes would wait
	// afterwards.
	f.socket("0100007F:0016", loopback(local), tcpEstablished, 0)
	c, sshd := f.dialFrom(local)
	wrote := make(chan error, 1)
	go func() { _, err := c.Write([]byte("SSH")); wrote <- err }()
	step := func(d time.Duration) {
		t.Helper()
		f.waiting()
		f.clk.Advance(d)
	}
	step(2 * searchFor)
	step(2 * searchFor)
	f.waiting()
	if f.g.findUnknown() != 0 {
		t.Error("a connection that can't be logged in yet counts as unknown")
	}
	// Accepted: the listener holds it, then forks.
	f.mu.Lock()
	f.rows = f.rows[:1]
	f.mu.Unlock()
	f.socket("0100007F:0016", loopback(local), tcpEstablished, inode)
	f.put(f.listener, "sshd", 1, 0, "1", "sshd: [listener]", listenInode, inode)
	step(searchMax)
	f.waiting()
	select {
	case err := <-wrote:
		t.Fatalf("the bytes went before the monitor was found: %v", err)
	default:
	}
	// The monitor's child, named and rooted as it is, has the lower pid.
	f.put(500, "sshd-session", 600, 0, "7", "sshd-session: [net]", inode)
	f.put(600, "sshd-session", f.listener, 0, "5600", "sshd-session: [accepted]", inode)
	step(searchMax)
	b := make([]byte, 3)
	if _, err := sshd.Read(b); err != nil || string(b) != "SSH" {
		t.Fatalf("sshd read %q, %v", b, err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	if !f.g.monitors[procID{pid: 600, start: "5600"}] || len(f.g.monitors) != 1 {
		t.Errorf("monitors %v", f.g.monitors)
	}
	// The monitor is kept while it runs, the connection closed or not,
	// and goes with the next connection.
	_ = c.Close()
	_ = c.Close()
	f.logIn(600)
	f.ends(0)
	f.Exit(600)
	f.gateway(40002)
	if len(f.g.monitors) != 1 {
		t.Errorf("monitors %v", f.g.monitors)
	}
}

// TestGatewayConnUnknown: a monitor that isn't found holds the bytes up
// for holdFor; its connection is ended with the direct ones, and said to
// be unsure, unless the agent can read it by then.
func TestGatewayConnUnknown(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.socket("0100007F:0016", loopback(40000), tcpEstablished, 77)
	monitor := f.process("sshd-session", f.listener, 0, "sshd-session: [accepted]", -1)
	c, _ := f.dialFrom(40000)
	f.waiting()
	f.clk.Advance(holdFor / 2)
	f.waiting()
	select {
	case <-c.ready:
		t.Fatal("let the bytes go early")
	default:
	}
	f.clk.Advance(holdFor)
	waitFor(t, c.ready)
	f.waiting()
	f.clk.Advance(searchFor)
	eventually(t, "the warning", func() bool { return strings.Contains(f.logs.String(), "can't tell which sshd process") })
	user := f.logIn(monitor)
	f.ends(1, user)

	// With CAP_SYS_PTRACE the monitor can be read at any time.
	f.put(monitor, "sshd-session", f.listener, 0, fmt.Sprint(5000+monitor), "sshd-session: alice [priv]", 77)
	f.process("sshd-session", monitor, fakeUID, "sshd-session: alice", 77)
	f.ends(0)
}

// TestGatewayConnWithoutProc: where the sockets can't be read, as on a
// system without /proc, the bytes don't wait.
func TestGatewayConnWithoutProc(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.RemoveAll("/proc")
	c, _ := f.dialFrom(40000)
	waitFor(t, c.ready)
	if !strings.Contains(f.logs.String(), "can't be read") {
		t.Errorf("logged %s", f.logs)
	}
}

// TestGatewayConnClosed: closing a connection ends its search and lets a
// write that waits fail.
func TestGatewayConnClosed(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.socket("0100007F:0016", loopback(40000), tcpSynRecv, 0)
	c, _ := f.dialFrom(40000)
	f.waiting()
	wrote := make(chan error, 1)
	go func() { _, err := c.Write([]byte("SSH")); wrote <- err }()
	_ = c.Close()
	if err := <-wrote; err == nil {
		t.Error("wrote on a closed connection")
	}
	if len(f.g.unknown) != 0 {
		t.Error("a closed connection is kept")
	}
}

// TestGatewayDialOthers: a connection that isn't to sshd is passed on as
// it is.
func TestGatewayDialOthers(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	g := newGatewayConns(HostSystem{Root: t.TempDir()}, clock.New(), slog.New(slog.DiscardHandler))
	c, err := g.dial(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, ok := c.(*net.TCPConn); !ok {
		t.Errorf("got a %T", c)
	}
	if _, err := g.dial(t.Context(), "tcp", "127.0.0.1:1"); err == nil {
		t.Error("dialed a closed port")
	}
}

// TestGatewayConnSamePort: a direct connection from ::1, which can have
// the port of one of the gateway's from 127.0.0.1, isn't taken for it,
// whichever table lists which.
func TestGatewayConnSamePort(t *testing.T) {
	t.Parallel()
	const local = 40000
	v6 := "00000000000000000000000001000000"
	mapped := "0000000000000000FFFF00000100007F"
	row := func(at, from string, inode int) string {
		return fmt.Sprintf("   0: %s:0016 %s:%04X 01 0:0 0:0 0 0 0 %d 1\n", at, from, local, inode)
	}
	for name, tables := range map[string]struct{ tcp, tcp6 string }{
		"v4":           {tcp: row("0100007F", "0100007F", 77), tcp6: row(v6, v6, 88)},
		"mapped first": {tcp6: row(mapped, mapped, 77) + row(v6, v6, 88)},
		"mapped last":  {tcp6: row(v6, v6, 88) + row(mapped, mapped, 77)},
		"other v4":     {tcp: row("0100007F", "0100007F", 77) + row("0100007F", "0200007F", 88)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFakeSSHD(t)
			direct := f.process("sshd-session", f.listener, 0, "sshd-session: [accepted]", 88)
			monitor := f.process("sshd-session", f.listener, 0, "sshd-session: [accepted]", 77)
			f.Write("/proc/net/tcp", tables.tcp)
			f.Write("/proc/net/tcp6", tables.tcp6)
			c, _ := f.dialFrom(local)
			waitFor(t, c.ready)
			f.logIn(monitor)
			f.ends(0, f.logIn(direct))
		})
	}
	// Only the direct one is there: it isn't taken either.
	f := newFakeSSHD(t)
	f.Write("/proc/net/tcp6", row(v6, v6, 88))
	f.process("sshd-session", f.listener, 0, "sshd-session: [accepted]", 88)
	c, _ := f.dialFrom(local)
	f.waiting()
	if err := f.g.find(c); !errors.Is(err, errNoMonitor) {
		t.Errorf("found %v, %v", f.g.monitors, err)
	}
}

// TestGatewayConnClosedMeanwhile: once the connection is closed another
// may have its port, so what was found isn't noted.
func TestGatewayConnClosedMeanwhile(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.socket("0100007F:0016", loopback(40000), tcpSynRecv, 0)
	c, _ := f.dialFrom(40000)
	_ = c.Close()
	f.accept(loopback(40000))
	if err := f.g.find(c); !errors.Is(err, errNoMonitor) || len(f.g.monitors) != 0 {
		t.Errorf("noted %v, %v", f.g.monitors, err)
	}
}

func TestProcAddr(t *testing.T) {
	t.Parallel()
	for want, ip := range map[string]net.IP{"0100007F:0016": net.IPv4(127, 0, 0, 1).To4(),
		"0000000000000000FFFF00000100007F:0016": net.IPv4(127, 0, 0, 1).To16(),
		"00000000000000000000000001000000:0016": net.IPv6loopback} {
		if got := procAddr(ip, 22); got != want {
			t.Errorf("procAddr(%s) = %s, want %s", ip, got, want)
		}
	}
}

func TestReadSSHD(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	sys := HostSystem{Root: m.Root}
	const rest = " 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 42 0\n"
	for stat, uid := range map[string]string{
		"nothing": "Uid:\t0\n", "5 (bash) S 1" + rest: "Uid:\t0\n", "5 (sshd) S 1\n": "Uid:\t0\n",
		"5 (sshd) S x" + rest: "Uid:\t0\n", "5 (sshd) X 1" + rest: "Uid:\t0\n", "5 (sshd) S 1" + rest: "Uid:\tx\n",
	} {
		m.Write("/proc/5/stat", stat)
		m.Write("/proc/5/status", uid)
		if p, ok := readSSHD(sys, 5); ok {
			t.Errorf("%q, %q: read %+v", stat, uid, p)
		}
	}
	m.Write("/proc/5/stat", "5 (sshd) S 1"+rest)
	m.Write("/proc/5/status", "Name:\tsshd\nUid:\t7\t7\t7\t7\n")
	m.Write("/proc/5/cmdline", "sshd: x")
	if p, ok := readSSHD(sys, 5); !ok || p != (sshdProcess{procID: procID{5, "42"}, name: "sshd", ppid: 1, uid: 7}) {
		t.Errorf("read %+v, %v", p, ok)
	}
	if procUID(sys, 6) != -1 {
		t.Error("read a missing status")
	}
	if len(socketsOf(sys, 5)) != 0 {
		t.Error("read missing descriptors")
	}
}

// TestRevocationInBackground: a plan that takes a key away is applied,
// and the next one too, while sshd's processes haven't ended yet.
func TestRevocationInBackground(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.OnKill = nil
	f.Write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n")
	d := newDirectSessions(HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}, t.TempDir(), "", "", f.clk,
		slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{})
	k1, _ := authorizedKey(t)
	k2, _ := authorizedKey(t)
	_ = d.apply(plan(fakeLogin, fakeUID, "", false, false, k1, k2), "vm-1")
	first := f.logIn(f.accept("0B007BCB:C350"))
	_ = d.apply(plan(fakeLogin, fakeUID, "", false, false, k2), "vm-1")
	second := f.logIn(f.accept("0B007BCB:C351"))
	_ = d.apply(plan(fakeLogin, fakeUID, "", false, false), "vm-1")
	if keys := f.Read(AuthorizedKeysDir + "/" + fakeLogin); strings.Contains(keys, "ssh-ed25519") {
		t.Errorf("the keys are still %q", keys)
	}
	var kills []string
	for _, r := range f.Ran() {
		if strings.HasPrefix(r, "kill ") {
			kills = append(kills, r)
		}
	}
	// The first is still there, so the second revocation tells it again.
	want := []string{fmt.Sprintf("kill terminated %d", first), fmt.Sprintf("kill terminated %d", first), fmt.Sprintf("kill terminated %d", second)}
	if !slices.Equal(kills, want) {
		t.Errorf("sent %q, want %q", kills, want)
	}
	if f.logs.String() != "" {
		t.Errorf("logged %s before they ended", f.logs)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := f.clk.BlockUntil(ctx, 2); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(endFor)
	d.ending.Wait()
	if l := f.logs.String(); strings.Count(l, "haven't ended yet") != 2 || strings.Count(l, "ended direct sessions") != 2 {
		t.Errorf("logged %s", l)
	}
}

// TestReplaceWaitsForRevocation: a new binary takes the agent's place
// only once the revocations under way have ended, or endFor has passed,
// and a plan applied meanwhile waits too. The agent goes on when the exec
// fails.
func TestReplaceWaitsForRevocation(t *testing.T) {
	t.Parallel()
	for name, ends := range map[string]bool{"ended": true, "stuck": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFakeSSHD(t)
			f.OnKill = nil
			f.Write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n")
			// The revocation waits on a clock of its own, so that the
			// stuck one is still under way when replace gives up.
			slow := clock.NewFake(f.clk.Now())
			d := newDirectSessions(HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}, t.TempDir(), "", "", f.clk,
				slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{})
			d.gateway.clock = slow
			a := &Agent{direct: d}
			execed := make(chan struct{})
			a.up = &upgrader{exec: func(string, []string, []string) error { close(execed); return errors.New("exec failed") }}
			k, _ := authorizedKey(t)
			_ = d.apply(plan(fakeLogin, fakeUID, "", false, false, k), "vm-1")
			user := f.logIn(f.accept("0B007BCB:C350"))
			_ = d.apply(plan(fakeLogin, fakeUID, "", false, false), "vm-1")
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			replaced := make(chan error, 1)
			go func() { replaced <- a.replace() }()
			f.waiting()
			if err := slow.BlockUntil(ctx, 1); err != nil {
				t.Fatal(err)
			}
			select {
			case <-execed:
				t.Fatal("replaced the process during a revocation")
			default:
			}
			if ends {
				f.Exit(user)
				slow.Advance(endMin)
			} else {
				f.clk.Advance(endFor)
			}
			waitFor(t, execed)
			if err := <-replaced; err == nil {
				t.Error("the exec didn't fail")
			}
			if got := strings.Contains(f.logs.String(), "restarting before"); got == ends {
				t.Errorf("logged %s", f.logs)
			}
			// The next plan is applied once the last revocation is over.
			applied := make(chan struct{})
			go func() { _ = d.apply(plan(fakeLogin, fakeUID, "", false, false, k), "vm-1"); close(applied) }()
			slow.Advance(endFor)
			waitFor(t, applied)
			d.ending.Wait()
		})
	}
}
