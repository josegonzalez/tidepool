package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// Ending an account's direct connections (§7.12): a revocation ends the
// recorders, and also every sshd connection of the account that didn't
// come through the agent's tunnel, so a connection that only forwards
// ports (ssh -N), forwarded channels a recorder left, or a login that is
// just finishing, end too. The gateway's connections reach sshd from the
// agent's own loopback connections, and the gateway ends those itself.
//
// sshd serves each connection with a process of root's, its monitor,
// which holds the connection's socket, and every other process of the
// connection descends from it. So the agent notes the monitor of each
// connection it makes to sshd, and spares what descends from one. It
// looks for the monitor, by the socket it holds, right after connecting
// and passes sshd nothing the gateway sends until it has: once a user
// logs in, Linux lets only a process with CAP_SYS_PTRACE see what the
// monitor holds, which the agent hasn't in a default Docker container,
// and before that sshd waits for the gateway's first bytes.

// procDir is where the agent reads the system's processes.
const procDir = "/proc"

// sshdPort is the port of the server's sshd, gateway.SSHPort, whose
// connections through the agent are the gateway's.
const sshdPort = 22

// sshdNames are the names of the processes that serve sshd's
// connections. From OpenSSH 9.8 on the listener is sshd and the rest
// sshd-session.
var sshdNames = map[string]bool{"sshd": true, "sshd-session": true}

const (
	// holdFor is the most the gateway's bytes wait, once sshd accepted a
	// connection, for its monitor to be found, and searchFor the most the
	// agent looks for it.
	holdFor   = time.Second
	searchFor = 10 * time.Second
	// searchMin and searchMax are the first and the longest wait between
	// two looks, each twice the one before.
	searchMin = time.Millisecond
	searchMax = 50 * time.Millisecond
	// endFor is how long a revocation waits for the processes it ended to
	// be gone, and endMin and endMax the first and the longest wait
	// between two looks, each twice the one before.
	endFor = 5 * time.Second
	endMin = 5 * time.Millisecond
	endMax = 100 * time.Millisecond
	// untitledWait is how long after a process of root's had no title it
	// is looked at again, up to untitledTries times: one that is running a
	// new program has none for a moment.
	untitledWait  = 20 * time.Millisecond
	untitledTries = 5
	// killAfter is when a revocation kills the account's processes that
	// are still there: a stopped one takes no other signal until its
	// user has it go on.
	killAfter = 2 * time.Second
	// maxSSHDDepth is more than the processes between a connection's
	// monitor and any other of its processes.
	maxSSHDDepth = 8
)

// procID names a process for good: a pid is used again, but not with the
// same start time.
type procID struct {
	pid   int
	start string
}

// gatewayConns keeps which of sshd's connections are the gateway's.
type gatewayConns struct {
	sys   System
	clock clock.Clock
	log   *slog.Logger
	// connect makes the connections; a net.Dialer's when nil.
	connect func(ctx context.Context, network, addr string) (net.Conn, error)
	// own starts an sshd for each connection to sshd, past its listener,
	// which they otherwise go to. nil for none.
	own *ownSSHD

	mu sync.Mutex
	// unknown are the open connections whose monitor isn't found.
	unknown map[*gatewayConn]bool
	// monitors are the monitors of the gateway's connections, kept until
	// the process is gone, which is after the connection closed.
	monitors map[procID]bool
}

func newGatewayConns(sys System, c clock.Clock, log *slog.Logger) *gatewayConns {
	return &gatewayConns{sys: sys, clock: c, log: log, unknown: map[*gatewayConn]bool{}, monitors: map[procID]bool{}}
}

// gatewayConn is a connection to sshd for the gateway.
type gatewayConn struct {
	net.Conn
	// local and remote are the connection's addresses, which no other
	// connection has both of while it is open.
	local, remote *net.TCPAddr
	// sockets reads the tables of the network it is in.
	sockets readSockets
	// ready is closed once what the gateway sends may reach sshd.
	ready    chan struct{}
	closed   chan struct{}
	once     sync.Once
	released sync.Once
	g        *gatewayConns
	// own is what made it when it is past sshd's listener, nil otherwise,
	// and monitor its monitor once that is found, under g.mu.
	own     *ownSSHD
	monitor procID
}

// dial connects for a stream of the tunnel. A connection to sshd is the
// gateway's, and its monitor is looked for.
func (g *gatewayConns) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if g.own != nil && addr == sshdAddr {
		if c, err := g.own.dial(ctx); err == nil {
			return g.serve(c, c.sockets, c.monitor, g.own), nil
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	connect := g.connect
	if connect == nil {
		connect = (&net.Dialer{}).DialContext
	}
	nc, err := connect(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return g.serve(nc, readTables(g.sys), procID{}, nil), nil
}

// serve is a connection of the gateway's. That to an sshd it looks for the
// monitor of, unless monitor is that. own is what made it, if that did.
func (g *gatewayConns) serve(nc net.Conn, sockets readSockets, monitor procID, own *ownSSHD) net.Conn {
	if monitor != (procID{}) {
		c := &gatewayConn{Conn: nc, ready: make(chan struct{}), closed: make(chan struct{}), g: g, own: own, monitor: monitor}
		c.release()
		g.mu.Lock()
		defer g.mu.Unlock()
		g.note(monitor)
		return c
	}
	local, ok := nc.LocalAddr().(*net.TCPAddr)
	remote, rok := nc.RemoteAddr().(*net.TCPAddr)
	if !ok || !rok || remote.Port != sshdPort {
		return nc
	}
	c := &gatewayConn{Conn: nc, local: local, remote: remote, sockets: sockets, ready: make(chan struct{}), closed: make(chan struct{}), g: g, own: own}
	g.mu.Lock()
	g.unknown[c] = true
	g.mu.Unlock()
	go c.search()
	return c
}

// note keeps a monitor, and drops those that are gone. g.mu is held.
func (g *gatewayConns) note(id procID) {
	for old := range g.monitors {
		if p, ok := readSSHD(g.sys, old.pid); !ok || p.procID != old {
			delete(g.monitors, old)
		}
	}
	g.monitors[id] = true
}

func (c *gatewayConn) release() { c.released.Do(func() { close(c.ready) }) }

// Write waits for the search to find the monitor or give up.
func (c *gatewayConn) Write(b []byte) (int, error) {
	<-c.ready
	return c.Conn.Write(b)
}

func (c *gatewayConn) Close() error {
	c.once.Do(func() {
		if c.own != nil && c.unfound() {
			// The last time its socket tells.
			_ = c.g.find(c)
		}
		close(c.closed)
		c.g.mu.Lock()
		delete(c.g.unknown, c)
		monitor := c.monitor
		c.g.mu.Unlock()
		if c.own != nil && monitor != (procID{}) {
			c.own.left(monitor)
		}
	})
	return c.Conn.Close()
}

// unfound reports whether sshd got the gateway's bytes without its monitor
// being found.
func (c *gatewayConn) unfound() bool {
	select {
	case <-c.ready:
	default:
		return false
	}
	c.g.mu.Lock()
	defer c.g.mu.Unlock()
	return c.g.unknown[c]
}

// search looks for the connection's monitor until it is found, the
// connection closes or searchFor after sshd accepted it. Until sshd
// does, as while it is busy, nothing would read the gateway's bytes, so
// they wait at no cost.
func (c *gatewayConn) search() {
	defer c.release()
	var since time.Time
	for wait := searchMin; ; wait = min(2*wait, searchMax) {
		err := c.g.find(c)
		if err == nil {
			return
		}
		if !errors.Is(err, errNotAccepted) {
			now := c.g.clock.Now()
			if since.IsZero() {
				since = now
			}
			waited := now.Sub(since)
			if waited >= holdFor {
				c.release()
			}
			if waited >= searchFor || errors.Is(err, errNoSockets) {
				c.g.log.Warn("agent: can't tell which sshd process serves one of the gateway's connections; taking away direct access would end it",
					slog.String("error", err.Error()))
				return
			}
		}
		t := c.g.clock.NewTimer(wait)
		select {
		case <-c.closed:
			t.Stop()
			return
		case <-t.C():
		}
	}
}

// Why a connection's monitor isn't found.
var (
	errNoSockets   = errors.New("the system's TCP sockets can't be read")
	errNotAccepted = errors.New("sshd hasn't accepted the connection")
	errNoMonitor   = errors.New("no sshd process that can be read holds the connection")
)

// find looks once for the monitor of c, and notes it.
func (g *gatewayConns) find(c *gatewayConn) error {
	inode, listening, err := acceptedSocket(c.sockets, c.remote, c.local)
	if err != nil {
		return err
	}
	id, ok := monitorOf(g.sys, inode, listening)
	if !ok {
		return errNoMonitor
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	select {
	case <-c.closed:
		// Another connection may have had its addresses meanwhile.
		return errNoMonitor
	default:
	}
	g.note(id)
	c.monitor = id
	delete(g.unknown, c)
	return nil
}

// findUnknown looks again for the monitors the search didn't find, which
// an agent with CAP_SYS_PTRACE sees at any time, and returns how many
// connections are left without one. One whose bytes still wait isn't
// logged in, so it has no process to take for a direct connection's.
func (g *gatewayConns) findUnknown() int {
	g.mu.Lock()
	var cs []*gatewayConn
	for c := range g.unknown {
		select {
		case <-c.ready:
			cs = append(cs, c)
		default:
		}
	}
	g.mu.Unlock()
	left := 0
	for _, c := range cs {
		if g.find(c) != nil {
			left++
		}
	}
	return left
}

// chain is p and the sshd processes it descends from, up to the first
// parent that isn't one. Pid 1 isn't counted as a parent: it also gets
// the processes whose parent is gone, and may be sshd in a container.
func (g *gatewayConns) chain(p sshdProcess) []sshdProcess {
	c := []sshdProcess{p}
	for len(c) < maxSSHDDepth {
		if p.ppid <= 1 {
			break
		}
		up, ok := readSSHD(g.sys, p.ppid)
		if !ok {
			break
		}
		c, p = append(c, up), up
	}
	return c
}

// serves reports whether a process is of one of the gateway's
// connections, by its chain: it is the monitor, or descends from it
// through sshd's processes alone, as the user's own and the child it
// forks for a command, until that runs the command.
func (g *gatewayConns) serves(chain []sshdProcess) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.ContainsFunc(chain, func(p sshdProcess) bool { return g.monitors[p.procID] })
}

// endedConnections is what a revocation did: the processes it ended, how
// many of them it couldn't tell from the gateway's, and how many are
// still there.
type endedConnections struct{ ended, unsure, left int }

// revocation ends the account's direct connections: it sends SIGTERM to
// the account's sshd processes but those of the gateway's connections,
// and to the monitor of a connection that has none yet, since a login
// sshd let in with a key it read before the key was taken away is on its
// way to have one.
//
// The connections it ends are those there at its first listing. sshd
// names the account in a monitor's title before it looks at the
// account's keys, so a connection that isn't named by then reads the
// keys as they are now, and is left alone.
//
// A process it can't tell from the gateway's is ended too, so a direct
// connection never outlives its key.
type revocation struct {
	g     *gatewayConns
	login string
	uid   int
	// before leaves alone the connections whose sshd process started later
	// than that after the machine did, 0 for none.
	before time.Duration
	// spared are the account's processes it left alone for that. One that
	// has no monitor is judged by its own start only at the first listing:
	// one that shows later may be what a monitor left that began before.
	spared map[procID]bool
	// monitors are the connections to end, by their monitors, and served
	// those that had a process of the account's: such a monitor ends by
	// itself once that does.
	monitors, served map[procID]bool
	// told are the processes that were sent the signal.
	told map[procID]bool
	r    endedConnections
}

// revoke lists the account's connections and ends the direct ones. The
// caller calls finish for what sshd was still starting.
func (g *gatewayConns) revoke(login string, uid int) *revocation {
	return g.revokeBefore(login, uid, 0)
}

// revokeBefore is revoke for the connections begun until noteMargin after
// uptime, or all when it is 0.
func (g *gatewayConns) revokeBefore(login string, uid int, uptime time.Duration) *revocation {
	if uptime > 0 {
		uptime += noteMargin
	}
	v := &revocation{g: g, login: login, uid: uid, before: uptime, monitors: map[procID]bool{}, served: map[procID]bool{}, told: map[procID]bool{}, spared: map[procID]bool{}}
	v.look(true)
	return v
}

// finish waits until every process that was sent the signal is gone, and
// ends what they left. A monitor that gets the signal while it forks the
// user's process still finishes the fork, and the child, which doesn't
// get the signal, can show only after the next listing. Once the monitor
// is gone the child has to show, under pid 1. The account's processes
// that are still there after killAfter are killed. It waits at most
// endFor.
func (v *revocation) finish() endedConnections {
	c := v.g.clock
	start := c.Now()
	until, kill := start.Add(endFor), start.Add(killAfter)
	for wait := endMin; ; wait = min(2*wait, endMax) {
		// Looked at before the listing, so the listing shows what the
		// last of them left.
		left := v.left()
		if !v.look(false) && left == 0 {
			return v.r
		}
		if !c.Now().Before(until) {
			v.r.left = v.left()
			return v.r
		}
		if !c.Now().Before(kill) {
			v.kill()
		}
		<-c.After(wait)
	}
}

// kill kills the account's processes that were sent the signal and still
// run. The monitors are root's, which the user can't stop, and end once
// their user's process has.
func (v *revocation) kill() {
	for id := range v.told {
		if p, ok := readSSHD(v.g.sys, id.pid); ok && p.procID == id && p.uid != 0 {
			v.signal(p, syscall.SIGKILL)
		}
	}
}

// left counts the processes that were sent the signal and still run.
func (v *revocation) left() int {
	n := 0
	for id := range v.told {
		if p, ok := readSSHD(v.g.sys, id.pid); ok && p.procID == id {
			n++
		}
	}
	return n
}

// look lists the processes once and ends those to end, and reports
// whether there were any. The first look says which connections those
// are of.
func (v *revocation) look(first bool) bool {
	if v.uid <= 0 || v.login == "" {
		return false
	}
	unknown := v.g.findUnknown()
	type found struct {
		sshdProcess
		alone bool
	}
	var users, monitors, untitled []found
	for _, p := range sshdProcesses(v.g.sys) {
		user := p.uid == v.uid
		if p.others(v.login, v.uid) {
			continue
		}
		chain := v.g.chain(p)
		// A process of root's whose title can't be read may be the
		// account's monitor, unless no sshd is above it, as the listener.
		unknownTitle := !user && p.title == ""
		if unknownTitle && len(chain) == 1 {
			continue
		}
		if v.g.serves(chain) {
			continue
		}
		// The process of root's next above the account's is its monitor.
		i := slices.IndexFunc(chain, func(p sshdProcess) bool { return p.uid == 0 })
		// The connection began with its monitor, whose process can be much
		// older than the account's.
		if v.spared[p.procID] {
			continue
		}
		if v.before > 0 && (first || i >= 0) && chain[max(i, 0)].startedAfter(v.before) {
			v.spared[p.procID] = true
			continue
		}
		if i >= 0 {
			if first && !unknownTitle {
				v.monitors[chain[i].procID] = true
			}
			if user {
				v.served[chain[i].procID] = true
			}
		}
		// One with no sshd above it is what a monitor that is gone left.
		// Where a connection's monitor is itself right under pid 1 it may
		// be a new connection, which is ended rather than let one through.
		alone := len(chain) == 1
		if unknownTitle && (first || v.monitors[p.procID]) {
			untitled = append(untitled, found{p, false})
			continue
		}
		if !first && !alone && !slices.ContainsFunc(chain, func(p sshdProcess) bool { return v.monitors[p.procID] }) {
			continue
		}
		if user {
			users = append(users, found{p, alone})
		} else {
			// One there from the start is taken for such a monitor.
			monitors = append(monitors, found{p, alone && !first})
		}
	}
	sent := false
	end := func(p found) {
		if v.told[p.procID] || (p.uid == 0 && v.served[p.procID]) || !v.signal(p.sshdProcess, syscall.SIGTERM) {
			return
		}
		sent = true
		v.told[p.procID] = true
		v.r.ended++
		if p.alone || unknown > 0 {
			v.r.unsure++
		}
	}
	for _, p := range append(users, monitors...) {
		end(p)
	}
	for range untitledTries {
		// Most have their title by now, which signal reads again.
		if !slices.ContainsFunc(untitled, func(p found) bool {
			now, ok := readSSHD(v.g.sys, p.pid)
			return ok && now.procID == p.procID && now.uid == 0 && now.title == ""
		}) {
			break
		}
		<-v.g.clock.After(untitledWait)
	}
	for _, p := range untitled {
		if now, ok := readSSHD(v.g.sys, p.pid); !ok || now.procID != p.procID || now.others(v.login, v.uid) {
			continue
		}
		v.monitors[p.procID] = true
		end(p)
	}
	return sent
}

// others reports whether a process is neither the account's nor a
// monitor of it: another user's, or root's with a title that doesn't name
// login. One of root's whose title can't be read may be the account's.
func (p sshdProcess) others(login string, uid int) bool {
	if p.uid != 0 {
		return p.uid != uid
	}
	return p.title != "" && !p.monitors(login)
}

// signal sends p the signal, unless it is gone or the gateway's by then.
func (v *revocation) signal(p sshdProcess, sig syscall.Signal) bool {
	sent := false
	err := v.g.sys.SignalIf(p.pid, sig, func() bool {
		// The pid is held now, so what is read is of the process the
		// signal goes to.
		now, ok := readSSHD(v.g.sys, p.pid)
		sent = ok && now.procID == p.procID && !now.others(v.login, v.uid) && !v.g.serves(v.g.chain(now))
		return sent
	})
	return err == nil && sent
}

// clockTicks is how many units of a process's start time in /proc make a
// second: Linux's USER_HZ, 100 on every architecture Go runs on.
const clockTicks = 100

// startedAfter reports whether the process started later than uptime
// after the machine did, false when its start can't be read.
func (id procID) startedAfter(uptime time.Duration) bool {
	ticks, err := strconv.ParseInt(id.start, 10, 64)
	return err == nil && ticks > int64(uptime/(time.Second/clockTicks))
}

// sshdProcess is a process named as one of sshd's.
type sshdProcess struct {
	procID
	name string
	// title is a process of root's.
	title     string
	ppid, uid int
}

// readSSHD reads the process pid, ok false when it is gone, dead or
// isn't named as one of sshd's.
func readSSHD(sys System, pid int) (p sshdProcess, ok bool) {
	b, err := readProc(sys, strconv.Itoa(pid), "stat")
	if err != nil {
		return p, false
	}
	// "pid (comm) state ppid ... starttime ...", the 22nd field.
	s := string(b)
	open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 0 || end < open || !sshdNames[s[open+1:end]] {
		return p, false
	}
	f := strings.Fields(s[end+1:])
	if len(f) < 20 || f[0] == "Z" || f[0] == "X" {
		return p, false
	}
	p = sshdProcess{procID: procID{pid: pid, start: f[19]}, name: s[open+1 : end]}
	if p.ppid, err = strconv.Atoi(f[1]); err != nil {
		return p, false
	}
	// Only a process of root's has its title read: the kernel takes it from
	// the process's memory, which its user could have the read wait for.
	if p.uid = procUID(sys, pid); p.uid != 0 {
		return p, p.uid > 0
	}
	if b, err := readProc(sys, strconv.Itoa(pid), "cmdline"); err == nil {
		p.title = string(b)
	}
	// The uid again, after the title: a child sshd forks for the user takes
	// the user's uid first and changes the title it has from the monitor
	// after, so what is read is the monitor's title, the user's uid, or
	// both, but never neither.
	p.uid = procUID(sys, pid)
	return p, p.uid >= 0
}

// sshdProcesses are the system's processes named as sshd's.
func sshdProcesses(sys System) []sshdProcess {
	des, err := sys.ReadDir(procDir)
	if err != nil {
		return nil
	}
	var out []sshdProcess
	for _, de := range des {
		pid, err := strconv.Atoi(de.Name())
		if err != nil || pid <= 1 {
			continue
		}
		if p, ok := readSSHD(sys, pid); ok {
			out = append(out, p)
		}
	}
	return out
}

// monitors reports whether a process of root's serves a connection that
// logs in, or has logged in, as login, which sshd writes in its title
// before it looks at the user's keys: "sshd: <login> [priv]", or
// "[postauth]" in some builds. The title starts the command line, so one
// cut at readProc's limit tells as much as a whole one.
func (p sshdProcess) monitors(login string) bool {
	return strings.HasPrefix(p.title, p.name+": "+login+" [")
}

// procUID is a process's real uid, -1 when it can't be read. It comes
// before the groups, which can make the file longer than readProc reads.
func procUID(sys System, pid int) int {
	b, err := readProc(sys, strconv.Itoa(pid), "status")
	if err != nil {
		return -1
	}
	for line := range strings.Lines(string(b)) {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				if uid, err := strconv.Atoi(f[0]); err == nil {
					return uid
				}
			}
		}
	}
	return -1
}

// monitorOf is the monitor of the connection whose socket is inode: the
// process of root's that holds it. The listener holds it too for a
// moment, and is told by the listening sockets it holds besides; a child
// the monitor forked holds it as well, so the topmost counts.
func monitorOf(sys System, inode string, listening map[string]bool) (procID, bool) {
	holds := func(p sshdProcess) bool {
		if p.uid != 0 {
			return false
		}
		held := false
		for in := range socketsOf(sys, p.pid) {
			if listening[in] {
				return false
			}
			held = held || in == inode
		}
		return held
	}
	for _, p := range sshdProcesses(sys) {
		if !holds(p) {
			continue
		}
		for range maxSSHDDepth {
			up, ok := readSSHD(sys, p.ppid)
			if !ok || !holds(up) {
				break
			}
			p = up
		}
		return p.procID, true
	}
	return procID{}, false
}

// socketsOf are the inodes of the sockets a process holds, those the
// agent may read.
func socketsOf(sys System, pid int) map[string]bool {
	dir := procDir + "/" + strconv.Itoa(pid) + "/fd"
	fds, err := sys.ReadDir(dir)
	if err != nil {
		return nil
	}
	inodes := map[string]bool{}
	for _, fd := range fds {
		link, err := sys.Readlink(dir + "/" + fd.Name())
		if err != nil {
			continue
		}
		if inode, ok := strings.CutPrefix(link, "socket:["); ok {
			inodes[strings.TrimSuffix(inode, "]")] = true
		}
	}
	return inodes
}

// The states of a socket in /proc/net/tcp.
const (
	tcpEstablished = "01"
	tcpSynRecv     = "03"
	tcpListen      = "0A"
)

// readSockets reads a kernel's table of a network's TCP sockets, "tcp" or
// "tcp6".
type readSockets func(table string) ([]byte, error)

// readTables reads those of the agent's network.
func readTables(sys System) readSockets {
	return func(table string) ([]byte, error) { return sys.ReadFile(procDir + "/net/" + table) }
}

// acceptedSocket is the inode of the socket accepted at the address
// local for the connection from peer, and the inodes of every listening
// socket. A socket no process has accepted has the inode 0. Both whole
// addresses count: a connection from ::1 can have the port of one from
// 127.0.0.1.
func acceptedSocket(sockets readSockets, local, peer *net.TCPAddr) (inode string, listening map[string]bool, err error) {
	listening = map[string]bool{}
	read, waiting := false, false
	for _, table := range []struct {
		path string
		ip   func(net.IP) net.IP
	}{{"tcp", net.IP.To4}, {"tcp6", net.IP.To16}} {
		b, err := sockets(table.path)
		if err != nil {
			continue
		}
		read = true
		at, from := procAddr(table.ip(local.IP), local.Port), procAddr(table.ip(peer.IP), peer.Port)
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			// sl local_address rem_address st tx:rx tr:when retrnsmt uid
			// timeout inode
			f := strings.Fields(sc.Text())
			if len(f) < 10 {
				continue
			}
			switch {
			case f[3] == tcpListen:
				listening[f[9]] = true
			case f[1] != at || f[2] != from:
			case f[9] != "0":
				inode = f[9]
			case f[3] == tcpEstablished || f[3] == tcpSynRecv:
				waiting = true
			}
		}
	}
	switch {
	case !read:
		return "", nil, errNoSockets
	case inode != "":
		return inode, listening, nil
	case waiting:
		return "", nil, errNotAccepted
	}
	return "", nil, errNoMonitor
}

// procAddr is an address as /proc/net/tcp writes it, for an IP of 4
// bytes, or as /proc/net/tcp6 does, for one of 16, which an IPv4 address
// is there when sshd listens on both: each 4 bytes as a number in the
// machine's byte order, in hex, then the port.
func procAddr(ip net.IP, port int) string {
	var b strings.Builder
	for ; len(ip) >= 4; ip = ip[4:] {
		fmt.Fprintf(&b, "%08X", binary.NativeEndian.Uint32(ip))
	}
	fmt.Fprintf(&b, ":%04X", port)
	return b.String()
}
