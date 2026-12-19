package agent

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// Ending an account's direct connections (§7.12): a revocation ends the
// recorders, and also every sshd connection process of the account that
// didn't come through the agent's tunnel, so a connection that only
// forwards ports (ssh -N), or forwarded channels a recorder left, end
// too. The gateway's connections reach sshd from the agent's own
// loopback connections, whose ports the agent keeps; the gateway ends
// those itself.

// procDir is where the agent reads the system's processes.
const procDir = "/proc"

// sshdNames are the names of sshd's per-connection processes.
var sshdNames = map[string]bool{"sshd": true, "sshd-session": true}

// portSet keeps the local ports of the agent's loopback connections.
type portSet struct {
	mu    sync.Mutex
	ports map[int]int
}

func newPortSet() *portSet { return &portSet{ports: map[int]int{}} }

// has reports whether port is one of the agent's connections'.
func (p *portSet) has(port int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ports[port] > 0
}

// dialer wraps dial so each connection's local port is kept while it is
// open.
func (p *portSet) dialer(dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		port := 0
		if a, ok := c.LocalAddr().(*net.TCPAddr); ok {
			port = a.Port
		}
		p.mu.Lock()
		p.ports[port]++
		p.mu.Unlock()
		return &portConn{Conn: c, p: p, port: port}, nil
	}
}

type portConn struct {
	net.Conn
	p    *portSet
	port int
	once sync.Once
}

func (c *portConn) Close() error {
	c.once.Do(func() {
		c.p.mu.Lock()
		if c.p.ports[c.port]--; c.p.ports[c.port] <= 0 {
			delete(c.p.ports, c.port)
		}
		c.p.mu.Unlock()
	})
	return c.Conn.Close()
}

// endConnections sends SIGTERM to uid's sshd connection processes but
// the gateway's, and returns how many.
func endConnections(sys System, uid int, gateway *portSet) int {
	des, err := sys.ReadDir(procDir)
	if err != nil {
		return 0
	}
	n := 0
	for _, de := range des {
		pid, err := strconv.Atoi(de.Name())
		if err != nil || pid <= 1 {
			continue
		}
		dir := procDir + "/" + de.Name()
		comm, err := sys.ReadFile(dir + "/comm")
		if err != nil || !sshdNames[strings.TrimSpace(string(comm))] || procUID(sys, dir) != uid || viaGateway(sys, dir, gateway) {
			continue
		}
		if sys.Signal(pid, syscall.SIGTERM) == nil {
			n++
		}
	}
	return n
}

// procUID is a process's real uid, -1 when it can't be read.
func procUID(sys System, dir string) int {
	b, err := sys.ReadFile(dir + "/status")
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

// viaGateway reports whether a process holds a TCP connection from one of
// the agent's loopback connections: the gateway's.
func viaGateway(sys System, dir string, gateway *portSet) bool {
	fds, err := sys.ReadDir(dir + "/fd")
	if err != nil {
		return false
	}
	inodes := map[string]bool{}
	for _, fd := range fds {
		link, err := sys.Readlink(dir + "/fd/" + fd.Name())
		if err != nil {
			continue
		}
		if inode, ok := strings.CutPrefix(link, "socket:["); ok {
			inodes[strings.TrimSuffix(inode, "]")] = true
		}
	}
	for _, table := range []string{"/net/tcp", "/net/tcp6"} {
		b, err := sys.ReadFile(dir + table)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			// sl local_address rem_address st tx:rx tr:when retrnsmt uid
			// timeout inode
			if len(f) < 10 || !inodes[f[9]] {
				continue
			}
			if port, ok := loopbackPort(f[2]); ok && gateway.has(port) {
				return true
			}
		}
	}
	return false
}

// loopbackPort is the port of a /proc/net/tcp address (hex IP:port) on
// the loopback, IPv4 or IPv6, ok false otherwise.
func loopbackPort(addr string) (int, bool) {
	ip, port, ok := strings.Cut(addr, ":")
	if !ok {
		return 0, false
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return 0, false
	}
	switch strings.ToUpper(ip) {
	// 127.0.0.1 in host order; ::1; ::ffff:127.0.0.1.
	case "0100007F", "00000000000000000000000001000000", "0000000000000000FFFF00000100007F":
		return int(p), true
	}
	return 0, false
}
