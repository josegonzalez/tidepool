package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"testing"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
)

// sshdProcess adds an sshd connection process of uid to m, holding a
// socket whose TCP peer is peer (a /proc/net/tcp address).
func sshdProcess(t *testing.T, m *agenttest.Machine, comm string, uid int, inode int, peer string) int {
	t.Helper()
	pid := m.Process(comm, "S")
	dir := fmt.Sprintf("/proc/%d", pid)
	m.Write(dir+"/comm", comm+"\n")
	m.Write(dir+"/status", fmt.Sprintf("Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n", comm, uid, uid, uid, uid))
	if err := os.MkdirAll(m.Path(dir+"/fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/dev/null", m.Path(dir+"/fd/0"))
	_ = os.Symlink(fmt.Sprintf("socket:[%d]", inode), m.Path(dir+"/fd/3"))
	m.Write(dir+"/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
		fmt.Sprintf("   0: 0100007F:0016 %s 01 00000000:00000000 00:00000000 00000000     0        0 %d 1\n", peer, inode)+
		"   1: short\n")
	return pid
}

func TestEndConnections(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	sys := HostSystem{Root: m.Root, Kill: m.Kill}
	gw := newPortSet()
	gw.ports[40000] = 1
	direct := sshdProcess(t, m, "sshd-session", 1000, 11, "0B007BCB:C350")             // 203.123.0.11:50000
	viaGW := sshdProcess(t, m, "sshd", 1000, 12, "0100007F:9C40")                      // 127.0.0.1:40000
	loopback := sshdProcess(t, m, "sshd", 1000, 13, "0100007F:9C41")                   // 127.0.0.1:40001, not the agent's
	other := sshdProcess(t, m, "sshd", 1001, 14, "0B007BCB:C351")                      // another account
	v6 := sshdProcess(t, m, "sshd", 1000, 15, "00000000000000000000000001000000:9C40") // ::1:40000
	shell := m.Process("bash", "S")
	m.Write(fmt.Sprintf("/proc/%d/comm", shell), "bash\n")
	noStatus := m.Process("sshd", "S")
	m.Write(fmt.Sprintf("/proc/%d/comm", noStatus), "sshd\n")
	m.Write("/proc/self/comm", "sshd\n")
	if n := endConnections(sys, 1000, gw); n != 2 {
		t.Errorf("ended %d", n)
	}
	want := []string{fmt.Sprintf("kill terminated %d", direct), fmt.Sprintf("kill terminated %d", loopback)}
	got := m.Ran()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("ran %q, want %q (gateway %d, other %d, v6 %d)", got, want, viaGW, other, v6)
	}
	m.Fail("kill", errors.New("no such process"), "")
	if n := endConnections(sys, 1000, gw); n != 0 {
		t.Errorf("ended %d with kill failing", n)
	}
	m.RemoveAll("/proc")
	if n := endConnections(sys, 1000, gw); n != 0 {
		t.Errorf("ended %d with no /proc", n)
	}
}

func TestLoopbackPort(t *testing.T) {
	t.Parallel()
	for addr, want := range map[string]int{"0100007F:0016": 22, "0000000000000000FFFF00000100007F:0050": 80,
		"0B007BCB:0016": -1, "nocolon": -1, "0100007F:XYZ": -1} {
		p, ok := loopbackPort(addr)
		if (want < 0 && ok) || (want >= 0 && (!ok || p != want)) {
			t.Errorf("loopbackPort(%q) = %d %v", addr, p, ok)
		}
	}
	if procUID(HostSystem{Root: t.TempDir()}, "/none") != -1 {
		t.Error("read a missing status")
	}
	m := agenttest.New(t)
	m.Write("/p/status", "Uid:\tx\n")
	if procUID(HostSystem{Root: m.Root}, "/p") != -1 {
		t.Error("read a bad uid")
	}
}

func TestPortSet(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	p := newPortSet()
	dial := p.dialer(nil)
	c, err := dial(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port := c.LocalAddr().(*net.TCPAddr).Port
	if !p.has(port) {
		t.Error("the connection's port isn't kept")
	}
	_ = c.Close()
	_ = c.Close()
	if p.has(port) {
		t.Error("a closed connection's port is kept")
	}
	if _, err := dial(context.Background(), "tcp", "127.0.0.1:1"); err == nil {
		t.Error("dialed a closed port")
	}
	// A connection that isn't TCP is kept under port 0.
	pipe := p.dialer(func(context.Context, string, string) (net.Conn, error) { a, _ := net.Pipe(); return a, nil })
	c, _ = pipe(context.Background(), "", "")
	if !p.has(0) {
		t.Error("not kept")
	}
	_ = c.Close()
}
