package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// fakeHost is a machine's sshdHost. What start runs answers with greets.
type fakeHost struct {
	mu            sync.Mutex
	greets        string
	makes, starts error
	made, pid     int
	started       [][]string
}

func (h *fakeHost) makeNet(string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.made++
	return h.makes
}

func (h *fakeHost) inNet(_ string, f func() error) error { return f() }

func (h *fakeHost) start(name string, args []string, conn *os.File) (int, error) {
	h.started = append(h.started, append([]string{name}, args...))
	if h.starts != nil {
		return 0, h.starts
	}
	_, _ = io.WriteString(conn, h.greets)
	return h.pid, nil
}

type ownFixture struct {
	*agenttest.Machine
	host *fakeHost
	logs *syncLog
	clk  *clock.Fake
	own  *ownSSHD
	off  bool
	pid  int
	// version is systemd's, and restart why restarting a unit fails.
	version string
	restart error
}

func newOwn(t *testing.T, args ...string) *ownFixture {
	t.Helper()
	f := &ownFixture{Machine: agenttest.New(t), logs: &syncLog{}, clk: clock.NewFake(time.Unix(1700000000, 0)), version: "257"}
	f.pid = f.SSHD(sshdPort, args...)
	f.child(f.pid)
	f.host = &fakeHost{greets: "SSH-2.0-test\r\n", pid: f.pid}
	f.next(t)
	return f
}

// child makes the process one of the agent's.
func (f *ownFixture) child(pid int) {
	p := "/proc/" + strconv.Itoa(pid) + "/stat"
	f.Write(p, strings.Replace(f.Read(p), " S 1 ", " S "+strconv.Itoa(os.Getpid())+" ", 1))
}

// next is a new agent on the machine.
func (f *ownFixture) next(t *testing.T) {
	f.own = newOwnSSHD(HostSystem{Root: f.Root, Command: f.Run}, t.TempDir(), f.clk, slog.New(slog.NewTextHandler(f.logs, nil)), func() bool { return f.off })
	f.own.host = f.host
}

// systemd has it run the machine, and the private listener greet.
func (f *ownFixture) systemd(t *testing.T) {
	t.Helper()
	f.Write("/proc/1/comm", "systemd\n")
	f.Write(ownUnitDir+"/.keep", "")
	f.Handle("systemctl", func(_ context.Context, out io.Writer, args []string) error {
		if args[0] == "--version" {
			_, _ = io.WriteString(out, "systemd "+f.version+" (test)\n+PAM\n")
		}
		if args[0] == "restart" && f.restart != nil {
			_, _ = io.WriteString(out, "bad unit\n")
			return f.restart
		}
		return nil
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, f.host.greets)
			_ = c.Close()
		}
	}()
	f.own.connect = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, l.Addr().String())
	}
}

// greet connects and reads what sshd says.
func (f *ownFixture) greet(t *testing.T) *ownConn {
	t.Helper()
	c, err := f.own.dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	b := make([]byte, 4)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "SSH-" {
		t.Errorf("read %q, %v", b, err)
	}
	if rest, err := io.ReadAll(c); err != nil || string(rest) != "2.0-test\r\n" {
		t.Errorf("then %q, %v", rest, err)
	}
	return c
}

func (f *ownFixture) warnings() int { return strings.Count(f.logs.String(), "level=WARN") }

func TestOwnSSHDDirect(t *testing.T) {
	t.Parallel()
	f := newOwn(t, "-D", "-E", "/var/log/s", "-o", "Banner=a b", "-p", "22")
	if c := f.greet(t); c.monitor.pid != f.pid {
		t.Errorf("the monitor is %+v", c.monitor)
	}
	if got := f.host.started[0]; filepath.Base(got[0]) != "sshd" || !slices.Equal(got[1:], []string{"-i", "-E", "/var/log/s", "-o", "Banner=a b"}) {
		t.Errorf("started %q", got)
	}
	// Another sshd, with other options, and whose own is gone at once and
	// its pid another's.
	f.Exit(f.pid)
	f.host.pid = f.SSHD(sshdPort)
	if c := f.greet(t); c.monitor != (procID{}) {
		t.Errorf("a monitor that is gone is %+v", c.monitor)
	}
	if got := f.host.started[1]; len(got) != 2 {
		t.Errorf("then started %q", got)
	}
	if f.warnings() != 0 {
		t.Errorf("logged %s", f.logs)
	}
}

// TestOwnSSHDNot is when the gateway's connections stay the listener's.
func TestOwnSSHDNot(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		args []string
		do   func(f *ownFixture)
		want string
	}{
		"off":            {do: func(f *ownFixture) { f.off = true }, want: "off"},
		"selinux":        {do: func(f *ownFixture) { f.Write(selinuxMode, "1") }, want: "SELinux is enforcing"},
		"another file":   {args: []string{"-f", "/etc/other"}, want: "another file"},
		"unknown":        {args: []string{"stray"}, want: "can't tell which options"},
		"none listens":   {do: func(f *ownFixture) { f.Exit(f.pid) }, want: "sees no sshd"},
		"no sshd":        {do: func(f *ownFixture) { f.RemoveAll("/usr/sbin/sshd") }, want: "sshd"},
		"a port's match": {do: func(f *ownFixture) { f.Write(SSHDConfig, "Match LocalPort=22\nBanner none\n") }, want: "Match LocalPort"},
		"no settings":    {do: func(f *ownFixture) { f.RemoveAll(SSHDConfig); f.Write(SSHDConfig+"/x", "") }, want: "directory"},
		"too deep":       {do: func(f *ownFixture) { f.Write(SSHDConfig, "Include "+SSHDConfig+"\n") }, want: "too deep"},
		"not started":    {do: func(f *ownFixture) { f.host.starts = errors.New("no memory") }, want: "no memory"},
		"another answer": {do: func(f *ownFixture) { f.host.greets = "Not allowed\n" }, want: "answered \"Not allowed"},
		"broken settings": {args: []string{"-E", "/var/log/s", "-o", "A=b"}, do: func(f *ownFixture) {
			f.host.greets = ""
			f.Fail("sshd", errors.New("exit status 255"), "line 1: Bad option\n")
		}, want: "Bad option"},
		"no greeting": {do: func(f *ownFixture) { f.host.greets = "" }, want: "didn't greet"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOwn(t, tc.args...)
			if tc.do != nil {
				tc.do(f)
			}
			for range 2 {
				if c, err := f.own.dial(context.Background()); err == nil {
					_ = c.Close()
					t.Fatal("connected")
				} else if !strings.Contains(err.Error(), tc.want) {
					t.Errorf("failed with %v", err)
				}
			}
			if name == "broken settings" && !slices.Contains(f.Ran(), "sshd -t -o A=b") {
				t.Errorf("ran %q", f.Ran())
			}
			want := 1 // Said once.
			if name == "off" {
				want = 0
			}
			if f.warnings() != want {
				t.Errorf("logged %s", f.logs)
			}
		})
	}
}

func TestOwnSSHDPrivate(t *testing.T) {
	t.Parallel()
	args := []string{"-D", "-f", "/etc/other", "-o", `Banner=a "%h$b\`}
	f := newOwn(t, args...)
	f.systemd(t)
	ran := func(want ...string) {
		t.Helper()
		got := slices.DeleteFunc(f.Ran(), func(c string) bool { return !strings.HasPrefix(c, "systemctl") || c == "systemctl --version" })
		if !slices.Equal(got, want) {
			t.Errorf("ran %q, want %q", got, want)
		}
	}
	c := f.greet(t)
	if b, err := c.sockets("tcp"); err == nil {
		t.Errorf("read %q", b)
	}
	f.Write("/proc/thread-self/net/tcp", "table")
	if b, err := c.sockets("tcp"); err != nil || string(b) != "table" {
		t.Errorf("read %q, %v", b, err)
	}
	service := f.Read(ownUnitDir + "/" + ownService)
	if want := `sshd" -i "-f" "/etc/other" "-o" "Banner=a \"%%h$$b\\"` + "\n"; !strings.Contains(service, want) {
		t.Errorf("the service is\n%s", service)
	}
	if socket := f.Read(ownUnitDir + "/" + ownSocket); !strings.Contains(socket, "ListenStream=127.0.0.1:22\nNetworkNamespacePath="+ownNet+"\n") {
		t.Errorf("the socket is\n%s", socket)
	}
	f.greet(t)
	reload, restart := "systemctl daemon-reload", "systemctl restart "+ownSocket
	ran(reload, restart)

	// The next agent goes on with the units there are while the sshd whose
	// options they have is stopped.
	connect := f.own.connect
	f.next(t)
	f.own.connect = connect
	f.Exit(f.pid)
	f.greet(t)
	active := "systemctl is-active --quiet " + ownSocket
	ran(reload, restart, active)
	f.SSHD(sshdPort, args...)
	f.greet(t)
	ran(reload, restart, active, restart)

	// One that nothing answers on is set up again.
	f.own.connect = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") }
	if _, err := f.own.dial(context.Background()); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("without a listener: %v", err)
	}
	f.own.connect = connect
	f.greet(t)
	ran(reload, restart, active, restart, restart)
	if f.warnings() != 1 {
		t.Errorf("logged %s", f.logs)
	}
}

// TestOwnSSHDSetUpFails: the agent tries again only after a while.
func TestOwnSSHDSetUpFails(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		breaks, mends func(f *ownFixture)
		want          string
	}{
		"namespace": {func(f *ownFixture) { f.host.makes = errors.New("not permitted") }, func(f *ownFixture) { f.host.makes = nil }, "not permitted"},
		"systemctl": {func(f *ownFixture) { f.restart = errors.New("exit status 1") }, func(f *ownFixture) { f.restart = nil }, "bad unit"},
		"systemd":   {func(f *ownFixture) { f.version = "239" }, func(f *ownFixture) { f.version = "242" }, "this is 239"},
		"a file":    {func(f *ownFixture) { f.Write(ownUnitDir+"/"+ownSocket+"/x", "") }, func(f *ownFixture) { f.RemoveAll(ownUnitDir + "/" + ownSocket) }, "setting up"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOwn(t)
			f.systemd(t)
			tc.breaks(f)
			for range 3 {
				if _, err := f.own.dial(context.Background()); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("failed with %v", err)
				}
			}
			if f.host.made > 1 || f.warnings() != 1 {
				t.Errorf("tried %d times, logged %s", f.host.made, f.logs)
			}
			tc.mends(f)
			f.clk.Advance(ownRetry)
			f.greet(t)
		})
	}
}

// TestOwnSSHDEnds: a caller that goes away waits for nothing, and leaves
// what is being set up to go on.
func TestOwnSSHDEnds(t *testing.T) {
	t.Parallel()
	f := newOwn(t)
	f.systemd(t)
	ctx, cancel := context.WithCancel(context.Background())
	silent, other := net.Pipe()
	defer func() { _ = other.Close() }()
	f.own.connect = func(context.Context, string, string) (net.Conn, error) { cancel(); return silent, nil }
	if _, err := f.own.dial(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("failed with %v", err)
	}
	f.own.mu.Lock()
	if _, err := f.own.dial(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("waiting failed with %v", err)
	}
	f.own.mu.Unlock()
	if f.warnings() != 0 {
		t.Errorf("logged %s", f.logs)
	}
}

// TestPairOn: another's connection isn't taken for the agent's.
func TestPairOn(t *testing.T) {
	t.Parallel()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	other, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	ours, theirs, err := pairOn(l)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ours.Close() }()
	if _, err := theirs.WriteString("mine"); err != nil {
		t.Error(err)
	}
	_ = theirs.Close()
	if b, err := io.ReadAll(ours); err != nil || string(b) != "mine" {
		t.Errorf("read %q, %v", b, err)
	}
	if b, err := io.ReadAll(other); err != nil || len(b) > 0 {
		t.Errorf("the other read %q, %v", b, err)
	}
	_ = l.Close()
	if _, _, err := pairOn(l); err == nil {
		t.Error("paired on a closed socket")
	}
}

// TestKernelStart: the program gets the connection and a session of its
// own.
func TestKernelStart(t *testing.T) {
	t.Parallel()
	ours, theirs, err := tcpPair()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ours.Close() }()
	if _, err := (kernel{}).start("/no/such", nil, theirs); err == nil {
		t.Error("started nothing")
	}
	pid, err := kernel{}.start("/bin/sh", []string{"-c", "ps -o pgid= -p $$; read x; echo got $x"}, theirs)
	_ = theirs.Close()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(ours, "it\n")
	b, err := io.ReadAll(ours)
	if f := strings.Fields(string(b)); err != nil || !slices.Equal(f, []string{strconv.Itoa(pid), "got", "it"}) {
		t.Errorf("%d printed %q, %v", pid, b, err)
	}
}

// TestGatewayDialOwn: the gateway's connections to sshd, and only those,
// go its own way, and to the listener when that isn't there.
func TestGatewayDialOwn(t *testing.T) {
	t.Parallel()
	f := newOwn(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	var to []string
	g := newGatewayConns(f.own.steps.sys, f.clk, slog.New(slog.DiscardHandler))
	g.own = f.own
	g.connect = func(ctx context.Context, network, addr string) (net.Conn, error) {
		to = append(to, addr)
		return (&net.Dialer{}).DialContext(ctx, network, l.Addr().String())
	}
	dial := func(addr string) {
		t.Helper()
		c, err := g.dial(context.Background(), "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
	dial(sshdAddr)
	p, _ := readSSHD(g.sys, f.pid)
	if len(to) != 0 || !g.monitors[p.procID] {
		t.Errorf("connected to %q, monitors %v", to, g.monitors)
	}
	dial("127.0.0.1:8080")
	f.off = true
	dial(sshdAddr)
	if !slices.Equal(to, []string{"127.0.0.1:8080", sshdAddr}) {
		t.Errorf("connected to %q", to)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.dial(ctx, "tcp", sshdAddr); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
}

// TestAdopt waits only for this process's own sshds.
func TestAdopt(t *testing.T) {
	t.Parallel()
	f := newOwn(t)
	f.Exit(f.pid)
	stat := func(pid, parent int, name string) {
		f.Write("/proc/"+strconv.Itoa(pid)+"/stat", strconv.Itoa(pid)+" ("+name+") S "+strconv.Itoa(parent)+" 1 1\n")
	}
	// None of these exist, so waiting for them ends at once.
	stat(1<<30, os.Getpid(), "sshd-session")
	stat(1<<30+1, os.Getpid(), "other")
	stat(1<<30+2, 1, "sshd")
	if n := f.own.adopt(); n != 1 {
		t.Errorf("waits for %d", n)
	}
}
