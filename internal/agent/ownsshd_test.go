package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/server"
)

// fakeHost is a machine's sshdHost. What start runs answers with greets.
type fakeHost struct {
	mu            sync.Mutex
	greets        string
	makes, starts error
	made, pid     int
	started       [][]string
	// greeting, when set, runs once the agent has let go of what it gave
	// sshd, right before sshd greets.
	greeting func()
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
	if h.greeting == nil {
		_, _ = io.WriteString(conn, h.greets)
		return h.pid, nil
	}
	// sshd's own descriptor.
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	fd := -1
	if cerr := raw.Control(func(p uintptr) { fd, err = syscall.Dup(int(p)) }); cerr != nil || err != nil {
		return 0, errors.Join(cerr, err)
	}
	theirs := os.NewFile(uintptr(fd), "sshd")
	go func() {
		// Nothing comes before the greeting, so it returns when the agent
		// closes its own.
		_, _ = conn.Read(make([]byte, 1))
		h.greeting()
		_, _ = io.WriteString(theirs, h.greets)
		_ = theirs.Close()
	}()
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
	// reload is why systemd doesn't read its units, and shows what
	// "systemctl show" prints.
	reload error
	shows  string
	// stop is why stopping one does.
	stop error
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
	f.own = newOwnSSHD(HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}, t.TempDir(), f.clk, slog.New(slog.NewTextHandler(f.logs, nil)), func() bool { return f.off })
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
		if args[0] == "show" {
			_, _ = io.WriteString(out, f.shows)
		}
		if args[0] == "daemon-reload" && f.reload != nil {
			_, _ = io.WriteString(out, "no reply\n")
			return f.reload
		}
		if args[0] == "restart" && f.restart != nil {
			_, _ = io.WriteString(out, "bad unit\n")
			return f.restart
		}
		if args[0] == "stop" {
			return f.stop
		}
		if args[0] == "is-active" && !slices.Contains(args, ownSocket) {
			// sshd doesn't run as a unit.
			return agenttest.ExitStatus(3)
		}
		return agenttest.ErrDefault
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
	// Another sshd, with other options.
	f.Exit(f.pid)
	f.host.pid = f.SSHD(sshdPort)
	f.child(f.host.pid)
	if c := f.greet(t); c.monitor.pid != f.host.pid {
		t.Errorf("then the monitor is %+v", c.monitor)
	}
	if got := f.host.started[1]; len(got) != 2 {
		t.Errorf("then started %q", got)
	}
	if f.warnings() != 0 {
		t.Errorf("logged %s", f.logs)
	}
}

// TestOwnSSHDNamedLate: a process that just started has the agent's name
// for a moment, and sshd's by the time it greets.
func TestOwnSSHDNamedLate(t *testing.T) {
	t.Parallel()
	f := newOwn(t)
	pid := f.SSHD(8022)
	f.child(pid)
	stat := "/proc/" + strconv.Itoa(pid) + "/stat"
	named := f.Read(stat)
	f.Write(stat, strings.Replace(named, "(sshd)", "(tidepool)", 1))
	f.host.pid = pid
	f.host.greeting = func() { f.Write(stat, named) }
	c := f.greet(t)
	want, ok := readSSHD(f.own.steps.sys, pid)
	if !ok || c.monitor != want.procID {
		t.Errorf("the monitor is %+v, not %+v", c.monitor, want.procID)
	}
	b, err := os.ReadFile(filepath.Join(f.own.steps.stateDir, ownStartedName))
	if err != nil || string(b) != fmt.Sprintln(want.pid, want.start) {
		t.Errorf("noted %q, %v", b, err)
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
		"no greeting":       {do: func(f *ownFixture) { f.host.greets = "" }, want: "didn't greet"},
		"gone":              {do: func(f *ownFixture) { f.host.pid = 1 << 30 }, want: "can't tell which process"},
		"its pid another's": {do: func(f *ownFixture) { f.host.pid = f.SSHD(8022) }, want: "can't tell which process"},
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

// TestOwnOptions: the gateway's sshd gets the options that the listener was
// given, or none when they can't be told.
func TestOwnOptions(t *testing.T) {
	t.Parallel()
	title := func(args string) string {
		return "sshd: /usr/sbin/sshd -D " + args + " [listener] 0 of 10-100 startups\x00\x00"
	}
	raw := func(args ...string) string { return "/usr/sbin/sshd\x00-D\x00" + strings.Join(args, "\x00") + "\x00" }
	fill := func(short int) string { return strings.Repeat("a", maxProcRead-short-len(raw("-h", ""))) }
	for name, tc := range map[string]struct {
		line string
		want []string // nil when they can't be told
	}{
		"a tab":                       {title(`-o DenyUsers=a\troot`), []string{"-o", "DenyUsers=a\troot"}},
		"a backslash":                 {title(`-o AllowUsers=corp\\ada`), []string{"-o", `AllowUsers=corp\ada`}},
		"an accent":                   {title(`-oAllowUsers=jos\303\251`), []string{"-o", "AllowUsers=jos\u00e9"}},
		"not UTF-8":                   {title(`-o Banner=/a\377`), []string{"-o", "Banner=/a\xff"}},
		"another option's":            {title(`-E /a\tb -h /k\\1`), []string{"-E", "/a\tb", "-h", `/k\1`}},
		"two spaces":                  {title(`-o Banner=/a  b`), []string{"-o", "Banner=/a  b"}},
		"a line break":                {title(`-o DenyUsers=a\nroot`), nil},
		"no escape of sshd's":         {title(`-o DenyUsers=a\qroot`), nil},
		"half an escape":              {title(`-o DenyUsers=a\30`), nil},
		"an old sshd's backslash":     {raw("-o", `AllowUsers=a\troot`), []string{"-o", `AllowUsers=a\troot`}},
		"an old sshd's tab":           {raw("-o", "DenyUsers=a\troot"), []string{"-o", "DenyUsers=a\troot"}},
		"an old sshd's line break":    {raw("-o", "DenyUsers=a\nroot"), nil},
		"an old sshd's command":       {raw("-o", "ForceCommand=internal-sftp -R"), []string{"-o", "ForceCommand=internal-sftp -R"}},
		"a command's flag":            {title("-o ForceCommand=internal-sftp -R"), nil},
		"a command's option":          {title("-o Subsystem sftp /x  -p read"), nil},
		"a capital O":                 {title("-o ForceCommand=/x -O"), nil},
		"after a tab and a quote":     {title(`-4o\t"forcecommand"\t/x -u 22`), nil},
		"another -o after a command":  {title("-o AuthorizedKeysCommand /x %u -o AuthorizedKeysCommandUser a -e"), []string{"-o", "AuthorizedKeysCommand /x %u", "-o", "AuthorizedKeysCommandUser a"}},
		"a flag after another option": {title("-o Banner=/x -e"), []string{"-o", "Banner=/x"}},
		"a cut title":                 {"sshd: /usr/sbin/sshd -D -o Banner=/a", nil},
		"cut within its counts":       {"sshd: /usr/sbin/sshd -D -o Banner=/a [listener] 0 of 1", []string{"-o", "Banner=/a"}},
		"cut within an option":        {"sshd: /usr/sbin/sshd -D -o Banner=/a [listener] b -o Deny", nil},
		"another name's title":        {"other: /x/other -D -o DenyUsers=root [listener] 0 of 10-100 startups\x00\x00", nil},
		"another name's, cut":         {"other: /x/other -D -o DenyUsers=ro\x00", nil},
		"an old sshd without any":     {"/usr/sbin/sshd\x00", []string{}},
		"all that is read":            {raw("-h", fill(0)), nil},
		"less than that":              {raw("-h", fill(1)), []string{"-h", fill(1)}},
	} {
		if got, ok := ownOptions(tc.line); ok != (tc.want != nil) || ok && !slices.Equal(got, tc.want) {
			t.Errorf("%s = %q, %v", name, got, ok)
		}
	}
}

// TestUnitWord: whatever an option holds, it stays one word on one line of
// printable ASCII.
func TestUnitWord(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"a\tb": `"a\x09b"`, "a\rUser=x": `"a\x0dUser=x"`, "a\nUser=x": `"a\x0aUser=x"`, "jos\u00e9": `"jos\xc3\xa9"`,
		"\xff1": `"\xff1"`, "\x7f": `"\x7f"`, `a\tb`: `"a\\tb"`, `" ; '`: `"\" ; '"`, "%h$b${c}": `"%%h$$b$${c}"`, "": `""`,
	} {
		if got := unitWord(in); got != want {
			t.Errorf("%q = %s, want %s", in, got, want)
		}
	}
}

// TestOwnSSHDDecodes: both ways to start the gateway's sshd give it what the
// listener was given. While that can't be told the gateway uses the
// listener, and the agent says so.
func TestOwnSSHDDecodes(t *testing.T) {
	t.Parallel()
	f := newOwn(t, "-o", `DenyUsers=a\troot`, "-o", `AllowUsers=corp\\jos\303\251`)
	f.greet(t)
	if got := f.host.started[0][1:]; !slices.Equal(got, []string{"-i", "-o", "DenyUsers=a\troot", "-o", "AllowUsers=corp\\jos\u00e9"}) {
		t.Errorf("started %q", got)
	}
	f.systemd(t)
	// What an earlier agent left.
	f.Write(ownUnitDir+"/"+ownService, `ExecStart=-"/usr/sbin/sshd" -i "-o" "DenyUsers=a\\troot"`+"\n")
	f.greet(t)
	if got, want := f.Read(ownUnitDir+"/"+ownService), ` -i "-o" "DenyUsers=a\x09root" "-o" "AllowUsers=corp\\jos\xc3\xa9"`+"\n"; !strings.Contains(got, want) {
		t.Errorf("the service is\n%s", got)
	}
	f.Exit(f.pid)
	f.SSHD(sshdPort, "-o", `DenyUsers=a\nroot`)
	for range 2 {
		if _, err := f.own.dial(t.Context()); err == nil || !strings.Contains(err.Error(), "can't tell which options") {
			t.Errorf("with a line break: %v", err)
		}
	}
	if f.warnings() != 1 {
		t.Errorf("logged %s", f.logs)
	}
}

// TestOwnSSHDUntold: once the options can't be told, those of the sshd
// before don't come back while none listens, only with one that can be told.
func TestOwnSSHDUntold(t *testing.T) {
	t.Parallel()
	for name, systemd := range map[string]bool{"systemd": true, "direct": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOwn(t, "-o", "Banner=/a")
			if systemd {
				f.systemd(t)
			}
			f.greet(t)
			listener := f.pid
			// What the agent starts.
			f.host.pid = f.SSHD(8022)
			f.child(f.host.pid)
			for range 2 {
				f.Exit(listener)
				f.greet(t) // None listens, and the options are known.
				untold := f.SSHD(sshdPort, "-o", "ForceCommand=internal-sftp -R")
				for _, listens := range []bool{true, false} {
					if !listens {
						f.Exit(untold)
					}
					if _, err := f.own.dial(t.Context()); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("(pid %d)", untold)) {
						t.Errorf("listens %v: %v", listens, err)
					}
				}
				listener = f.SSHD(sshdPort, "-o", "Banner=/b")
				f.greet(t)
			}
		})
	}
}

// TestOwnSSHDUntoldGone: a second sshd whose options can't be told came and
// went, so those of the first count again, also once that is stopped.
func TestOwnSSHDUntoldGone(t *testing.T) {
	t.Parallel()
	f := newOwn(t, "-o", "Banner=/a")
	first := f.pid
	// What the agent starts.
	f.host.pid = f.SSHD(8022)
	f.child(f.host.pid)
	f.greet(t)
	second := f.SSHD(sshdPort, "-o", "ForceCommand=internal-sftp -R")
	if _, err := f.own.dial(t.Context()); err == nil || !strings.Contains(err.Error(), "can't tell which options") {
		t.Errorf("with the second: %v", err)
	}
	f.Exit(second)
	f.Listen(f.host.pid, 8022) // The kernel's table no longer has its socket.
	f.greet(t)
	f.Exit(first)
	f.greet(t)
	if got := f.host.started[2]; !slices.Equal(got[1:], []string{"-i", "-o", "Banner=/a"}) {
		t.Errorf("started %q", got)
	}
}

// TestOwnSSHDEnding: an sshd that is ending has no command line for a
// moment, which doesn't count as one without options.
func TestOwnSSHDEnding(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		opts  []string
		first bool   // whether the agent saw it before it was ending
		want  string // why the gateway's sshd isn't started
	}{
		"known":           {[]string{"-o", "DenyUsers=root"}, true, ""},
		"can't be told":   {[]string{"-o", "ForceCommand=internal-sftp -R", "-o", "DenyUsers=root"}, true, "can't tell which options"},
		"not seen before": {[]string{"-o", "DenyUsers=root"}, false, "sees no sshd"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOwn(t, tc.opts...)
			listener := f.pid
			f.host.pid = f.SSHD(8022)
			f.child(f.host.pid)
			dial := func(when string) {
				t.Helper()
				if tc.want == "" {
					f.greet(t)
				} else if _, err := f.own.dial(t.Context()); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s: %v", when, err)
				}
			}
			if tc.first {
				dial("running")
			}
			f.Listen(listener, sshdPort) // It read its settings again.
			f.Write(procPath(listener, "cmdline"), "")
			dial("ending")
			f.Exit(listener)
			dial("gone")
			for _, got := range f.host.started {
				if !slices.Equal(got[1:], append([]string{"-i"}, tc.opts...)) {
					t.Errorf("started %q", got)
				}
			}
			if want := min(len(tc.want), 1); f.warnings() != want {
				t.Errorf("logged %s", f.logs)
			}
		})
	}
}

func TestOwnSSHDPrivate(t *testing.T) {
	t.Parallel()
	args := []string{"-D", "-f", "/etc/other", "-o", `Banner=a "%h$b\\`}
	f := newOwn(t, args...)
	f.systemd(t)
	ran := func(want ...string) {
		t.Helper()
		got := slices.DeleteFunc(f.Ran(), func(c string) bool {
			return !strings.HasPrefix(c, "systemctl") || c == "systemctl --version" || strings.HasPrefix(c, "systemctl show")
		})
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
	ran(reload, restart, active, reload, restart)

	// One that nothing answers on is set up again.
	f.own.connect = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") }
	if _, err := f.own.dial(context.Background()); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("without a listener: %v", err)
	}
	f.own.connect = connect
	f.greet(t)
	ran(reload, restart, active, reload, restart, reload, restart)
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
		"reload":    {func(f *ownFixture) { f.reload = errors.New("exit status 1") }, func(f *ownFixture) { f.reload = nil }, "no reply"},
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
			before := len(f.Ran())
			f.greet(t)
			// Whatever failed, systemd reads the units before it starts one.
			ran := f.Ran()[before:]
			if i := slices.Index(ran, "systemctl daemon-reload"); i < 0 || i > slices.Index(ran, "systemctl restart "+ownSocket) {
				t.Errorf("ran %q", ran)
			}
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

// TestOwnSSHDLeft: what is left of a connection after it closed ends, first
// the user's process, and the monitor when it stays all the same.
func TestOwnSSHDLeft(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		// unknown is a connection whose monitor the search didn't find.
		unknown, stays bool
	}{"its user's process": {}, "unknown before": {unknown: true}, "the monitor": {stays: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFakeSSHD(t)
			ended := make(chan int, 4)
			ends := f.OnKill
			f.OnKill = func(pid int, sig syscall.Signal) {
				if tc.stays {
					f.Exit(pid)
				} else {
					ends(pid, sig)
				}
				ended <- pid
			}
			other, otherUser, _ := f.gateway(5000)
			monitor, user, c := f.gateway(4000)
			// What the session runs has the name of sshd's too, for a moment.
			f.process("sshd-session", user, fakeUID, "sshd-session: alice", -1)
			c.own = newOwnSSHD(f.g.sys, t.TempDir(), f.clk, slog.New(slog.NewTextHandler(f.logs, nil)), nil)
			if tc.unknown {
				f.g.mu.Lock()
				f.g.unknown[c], c.monitor = true, procID{}
				f.g.mu.Unlock()
				f.put(monitor, "sshd-session", f.listener, 0, "1", "sshd-session: alice [priv]", monitor-1+100000)
			}
			_ = c.Close()
			f.waiting()
			f.clk.Advance(ownLeft)
			if pid := <-ended; pid != user {
				t.Errorf("ended %d first, not %d", pid, user)
			}
			f.waiting()
			f.clk.Advance(ownLeft)
			want := []string{fmt.Sprintf("kill killed %d", user)}
			if tc.stays {
				if pid := <-ended; pid != monitor {
					t.Errorf("then ended %d, not %d", pid, monitor)
				}
				want = append(want, fmt.Sprintf("kill killed %d", monitor))
			}
			if got := f.Ran(); !slices.Equal(got, want) {
				t.Errorf("sent %q, want %q", got, want)
			}
			for _, pid := range []int{other, otherUser} {
				if _, ok := readSSHD(f.g.sys, pid); !ok {
					t.Errorf("another connection's %d is gone", pid)
				}
			}
		})
	}
}

// TestOwnSSHDCloses: root's sshd that no user's process keeps, as while PAM
// closes a session slowly, has minutes to end.
func TestOwnSSHDCloses(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	monitor, user, c := f.gateway(4000)
	c.own = newOwnSSHD(f.g.sys, t.TempDir(), f.clk, slog.New(slog.NewTextHandler(f.logs, nil)), nil)
	ended := make(chan int, 1)
	f.OnKill = func(pid int, _ syscall.Signal) { ended <- pid }
	f.Exit(user)
	_ = c.Close()
	f.waiting()
	f.clk.Advance(ownLeft)
	f.waiting()
	f.clk.Advance((ownCloses - 1) * ownLeft)
	if got := f.Ran(); len(got) > 0 || f.clk.Waiters() != 1 {
		t.Errorf("sent %q", got)
	}
	f.clk.Advance(ownLeft)
	if pid := <-ended; pid != monitor {
		t.Errorf("ended %d, not %d", pid, monitor)
	}
}

// TestOwnSSHDSweep: an agent has what the one before it left end, once.
func TestOwnSSHDSweep(t *testing.T) {
	t.Parallel()
	f := newOwn(t)
	f.systemd(t)
	proc := func(pid, uid int, name string) {
		dir := "/proc/" + strconv.Itoa(pid)
		f.Write(dir+"/stat", fmt.Sprintf("%d (%s) S 1 1 1 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 7 1 1\n", pid, name))
		f.Write(dir+"/status", fmt.Sprintf("Uid:\t%d\t%d\n", uid, uid))
	}
	proc(3001, 0, "sshd-session")
	proc(3002, 0, "bash")
	proc(3003, 7, "sshd")
	f.shows = "3001\n\n3002\n\n3003\n\n0\n\n3004\n"
	ended := make(chan int, 4)
	f.OnKill = func(pid int, _ syscall.Signal) { f.Exit(pid); ended <- pid }
	f.greet(t)
	f.greet(t)
	for range 2 {
		if err := f.clk.BlockUntil(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		if n := f.clk.Waiters(); n != 1 {
			t.Errorf("%d are to end", n)
		}
		f.clk.Advance(ownCloses * ownLeft)
	}
	if pid := <-ended; pid != 3001 {
		t.Errorf("ended %d", pid)
	}
}

// TestOwnSSHDLimits: the agent says once which settings of the listener's
// service don't reach the gateway's logins.
func TestOwnSSHDLimits(t *testing.T) {
	t.Parallel()
	const own = "/etc/systemd/system/ssh.service.d/limits.conf"
	for name, tc := range map[string]struct {
		cgroup, shows string
		want          int
	}{
		"an admin's":   {"0::/system.slice/ssh.service\n", "/usr/lib/systemd/system/ssh.service\n/usr/lib/systemd/system/service.d/a.conf " + own + "\n", 1},
		"the system's": {"0::/system.slice/ssh.service\n", "/usr/lib/systemd/system/ssh.service\n\n", 0},
		"no service":   {"0::/user.slice\n", own + "\n", 0},
		"unread":       {"", own + "\n", 0},
	} {
		f := newOwn(t)
		f.systemd(t)
		if tc.cgroup != "" {
			f.Write("/proc/"+strconv.Itoa(f.pid)+"/cgroup", tc.cgroup)
		}
		f.shows = tc.shows
		f.greet(t)
		f.greet(t)
		if n := strings.Count(f.logs.String(), own); n != tc.want || f.warnings() != tc.want {
			t.Errorf("%s: logged %s", name, f.logs)
		}
	}
}

// TestOwnSSHDLog: an sshd that the agent starts logs to a file of the
// agent's when the listener does to its stderr.
func TestOwnSSHDLog(t *testing.T) {
	t.Parallel()
	f := newOwn(t, "-D", "-e")
	name := filepath.Join(f.own.steps.stateDir, ownLogName)
	if err := os.WriteFile(name, make([]byte, maxSSHDLog+1), 0o600); err != nil {
		t.Fatal(err)
	}
	f.greet(t)
	if got := f.host.started[0]; !slices.Equal(got[1:], []string{"-i", "-E", name}) {
		t.Errorf("started %q", got)
	}
	if fi, err := os.Stat(name); err != nil || fi.Size() != 0 {
		t.Errorf("a log that is too long is left: %v, %v", fi, err)
	}
	f = newOwn(t, "-D", "-e", "-E", "/var/log/s")
	f.greet(t)
	if got := f.host.started[0]; !slices.Equal(got[1:], []string{"-i", "-E", "/var/log/s"}) {
		t.Errorf("with a log of its own started %q", got)
	}
}

// TestOwnSSHDRemove: the socket goes, and the unit of the sessions there
// are stays.
func TestOwnSSHDRemove(t *testing.T) {
	t.Parallel()
	f := newOwn(t)
	if err := f.own.remove(t.Context()); err != nil {
		t.Errorf("without systemd: %v", err)
	}
	f.systemd(t)
	f.greet(t)
	socket := ownUnitDir + "/" + ownSocket
	f.stop = errors.New("exit status 1")
	if err := f.own.remove(t.Context()); err == nil || f.Read(socket) == "" {
		t.Errorf("a socket that doesn't stop: %v, file %q", err, f.Read(socket))
	}
	f.stop, f.reload = nil, errors.New("exit status 1")
	if err := f.own.remove(t.Context()); err == nil || f.Read(socket) != "" {
		t.Errorf("a failed reload: %v, file %q", err, f.Read(socket))
	}
	// The reload is still owed.
	f.reload = nil
	before := len(f.Ran())
	if err := f.own.remove(t.Context()); err != nil || !slices.Equal(f.Ran()[before:], []string{"systemctl daemon-reload"}) {
		t.Errorf("then ran %q, %v", f.Ran()[before:], err)
	}
	f.greet(t)
	if err := f.own.remove(t.Context()); err != nil || f.Read(socket) != "" || f.Read(ownUnitDir+"/"+ownService) == "" {
		t.Errorf("removing left %q, %v", f.Read(socket), err)
	}
	ran := len(f.Ran())
	if err := f.own.remove(t.Context()); err != nil || len(f.Ran()) != ran {
		t.Errorf("removing again ran %q, %v", f.Ran()[ran:], err)
	}
	f.greet(t)
	f.RemoveAll(socket)
	f.Write(socket+"/x", "")
	if err := f.own.remove(t.Context()); err == nil {
		t.Error("removed a folder")
	}
}

// TestOwnSSHDTurnedOff: a login that waits while the setting is turned off
// doesn't put the socket back.
func TestOwnSSHDTurnedOff(t *testing.T) {
	t.Parallel()
	f := newOwn(t)
	f.systemd(t)
	asked := 0
	f.own.off = func() bool { asked++; return asked > 1 }
	if _, err := f.own.dial(t.Context()); !errors.Is(err, errOwnOff) {
		t.Errorf("failed with %v", err)
	}
	if asked != 2 || f.Read(ownUnitDir+"/"+ownSocket) != "" || f.warnings() != 0 {
		t.Errorf("asked %d times, ran %q, logged %s", asked, f.Ran(), f.logs)
	}
}

// TestHostSSHD: a registered host's connections go their own way only with
// its profile's gateway_sshd, and admins see why when that has no effect.
func TestHostSSHD(t *testing.T) {
	t.Parallel()
	f := newOwn(t)
	f.systemd(t)
	connect := f.own.connect
	e := newEnv(t, server.AgentLimits{})
	a := e.newAgentOn(t, filepath.Join(t.TempDir(), "s"), f.own.steps.sys)
	a.host.Store(true)
	own := a.direct.gateway.own
	own.host, own.connect = f.host, connect
	socket := ownUnitDir + "/" + ownSocket
	apply := func(on bool) {
		a.applyHostPlan(t.Context(), Identity{}, gen.AgentHostPlan{SshCaKeys: []string{testCAKey}, GatewaySshd: on})
	}
	if _, err := own.dial(t.Context()); !errors.Is(err, errOwnOff) {
		t.Errorf("before a plan: %v", err)
	}
	// What the agent says of sshd's penalties doesn't concern the gateway
	// then.
	f.Knows = "persourcepenaltyexemptlist none\n"
	f.Write(SSHDConfig, "PerSourcePenaltyExemptList 10.0.0.1\n"+f.Read(SSHDConfig))
	apply(false)
	if a.warned == "" || f.Read(socket) != "" {
		t.Errorf("off: warned %q, socket %q, logged %s", a.warned, f.Read(socket), e.agentLg)
	}
	apply(true)
	if a.warned != "" || f.Read(socket) == "" {
		t.Errorf("on: warned %q, socket %q", a.warned, f.Read(socket))
	}
	own.connect = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") }
	if why := a.hostSSHD(t.Context(), true); !strings.Contains(why, "gateway_sshd has no effect") || !strings.Contains(why, "refused") {
		t.Errorf("without an effect: %q", why)
	}
	apply(true)
	if a.warned == "" {
		t.Error("the penalties matter again")
	}
	f.stop = errors.New("exit status 1")
	apply(false)
	if !strings.Contains(e.agentLg.String(), "taking away the listener") {
		t.Errorf("logged %s", e.agentLg.String())
	}
	f.stop = nil
	apply(false)
	if _, err := own.dial(t.Context()); !errors.Is(err, errOwnOff) || f.Read(socket) != "" {
		t.Errorf("off again: %v, socket %q", err, f.Read(socket))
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

// TestAdoptPID1: an agent that is PID 1 is the parent of the listener and
// of the monitors whose listener is gone, and ends only the sshd that it
// started before an upgrade.
func TestAdoptPID1(t *testing.T) {
	t.Parallel()
	f := newOwn(t)
	ended := make(chan int, 4)
	f.OnKill = func(pid int, _ syscall.Signal) { f.Exit(pid); ended <- pid }
	proc := func(start string) int {
		pid := f.Process("sshd-session", "S")
		dir := "/proc/" + strconv.Itoa(pid)
		// Beyond any real pid, as adopt waits for it.
		f.RemoveAll(dir)
		pid += 1 << 30
		dir = "/proc/" + strconv.Itoa(pid)
		f.Write(dir+"/stat", fmt.Sprintf("%d (sshd-session) S %d 1 1 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 %s 1 1\n", pid, os.Getpid(), start))
		f.Write(dir+"/status", "Uid:\t0\t0\n")
		return pid
	}
	started, login, gone := proc("7"), proc("8"), proc("9")
	for _, pid := range []int{gone, started} {
		f.host.pid = pid
		f.greet(t)
		f.Exit(gone)
	}
	dir := f.own.steps.stateDir
	if b, err := os.ReadFile(filepath.Join(dir, ownStartedName)); err != nil || string(b) != fmt.Sprintf("%d 7\n", started) {
		t.Errorf("noted %q, %v", b, err)
	}
	f.next(t)
	f.own.steps.stateDir = dir
	if n := f.own.adopt(); n != 3 {
		t.Errorf("waits for %d", n)
	}
	if err := f.clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if n := f.clk.Waiters(); n != 1 {
		t.Errorf("%d are to end", n)
	}
	f.clk.Advance(ownLeft)
	if err := f.clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(ownCloses * ownLeft)
	if pid := <-ended; pid != started {
		t.Errorf("ended %d, not %d", pid, started)
	}
	for _, pid := range []int{f.pid, login} {
		if _, ok := readSSHD(f.own.steps.sys, pid); !ok {
			t.Errorf("%d is gone", pid)
		}
	}
}

// TestOwnSSHDNoteFails: without the note the connection goes on.
func TestOwnSSHDNoteFails(t *testing.T) {
	t.Parallel()
	f := newOwn(t)
	f.own.steps.stateDir = filepath.Join(t.TempDir(), "gone")
	f.greet(t)
	if !strings.Contains(f.logs.String(), "can't note") {
		t.Errorf("logged %s", f.logs)
	}
}
