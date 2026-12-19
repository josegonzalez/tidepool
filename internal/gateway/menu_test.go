package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/vms"
)

func TestMenuCreate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	key := e.key(e.admin)
	e.server(e.admin, "brave-otter", vms.StateRunning)
	e.servers.template("tpl1", "go-dev", "", "local", "remote")

	// prompt asks for a name; a bad one is explained, one in use is
	// refused.
	tm := shell(t, e.mustDial("ada", key))
	tm.expect("n to create a server")
	tm.send("n\r")
	tm.expect("Name (Enter for a generated one): ")
	tm.send("Bad_Name\r")
	tm.expect("A name is at most 32 lowercase letters")
	tm.send("brave-otter\r")
	tm.expect(`tidepool: you have a server named "brave-otter" already; connect to it with ssh brave-otter@<gateway>`)
	tm.status()
	// Three bad names close it.
	tm = shell(t, e.mustDial("ada", key))
	tm.expect("> ")
	tm.send("create\rA\rB\rC\r")
	tm.expect("closed without connecting")
	tm.status()
	// Quitting at the name closes it.
	tm = shell(t, e.mustDial("ada", key))
	tm.expect("> ")
	tm.send("new\r\x03")
	tm.expect("closed without connecting")
	tm.status()

	// Enter takes a generated name, then the region is asked.
	e.servers.set(func(f *fakeFleet) { f.nextID = "ffffffffffffffffffffffffff" })
	tm = shell(t, e.mustDial("ada", key))
	tm.expect("> ")
	tm.send("n\r\r")
	tm.expect("Regions of go-dev:")
	tm.send("\r")
	tm.expect(`Creating server "brave-otter"`)
	tm.send("\x03")
	tm.status()
	if _, created := e.servers.recorded(); len(created) != 1 || created[0] != (vms.CreateRequest{Template: "tpl1", Region: "local"}) {
		t.Errorf("created %+v", created)
	}
	// A new name is taken as it is.
	tm = shell(t, e.mustDial("ada", key))
	tm.expect("> ")
	tm.send("n\rcalm-heron\r")
	tm.expect("Regions of go-dev:")
	tm.send("q\r")
	tm.status()

	// create asks nothing.
	e.setConnect("create", "create")
	tm = shell(t, e.mustDial("ada", key))
	tm.expect("> ")
	tm.send("n\r")
	tm.expect("Creating server")
	tm.send("\x03")
	tm.status()
	if _, created := e.servers.recorded(); len(created) != 2 || created[1] != (vms.CreateRequest{Template: "tpl1"}) {
		t.Errorf("created %+v", created)
	}
	// refuse names the command.
	e.setConnect("refuse", "refuse")
	tm = shell(t, e.mustDial("ada", key))
	tm.expect("> ")
	tm.send("n\r")
	tm.expect("tidepool: servers aren't created through the gateway here; create one with `tidepool create`")
	tm.status()
	// The templates can't be read.
	e.setConnect("create", "create")
	e.servers.set(func(f *fakeFleet) { f.usableErr = errors.New("database is locked") })
	tm = shell(t, e.mustDial("ada", key))
	tm.expect("> ")
	tm.send("n\r")
	tm.expect("the gateway couldn't look up the server")
	tm.status()
}

func TestMenuPick(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.servers.template("tpl1", "go-dev", "refuse")
	e.servers.add(vms.VM{ID: "dddddddddddddddddddddddddd", OwnerID: vera.ID, Name: "held", State: vms.StateStopped, TemplateID: "tpl1"})
	e.serverID(vera, "eeeeeeeeeeeeeeeeeeeeeeeeee", "broken", vms.StateFailed)
	e.server(vera, "coming", vms.StatePending)

	pick := func(choice, want string) {
		t.Helper()
		tm := shell(t, e.mustDial("vera", key))
		tm.expect("> ")
		tm.send(choice + "\r")
		tm.expect(want)
		if want != "Waiting for server" {
			tm.status()
			return
		}
		e.servers.boot(vmID)
		tm.expect("is running; connecting.")
		_ = tm.in.Close()
		tm.status()
	}
	pick("held", "tidepool: server \"held\" is stopped; start it with `tidepool start held`")
	pick("broken", `tidepool: server "broken" failed: no reason was recorded; see its progress log with `+"`tidepool info eeeeeeeeeeeeeeeeeeeeeeeeee --events`")
	pick(vmID, "Waiting for server")
	// A server that went away meanwhile.
	e.servers.set(func(f *fakeFleet) { f.getErr = errors.New("database is locked") })
	pick("coming", "the gateway couldn't look up the server")
	e.servers.set(func(f *fakeFleet) { f.getErr = nil })
	// A name that isn't a server is not a choice; neither is one the
	// list can't find.
	tm := shell(t, e.mustDial("vera", key))
	tm.expect("> ")
	tm.send("nothing-here\r")
	tm.expect(`"nothing-here" is not a choice.`)
	// The menu lists the servers again before it reads the next answer:
	// wait for its prompt, so the list fails at the lookup, not there.
	eventually(t, "the next prompt", func() bool {
		_, after, ok := strings.Cut(tm.out.String(), `"nothing-here" is not a choice.`)
		return ok && strings.Contains(after, "> ")
	})
	e.servers.set(func(f *fakeFleet) { f.err = errors.New("database is locked") })
	tm.send("coming\r")
	tm.expect("the gateway couldn't look up the server")
	tm.status()
}

func TestFirstSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateBootstrapping)

	// The requests before the shell reach the server once it is
	// running, with the last window size; requests while the flow runs
	// are answered by the gateway.
	c := e.mustDial("brave-otter", key)
	tm := open(t, c, true)
	if err := tm.s.Setenv("LANG", "C"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := tm.s.SendRequest("x11-req", true, nil); ok {
		t.Error("x11-req accepted")
	}
	if err := tm.s.WindowChange(30, 100); err != nil {
		t.Fatal(err)
	}
	if err := tm.s.Shell(); err != nil {
		t.Fatal(err)
	}
	go func() { tm.done <- tm.s.Wait() }()
	tm.expect("Waiting for server")
	if err := tm.s.WindowChange(40, 120); err != nil {
		t.Fatal(err)
	}
	if ok, _ := tm.s.SendRequest("env", true, ssh.Marshal(struct{ Name, Value string }{"A", "b"})); ok {
		t.Error("an env request after the shell was accepted")
	}
	e.servers.boot(vmID)
	tm.expect("is running; connecting.")
	tm.send("typed\r")
	tm.expect("typed")
	_ = tm.in.Close()
	tm.status()
	_, requests, _ := e.sshd.recorded()
	if !slices.Equal(requests, []string{"pty-req", "env", "window-change", "shell"}) {
		t.Errorf("sshd saw %q", requests)
	}

	// A pty-req that doesn't parse is refused, and too many env
	// requests are dropped; without a PTY the progress is on stderr.
	e.servers.setState(vmID, vms.StateBootstrapping, "")
	tm = open(t, e.mustDial("brave-otter", key), false)
	if ok, _ := tm.s.SendRequest("pty-req", true, []byte("junk")); ok {
		t.Error("a bad pty-req was accepted")
	}
	refused := 0
	for i := range maxSetup + 1 {
		if ok, _ := tm.s.SendRequest("env", true, ssh.Marshal(struct{ Name, Value string }{fmt.Sprint("V", i), "x"})); !ok {
			refused++
		}
	}
	if refused != 1 {
		t.Errorf("%d env requests refused", refused)
	}
	if err := tm.s.Shell(); err != nil {
		t.Fatal(err)
	}
	go func() { tm.done <- tm.s.Wait() }()
	eventually(t, "the progress on stderr", func() bool { return strings.Contains(tm.err.String(), "Waiting for server") })

	// The server refusing the session, or the shell, is told.
	e.sshd.mu.Lock()
	e.sshd.rejectSessions = true
	e.sshd.mu.Unlock()
	tm2 := command(t, e.mustDial("brave-otter", key), "whoami")
	tm2.expect("Waiting for server")
	e.servers.boot(vmID)
	tm2.expect("tidepool: the server refused the session")
	if status := tm2.status(); status != 1 {
		t.Errorf("status %d", status)
	}
	tm.status()
	e.sshd.mu.Lock()
	e.sshd.rejectSessions, e.sshd.rejectShell = false, true
	e.sshd.mu.Unlock()
	e.servers.setState(vmID, vms.StateBootstrapping, "")
	tm2 = shell(t, e.mustDial("brave-otter", key))
	tm2.expect("Waiting for server")
	e.servers.boot(vmID)
	tm2.expect("tidepool: the server refused the session")
	tm2.status()
}

// TestFirstSessionBounds bounds what a first session may make the
// gateway hold while its flow runs: its requests' payloads, and the
// channels the client opens meanwhile.
func TestFirstSessionBounds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateBootstrapping)
	e.sshd.mu.Lock()
	e.sshd.rejectPTY = true
	e.sshd.mu.Unlock()

	c := e.mustDial("brave-otter", key)
	tm := open(t, c, true)
	env := func(name string, size int) bool {
		ok, _ := tm.s.SendRequest("env", true, ssh.Marshal(struct{ Name, Value string }{name, strings.Repeat("x", size)}))
		return ok
	}
	if !env("A", maxEnvBytes/2) || env("B", maxEnvBytes/2) || !env("C", 10) {
		t.Error("env requests weren't bounded by their bytes")
	}
	pty := ssh.Marshal(ptyReq{Term: "xterm", Columns: 80, Rows: 24})
	if ok, _ := tm.s.SendRequest("pty-req", true, pty); ok {
		t.Error("a second pty-req was accepted")
	}
	if ok, _ := tm.s.SendRequest("window-change", true, []byte("junk")); ok {
		t.Error("a window-change that doesn't parse was accepted")
	}
	if err := tm.s.Shell(); err != nil {
		t.Fatal(err)
	}
	go func() { tm.done <- tm.s.Wait() }()
	tm.expect("Waiting for server")
	if ok, _ := tm.s.SendRequest("window-change", true, []byte("junk")); ok {
		t.Error("a window-change that doesn't parse was accepted in the wait")
	}

	// Channels opened during the wait: forwarding is refused at once,
	// a few sessions wait for the server and more are refused.
	if _, err := c.Dial("tcp", "127.0.0.1:80"); err == nil || !strings.Contains(err.Error(), forwardingRefused) {
		t.Errorf("forwarding in the wait: %v", err)
	}
	type opened struct {
		s   *ssh.Session
		err error
	}
	sessions := make(chan opened, maxQueuedOpen+1)
	for range maxQueuedOpen + 1 {
		go func() {
			s, err := c.NewSession()
			sessions <- opened{s, err}
		}()
	}
	select {
	case o := <-sessions:
		if o.err == nil || !strings.Contains(o.err.Error(), "still connecting your first session") {
			t.Errorf("a session past the queue: %v", o.err)
		}
	case <-t.Context().Done():
		t.Fatal("no session was refused")
	}
	e.servers.boot(vmID)
	tm.expect("is running; connecting.")
	tm.expect("tidepool: the server refused a terminal")
	for range maxQueuedOpen {
		o := <-sessions
		if o.err != nil {
			t.Fatalf("a queued session: %v", o.err)
		}
		if out, err := o.s.Output("whoami"); err != nil || string(out) != vms.Login(vera.Username, vera.UID)+"\n" {
			t.Errorf("a queued session: %q, %v", out, err)
		}
	}
	_ = tm.in.Close()
	tm.status()
	_, requests, _ := e.sshd.recorded()
	if n := strings.Count(strings.Join(requests, " "), "env"); n != 2 {
		t.Errorf("sshd saw %d env requests: %q", n, requests)
	}

	// An oversized pty-req is refused.
	e.servers.setState(vmID, vms.StateBootstrapping, "")
	tm = open(t, e.mustDial("brave-otter", key), false)
	big := ssh.Marshal(ptyReq{Term: "xterm", Modes: strings.Repeat("x", maxPTYBytes)})
	if ok, _ := tm.s.SendRequest("pty-req", true, big); ok {
		t.Error("an oversized pty-req was accepted")
	}
	_ = tm.s.Close()
}

func TestFirstSessionMissing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)

	// A session that closes before its shell, or that asks for no
	// shell in time, ends the connection.
	c := e.mustDial("vera", key)
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	_ = c.Wait()
	c = e.mustDial("vera", key)
	tm := open(t, c, true)
	e.waitTimerAfterAuth(vera.ID)
	eventually(t, "the session timeout", func() bool {
		e.clock.Advance(DefaultRefusalTimeout)
		return e.gw.Conns() == 0
	})
	_ = tm
	e.waitAudited("gateway.refuse failure no_session vera ")

	// The client closing its input at the menu closes it.
	tm = shell(t, e.mustDial("vera", key))
	tm.expect("> ")
	_ = tm.in.Close()
	tm.expect("closed without connecting")
	tm.status()
}

func TestWaitDropped(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StatePending)
	// A tiny buffer drops the gateway's subscription when lines come
	// faster than it shows them; it reads the log again.
	e.servers.hub = events.New(events.Options{Clock: e.clock, Buffer: 1})
	tm := command(t, e.mustDial("brave-otter", key), "whoami")
	tm.expect("Waiting for server")
	for i := range 200 {
		e.servers.line(vmID, vms.Event{Kind: "note", Detail: fmt.Sprint("line ", i)})
	}
	e.servers.boot(vmID)
	if status := tm.status(); status != 0 {
		t.Fatalf("status %d", status)
	}
	for i := range 200 {
		if !strings.Contains(tm.err.String(), fmt.Sprintf("line %d\n", i)) {
			t.Fatalf("line %d is missing", i)
		}
	}
	// The server can't be read again.
	e.servers.setState(vmID, vms.StateBootstrapping, "")
	e.servers.set(func(f *fakeFleet) { f.getErr = errors.New("database is locked") })
	_, errOut, _ := run(t, e.mustDial("brave-otter", key), "whoami")
	if !strings.Contains(errOut, "the gateway couldn't look up the server") {
		t.Errorf("stderr %q", errOut)
	}
}

func TestLookups(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.serverID(vera, "dddddddddddddddddddddddddd", "gone", vms.StateTerminated)
	e.serverID(vera, "eeeeeeeeeeeeeeeeeeeeeeeeee", "busted", vms.StateFailed)
	e.servers.set(func(f *fakeFleet) { f.list[1].Error = "the provider said no" })
	for addr, want := range map[string]string{
		"dddddddddddddddddddddddddd": `you have no server with the id "dddddddddddddddddddddddddd"`,
		"busted":                     `server "busted" failed: the provider said no; see its progress log`,
	} {
		_, errOut, _ := run(t, e.mustDial(addr, key), "whoami")
		if !strings.Contains(errOut, want) {
			t.Errorf("%s: stderr %q", addr, errOut)
		}
	}
	e.servers.set(func(f *fakeFleet) { f.getErr = errors.New("database is locked") })
	_, errOut, _ := run(t, e.mustDial("eeeeeeeeeeeeeeeeeeeeeeeeee", key), "whoami")
	if !strings.Contains(errOut, "the gateway couldn't look up the server") {
		t.Errorf("stderr %q", errOut)
	}
}

func TestTerm(t *testing.T) {
	t.Parallel()
	var out strings.Builder
	plain := newTerm(&out, nil, false, "", clock.NewFake(start), DefaultIdleTimeout)
	plain.Line("a %d", 1)
	if out.String() != "a 1\n" || plain.State("running", 9) != "running  " {
		t.Errorf("plain: %q, %q", out.String(), plain.State("running", 9))
	}
	if _, err := plain.ReadLine(context.Background(), "> "); !errors.Is(err, errInputClosed) {
		t.Errorf("ReadLine without input = %v", err)
	}
	if plain.keys() != nil {
		t.Error("keys without input")
	}
	dumb := newTerm(&out, nil, true, "dumb", clock.NewFake(start), DefaultIdleTimeout)
	if dumb.State("failed", 0) != "failed" {
		t.Errorf("dumb: %q", dumb.State("failed", 0))
	}
	xterm := newTerm(&out, nil, true, "xterm", clock.NewFake(start), DefaultIdleTimeout)
	if got := xterm.State("bootstrapping", 0); got != "\x1b[33mbootstrapping\x1b[0m" {
		t.Errorf("xterm: %q", got)
	}

	// A context that ends stops ReadLine.
	r, w := io.Pipe()
	defer func() { _ = w.Close() }()
	in := startInput(r)
	defer in.close()
	tm := newTerm(io.Discard, in, true, "xterm", clock.NewFake(start), DefaultIdleTimeout)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := tm.ReadLine(ctx, "> "); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadLine = %v", err)
	}
	// Input the reader didn't take stops when closed.
	go func() { _, _ = w.Write([]byte("x")) }()
	in.close()
	if n, ok := number("12345"); ok {
		t.Errorf("number(12345) = %d", n)
	}
	if _, ok := number("1x"); ok {
		t.Error("number(1x) ok")
	}
	if got := printable("a\x00b\u0085c\xff\u202ed\u200be"); got != "a?b?c??d?e" {
		t.Errorf("printable = %q", got)
	}
}

// TestReadLineBounds gives up on an escape sequence that runs long, and
// counts the idle time from the last keystroke the line took.
func TestReadLineBounds(t *testing.T) {
	t.Parallel()
	r, w := io.Pipe()
	defer func() { _ = w.Close() }()
	in := startInput(r)
	defer in.close()
	clk := clock.NewFake(start)
	tm := newTerm(io.Discard, in, true, "xterm", clk, DefaultIdleTimeout)
	type result struct {
		line string
		err  error
	}
	read := func() chan result {
		done := make(chan result, 1)
		go func() {
			line, err := tm.ReadLine(t.Context(), "> ")
			done <- result{line, err}
		}()
		if err := clk.BlockUntil(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		return done
	}
	write := func(s string) {
		if _, err := io.WriteString(w, s); err != nil {
			t.Fatal(err)
		}
	}

	done := read()
	write("\x1b[" + strings.Repeat("1", maxEscape+3) + "\r")
	if res := <-done; res.err != nil || res.line != "111" {
		t.Errorf("a long escape sequence = %q, %v", res.line, res.err)
	}

	// Keystrokes the line ignores don't hold off the idle timeout. Each
	// write returns once the one before it was taken, so the first two
	// were read before the clock moves on.
	done = read()
	clk.Advance(DefaultIdleTimeout / 2)
	write("\x1b[A")
	write("\x7f")
	write("\x1b[B")
	clk.Advance(DefaultIdleTimeout / 2)
	if res := <-done; !errors.Is(res.err, errIdle) {
		t.Errorf("ignored keystrokes = %q, %v", res.line, res.err)
	}
	// Keystrokes it takes do.
	in.rest = nil
	done = read()
	clk.Advance(DefaultIdleTimeout / 2)
	write("a")
	write("b")
	write("c")
	clk.Advance(DefaultIdleTimeout / 2)
	write("\r")
	if res := <-done; res.err != nil || res.line != "abc" {
		t.Errorf("typed keystrokes = %q, %v", res.line, res.err)
	}
}

// TestWaitTypedAhead treats a Ctrl-C typed with the menu's answer as
// typed during the wait.
func TestWaitTypedAhead(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateBootstrapping)
	tm := shell(t, e.mustDial("vera", e.key(vera)))
	tm.expect("brave-otter")
	tm.send("1\r\x03")
	tm.expect(`stopped waiting; server "brave-otter" goes on`)
	if status := tm.status(); status != 1 {
		t.Errorf("status %d", status)
	}
}

func TestConnectorDefaults(t *testing.T) {
	t.Parallel()
	if Connector(ConnectOptions{}) == nil {
		t.Error("no resolver")
	}
}
