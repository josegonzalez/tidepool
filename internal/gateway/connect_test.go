package gateway

import (
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// buffer is a strings.Builder safe for a session's writer goroutine.
type buffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// term is a client session through the gateway, with or without a PTY.
type term struct {
	t    *testing.T
	s    *ssh.Session
	in   io.WriteCloser
	out  buffer
	err  buffer
	done chan error
}

// shell opens a session with a PTY and a shell on c.
func shell(t *testing.T, c *ssh.Client) *term {
	t.Helper()
	tm := open(t, c, true)
	if err := tm.s.Shell(); err != nil {
		t.Fatal(err)
	}
	go func() { tm.done <- tm.s.Wait() }()
	return tm
}

// command runs cmd in a session without a PTY on c.
func command(t *testing.T, c *ssh.Client, cmd string) *term {
	t.Helper()
	tm := open(t, c, false)
	if err := tm.s.Start(cmd); err != nil {
		t.Fatal(err)
	}
	go func() { tm.done <- tm.s.Wait() }()
	return tm
}

func open(t *testing.T, c *ssh.Client, pty bool) *term {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	tm := &term{t: t, s: s, done: make(chan error, 1)}
	s.Stdout, s.Stderr = &tm.out, &tm.err
	if tm.in, err = s.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if pty {
		if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
			t.Fatal(err)
		}
	}
	return tm
}

// expect waits for the session's output, stdout and stderr, to hold
// want.
func (tm *term) expect(want string) {
	tm.t.Helper()
	eventually(tm.t, "output "+want, func() bool { return strings.Contains(tm.out.String()+tm.err.String(), want) })
}

// send types s.
func (tm *term) send(s string) {
	tm.t.Helper()
	if _, err := io.WriteString(tm.in, s); err != nil {
		tm.t.Fatal(err)
	}
}

// status waits for the session to end and returns its exit status.
func (tm *term) status() int {
	tm.t.Helper()
	err := recv(tm.t, "the session's end", tm.done)
	var ee *ssh.ExitError
	switch {
	case errors.As(err, &ee):
		return ee.ExitStatus()
	case err != nil:
		tm.t.Fatalf("session: %v (stdout %q, stderr %q)", err, tm.out.String(), tm.err.String())
	}
	return 0
}

// boot makes the fake's server running, with a progress line first.
func (f *fakeFleet) boot(id string) {
	f.line(id, vms.Event{Kind: "step", Step: "sshd", Status: "ok"})
	f.setState(id, vms.StateRunning, "")
}

// connectDetails returns the details of the gateway.connect entries.
func (e *env) connectDetails() []string {
	e.t.Helper()
	return e.detailsOf("gateway.connect")
}

// detailsOf returns the details of the entries of an action.
func (e *env) detailsOf(action string) []string {
	e.t.Helper()
	e.rec.Flush()
	rows, err := e.st.ReadDB().Query(`SELECT coalesce(details, '') FROM audit_events WHERE action = ? ORDER BY id`, action)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

func TestAddressForms(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	login := vms.Login(vera.Username, vera.UID)
	for _, addr := range []string{"brave-otter", vmID, "vera+brave-otter", login + "+" + vmID} {
		out, errOut, status := run(t, e.mustDial(addr, key), "whoami")
		if status != 0 || out != login+"\n" {
			t.Errorf("%s: whoami = %q, %q, %d", addr, out, errOut, status)
		}
	}
	for addr, want := range map[string]string{
		"bo+brave-otter":             `no server "bo+brave-otter" that you can reach; connect to your own as <server> or vera+<server>`,
		"vera+":                      "name a server to connect to",
		"bbbbbbbbbbbbbbbbbbbbbbbbbb": `you have no server with the id "bbbbbbbbbbbbbbbbbbbbbbbbbb"`,
	} {
		_, errOut, status := run(t, e.mustDial(addr, key), "whoami")
		if status != 1 || !strings.HasPrefix(errOut, "tidepool: "+want) {
			t.Errorf("%s: stderr %q, status %d", addr, errOut, status)
		}
	}
	// A server that is stopping or terminating is refused with where to
	// read why.
	e.serverID(vera, "ssssssssssssssssssssssssss", "slow-fox", vms.StateStopping)
	e.serverID(vera, "tttttttttttttttttttttttttt", "gone-fox", vms.StateTerminating)
	for addr, want := range map[string]string{
		"slow-fox": `server "slow-fox" is stopping; it must be running to connect; see its progress log with ` +
			"`tidepool info ssssssssssssssssssssssssss --events`",
		"gone-fox": `server "gone-fox" is terminating; it must be running to connect; see its progress log with ` +
			"`tidepool info tttttttttttttttttttttttttt --events`",
	} {
		_, errOut, status := run(t, e.mustDial(addr, key), "whoami")
		if status != 1 || !strings.HasPrefix(errOut, "tidepool: "+want) {
			t.Errorf("%s: stderr %q, status %d", addr, errOut, status)
		}
	}
	// Another user's server, by its id, isn't reachable.
	bo := e.user("bo", auth.RoleDeveloper)
	if _, errOut, status := run(t, e.mustDial(vmID, e.key(bo)), "whoami"); status != 1 ||
		!strings.Contains(errOut, "you have no server with the id") {
		t.Errorf("bo by id: %q %d", errOut, status)
	}
}

func TestAddressParsing(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want address
		code string
	}{
		{"", address{self: true}, ""},
		{"jose", address{ref: "jose", self: true}, ""},
		{"u10000", address{ref: "u10000", self: true}, ""},
		{"Jose.D", address{}, CodeNoServer},
		{"jose+", address{self: true}, ""},
		{"jose+web", address{ref: "web"}, ""},
		{"u10000+" + vmID, address{ref: vmID, id: true}, ""},
		{"bob+web", address{ref: "web", owner: "bob"}, ""},
		{"bob+" + vmID, address{ref: vmID, id: true, owner: "bob"}, ""},
		{"bob+Web.", address{}, CodeNoServer},
		{"+web", address{}, CodeNoServer},
		{"web-", address{}, CodeNoServer},
	}
	for _, c := range cases {
		got, err := parseAddress(c.in, "jose", "u10000")
		r := &Refusal{}
		switch {
		case c.code != "" && (!errors.As(err, &r) || r.Code != c.code):
			t.Errorf("%q: %v, want %s", c.in, err, c.code)
		case c.code == "" && (err != nil || got != c.want):
			t.Errorf("%q = %+v, %v; want %+v", c.in, got, err, c.want)
		}
	}
	// A username that isn't a server name still names the user.
	if got, err := parseAddress("Jose.D", "Jose.D", "u1"); err != nil || !got.self || got.ref != "" {
		t.Errorf("Jose.D = %+v, %v", got, err)
	}
	// A username may hold a "+": it is matched whole, and cut off whole.
	plus := []struct {
		in   string
		want address
	}{
		{"a+b", address{self: true}},
		{"a+b+", address{self: true}},
		{"a+b+web", address{ref: "web"}},
		{"u1+web", address{ref: "web"}},
	}
	for _, c := range plus {
		if got, err := parseAddress(c.in, "a+b", "u1"); err != nil || got != c.want {
			t.Errorf("%q for a+b = %+v, %v; want %+v", c.in, got, err, c.want)
		}
	}
	// Another user's name before the "+" names a server shared with
	// the caller.
	if got, err := parseAddress("a+web", "a+b", "u1"); err != nil || got != (address{ref: "web", owner: "a"}) {
		t.Errorf("a+web for a+b = %+v, %v", got, err)
	}
	// A username shaped like an id names the user, not a server by id.
	if got, err := parseAddress(vmID, vmID, "u1"); err != nil || !got.self || got.id {
		t.Errorf("%s for itself = %+v, %v", vmID, got, err)
	}
}

func TestMenu(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) { c.maxListed = 2 })
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.serverID(vera, "dddddddddddddddddddddddddd", "old-one", vms.StateFailed)
	e.server(vera, "brave-otter", vms.StateRunning)
	e.serverID(vera, "eeeeeeeeeeeeeeeeeeeeeeeeee", "calm-heron", vms.StateStopped)

	tm := shell(t, e.mustDial("vera", key))
	tm.expect("tidepool: servers of vera")
	tm.expect("and more, not listed")
	if strings.Contains(tm.out.String(), "old-one") {
		t.Error("the menu listed more than MaxListed servers")
	}
	// The state is in its color on a terminal that has them.
	tm.expect("\x1b[90mstopped\x1b[0m")
	// Arrow keys are ignored, backspace and Ctrl-U erase, and a line
	// stops at MaxLine bytes.
	tm.send("\x1b[A\x1bOBx\x7f" + strings.Repeat("z", 80) + "\x15nope\r")
	tm.expect(`"nope" is not a choice.`)
	tm.send("9\r\n")
	tm.expect(`"9" is not a choice.`)
	tm.send("\r")
	tm.send("brave-otter\r")
	tm.expect("tidepool: server")
	// The proxied shell echoes what is typed now.
	tm.send("hello\r")
	tm.expect("hello")
	_ = tm.in.Close()
	if status := tm.status(); status != 0 {
		t.Errorf("status %d", status)
	}
	if d := e.connectDetails(); len(d) != 1 || !strings.Contains(d[0], `"connect":"menu"`) {
		t.Errorf("gateway.connect details %q", d)
	}

	// Picking by number reaches a server; a stopped one is started
	// without asking, even when on_stopped prompts.
	e.setConnect("prompt", "prompt")
	e.servers.set(func(f *fakeFleet) { f.onStart = func(v vms.VM) { e.servers.boot(v.ID) } })
	tm = shell(t, e.mustDial("vera", key))
	tm.expect("calm-heron")
	tm.send("1\r")
	tm.expect(`tidepool: Starting server "calm-heron"`)
	tm.expect("sshd ok")
	tm.expect(`tidepool: server "calm-heron" is running; connecting.`)
	_ = tm.in.Close()
	tm.status()
	if started, _ := e.servers.recorded(); !slices.Equal(started, []string{"eeeeeeeeeeeeeeeeeeeeeeeeee"}) {
		t.Errorf("started %q", started)
	}
}

func TestMenuRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)

	cases := []struct {
		name, keys, want string
	}{
		{"quit", "q\r", "tidepool: closed without connecting"},
		{"ctrl-c", "\x03", "tidepool: closed without connecting"},
		{"ctrl-d", "\x04", "tidepool: closed without connecting"},
		{"too many tries", strings.Repeat("x\r", menuTries), "tidepool: closed without connecting"},
	}
	for _, c := range cases {
		tm := shell(t, e.mustDial("vera", key))
		tm.expect("vera has no servers yet.")
		tm.send(c.keys)
		tm.expect(c.want)
		if status := tm.status(); status != 1 {
			t.Errorf("%s: status %d", c.name, status)
		}
	}
	// No keystroke for the idle timeout closes the menu.
	tm := shell(t, e.mustDial("vera", key))
	tm.expect("> ")
	e.advanceUntilRefused(CodeIdle, DefaultIdleTimeout)
	tm.expect("no answer for 5m0s; closing")
	if status := tm.status(); status != 1 {
		t.Errorf("idle: status %d", status)
	}
	e.waitAudited("gateway.refuse failure canceled vera ", "gateway.refuse failure idle_timeout vera ")
}

func TestMenuListFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	e.servers.set(func(f *fakeFleet) { f.err = errors.New("database is locked") })
	tm := shell(t, e.mustDial("vera", e.key(vera)))
	tm.expect("the gateway couldn't look up the server")
	if status := tm.status(); status != 1 {
		t.Errorf("status %d", status)
	}
}

func TestStartOnConnect(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateStopped)
	// The log of the server's earlier life isn't shown.
	e.servers.line(vmID, vms.Event{Kind: "step", Step: "old", Status: "ok"})
	e.servers.set(func(f *fakeFleet) {
		f.onStart = func(v vms.VM) {
			f.line(v.ID, vms.Event{Kind: "step", Step: "mount", Status: "failed", Detail: "retrying\x1b[2J"})
			f.line(v.ID, vms.Event{Kind: "state", Detail: "bootstrapping"})
			f.line(v.ID, vms.Event{Kind: "note"})
			f.boot(v.ID)
		}
	})
	// Without a PTY the progress goes to stderr and stdout stays the
	// command's.
	tm := command(t, e.mustDial("brave-otter", key), "whoami")
	if status := tm.status(); status != 0 {
		t.Fatalf("status %d, stderr %q", status, tm.err.String())
	}
	login := vms.Login(vera.Username, vera.UID)
	if tm.out.String() != login+"\n" {
		t.Errorf("stdout %q", tm.out.String())
	}
	errOut := tm.err.String()
	for _, want := range []string{`tidepool: Starting server "brave-otter"; its progress log follows.` + "\n",
		"  12:00:00  mount failed: retrying?[2J\n", "  12:00:00  bootstrapping\n", "  12:00:00  note\n", "  12:00:00  sshd ok\n",
		`tidepool: server "brave-otter" is running; connecting.` + "\n"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr %q lacks %q", errOut, want)
		}
	}
	if strings.Contains(errOut, "old ok") {
		t.Errorf("stderr %q shows the earlier log", errOut)
	}
	if d := e.connectDetails(); len(d) != 1 || !strings.Contains(d[0], `"connect":"start"`) {
		t.Errorf("gateway.connect details %q", d)
	}
}

func TestStartPrompt(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setConnect("prompt", "prompt")
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateStopped)

	// Without a PTY there is no one to ask.
	tm := command(t, e.mustDial("brave-otter", key), "whoami")
	if tm.status() != 1 || !strings.Contains(tm.err.String(),
		"tidepool: server \"brave-otter\" is stopped; start it with `tidepool start brave-otter`, or connect from a terminal to be asked") {
		t.Errorf("stderr %q", tm.err.String())
	}
	// No leaves it stopped; a wrong answer asks again.
	tm = shell(t, e.mustDial("brave-otter", key))
	tm.expect(`Server "brave-otter" is stopped. Start it? [Y/n] `)
	tm.send("maybe\r")
	tm.expect("Answer y or n.")
	tm.send("n\r")
	tm.expect(`tidepool: server "brave-otter" was left stopped`)
	tm.status()
	// q quits, and so do three answers that aren't yes or no.
	for _, keys := range []string{"q\r", "a\rb\rc\r"} {
		tm = shell(t, e.mustDial("brave-otter", key))
		tm.expect("Start it?")
		tm.send(keys)
		tm.expect("closed without connecting")
		tm.status()
	}
	if started, _ := e.servers.recorded(); len(started) != 0 {
		t.Fatalf("started %q", started)
	}
	// Enter starts it.
	e.servers.set(func(f *fakeFleet) { f.onStart = func(v vms.VM) { e.servers.boot(v.ID) } })
	tm = shell(t, e.mustDial("brave-otter", key))
	tm.expect("Start it?")
	tm.send("\r")
	tm.expect("is running; connecting.")
	tm.send("echoed\r")
	tm.expect("echoed")
	_ = tm.in.Close()
	tm.status()
	e.waitAudited("gateway.refuse failure needs_terminal vera "+vmID, "gateway.refuse failure canceled vera "+vmID,
		"gateway.connect success  vera "+vmID)
}

func TestStartTemplateOverride(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	e.servers.template("tpl1", "go-dev", "refuse")
	e.servers.add(vms.VM{ID: vmID, OwnerID: vera.ID, Name: "brave-otter", State: vms.StateStopped, TemplateID: "tpl1"})
	_, errOut, status := run(t, e.mustDial("brave-otter", e.key(vera)), "whoami")
	if status != 1 || !strings.HasPrefix(errOut, "tidepool: server \"brave-otter\" is stopped; start it with `tidepool start brave-otter`") {
		t.Errorf("stderr %q, status %d", errOut, status)
	}
}

func TestStartFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateStopped)

	e.servers.set(func(f *fakeFleet) { f.startErr = errors.New("database is locked") })
	_, errOut, _ := run(t, e.mustDial("brave-otter", key), "whoami")
	if !strings.Contains(errOut, `tidepool: the gateway couldn't start server "brave-otter"; try again in a moment`) {
		t.Errorf("stderr %q", errOut)
	}
	// A quota refuses it.
	e.servers.set(func(f *fakeFleet) {
		f.startErr = &quotas.ExceededError{Quota: quotas.Quota{Name: quotas.VMHours, Limit: 10}, Used: 10}
	})
	_, errOut, _ = run(t, e.mustDial("brave-otter", key), "whoami")
	if !strings.Contains(errOut, `tidepool: server "brave-otter" can't be started: you have used 10 of your 10 server hours this month`) {
		t.Errorf("stderr %q", errOut)
	}
	// A sync home that is being restored refuses it.
	e.servers.set(func(f *fakeFleet) { f.startErr = &vms.VolumeStateError{Problem: "your sync home is being restored"} })
	_, errOut, _ = run(t, e.mustDial("brave-otter", key), "whoami")
	if !strings.Contains(errOut, `tidepool: server "brave-otter" can't be started: your sync home is being restored`) {
		t.Errorf("stderr %q", errOut)
	}
	// A server another start beat is waited for, with the start's
	// quota warnings.
	e.servers.set(func(f *fakeFleet) {
		f.startErr, f.warnings = nil, []string{"you are past your quota of 1 concurrent servers"}
	})
	e.servers.set(func(f *fakeFleet) { f.raceTo = vms.StateBootstrapping })
	tm := command(t, e.mustDial("brave-otter", key), "whoami")
	tm.expect("Starting server")
	e.servers.boot(vmID)
	if status := tm.status(); status != 0 {
		t.Errorf("status %d", status)
	}
	e.servers.set(func(f *fakeFleet) { f.raceTo = "" })
	e.servers.setState(vmID, vms.StateStopped, "")
	tm = command(t, e.mustDial("brave-otter", key), "whoami")
	tm.expect("tidepool: quota warning: you are past your quota of 1 concurrent servers.")
	e.servers.boot(vmID)
	if status := tm.status(); status != 0 {
		t.Errorf("status %d", status)
	}
	e.servers.set(func(f *fakeFleet) { f.warnings = nil })
	// One that went elsewhere can't be started.
	e.servers.setState(vmID, vms.StateStopped, "")
	e.servers.set(func(f *fakeFleet) { f.raceTo = vms.StateStopping })
	_, errOut, _ = run(t, e.mustDial("brave-otter", key), "whoami")
	if !strings.Contains(errOut, "tidepool: server \"brave-otter\" can't be started now; check on it with `tidepool info "+vmID+"`") {
		t.Errorf("stderr %q", errOut)
	}
	// The log can't be read.
	e.servers.set(func(f *fakeFleet) { f.raceTo = "" })
	e.servers.setState(vmID, vms.StateStopped, "")
	e.servers.set(func(f *fakeFleet) { f.eventsErr = errors.New("database is locked") })
	_, errOut, _ = run(t, e.mustDial("brave-otter", key), "whoami")
	if !strings.Contains(errOut, "the gateway couldn't look up the server") {
		t.Errorf("stderr %q", errOut)
	}
}

func TestWait(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StatePending)
	e.servers.line(vmID, vms.Event{Kind: "state", Detail: "pending"})

	// The whole log of a server on its way is shown, then what comes.
	tm := command(t, e.mustDial("brave-otter", key), "whoami")
	tm.expect(`tidepool: Waiting for server "brave-otter"; its progress log follows.`)
	tm.expect("pending")
	e.servers.setState(vmID, vms.StateProvisioning, "")
	e.servers.line(vmID, vms.Event{Kind: "state", Detail: "provisioning"})
	tm.expect("provisioning")
	// A stale state change is ignored.
	e.servers.hub.Publish(vms.StreamState, vms.VM{ID: vmID, State: vms.StateFailed, UpdatedAt: start.Add(-1)})
	e.servers.boot(vmID)
	if status := tm.status(); status != 0 {
		t.Errorf("status %d, stderr %q", status, tm.err.String())
	}
	if d := e.connectDetails(); len(d) != 1 || !strings.Contains(d[0], `"connect":"wait"`) {
		t.Errorf("gateway.connect details %q", d)
	}

	// A server that fails, stops or is terminated ends the wait.
	for _, c := range []struct {
		state      vms.State
		errMsg     string
		want, code string
	}{
		{vms.StateFailed, strings.Repeat("e", 400), `server "brave-otter" failed: ` + strings.Repeat("e", maxErrorShown) + "...; see", CodeServerFailed},
		{vms.StateStopping, "", `server "brave-otter" was stopped before it was running; see its progress log`, CodeNotRunning},
		{vms.StateTerminating, "", `server "brave-otter" was terminated before it was running`, CodeNotRunning},
	} {
		e.servers.setState(vmID, vms.StateBootstrapping, "")
		tm := command(t, e.mustDial("brave-otter", key), "whoami")
		tm.expect("Waiting for server")
		e.servers.setState(vmID, c.state, c.errMsg)
		tm.expect("tidepool: " + c.want)
		if status := tm.status(); status != 1 {
			t.Errorf("%s: status %d", c.state, status)
		}
	}
}

func TestWaitEnds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateBootstrapping)

	// Ctrl-C on a PTY stops waiting; other keys are dropped.
	tm := shell(t, e.mustDial("brave-otter", key))
	tm.expect("Waiting for server")
	tm.send("ls\r")
	tm.send("\x03")
	tm.expect(`tidepool: stopped waiting; server "brave-otter" goes on, so connect again once it is running`)
	tm.status()

	// The wait gives up after WaitTimeout.
	tm = command(t, e.mustDial("brave-otter", key), "whoami")
	tm.expect("Waiting for server")
	e.advanceUntilRefused(CodeWaitTimeout, DefaultWaitTimeout)
	eventually(t, "the wait timeout", func() bool {
		return strings.Contains(tm.err.String(), "tidepool: server \"brave-otter\" is still bootstrapping after 15m0s; check on it with `tidepool info "+vmID+"`")
	})
	tm.status()

	// The client leaving ends the wait, and it is audited as closed.
	c := e.mustDial("brave-otter", key)
	tm = command(t, c, "whoami")
	tm.expect("Waiting for server")
	_ = c.Close()
	// Its session no longer counts against the user's.
	eventually(t, "the session to stop counting", func() bool {
		e.gw.mu.Lock()
		defer e.gw.mu.Unlock()
		return e.gw.userChannels[vera.ID] == 0
	})

	// The hub closing, as the server stops, ends it too.
	tm = command(t, e.mustDial("brave-otter", key), "whoami")
	tm.expect("Waiting for server")
	e.servers.hub.Close()
	tm.expect("the gateway couldn't look up the server")
	tm.status()
	e.waitAudited("gateway.refuse failure canceled vera "+vmID, "gateway.refuse failure wait_timeout vera "+vmID,
		"gateway.refuse failure connection_closed vera "+vmID, "gateway.refuse failure hop_failed vera "+vmID)
	// A closed hub refuses new waits at once.
	_, errOut, _ := run(t, e.mustDial("brave-otter", key), "whoami")
	if !strings.Contains(errOut, "the gateway couldn't look up the server") {
		t.Errorf("stderr %q", errOut)
	}
}

func TestCreateOnConnect(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setConnect("create", "create")
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	adminKey := e.key(e.admin)

	// No template the user may use.
	tm := shell(t, e.mustDial("new-one", key))
	tm.expect(`tidepool: you have no server named "new-one", and there is no template you may create one from; ask an admin for access to one`)
	tm.status()

	e.servers.template("tpl1", "go-dev", "", "local", "remote")
	// Without a PTY nothing is created.
	_, errOut, _ := run(t, e.mustDial("new-one", adminKey), "whoami")
	if !strings.Contains(errOut, "tidepool: you have no server named \"new-one\"; create it with `tidepool create new-one`, or connect from a terminal") {
		t.Errorf("stderr %q", errOut)
	}
	// With one template, it is used in its first region.
	e.servers.set(func(f *fakeFleet) {
		f.onCreate = func(v vms.VM) {
			f.line(v.ID, vms.Event{Kind: "state", Detail: "provisioning"})
			f.boot(v.ID)
		}
	})
	tm = shell(t, e.mustDial("new-one", adminKey))
	tm.expect(`tidepool: Creating server "new-one"; its progress log follows.`)
	tm.expect("is running; connecting.")
	_ = tm.in.Close()
	tm.status()
	_, created := e.servers.recorded()
	if len(created) != 1 || created[0] != (vms.CreateRequest{Name: "new-one", Template: "tpl1"}) {
		t.Errorf("created %+v", created)
	}
	if d := e.connectDetails(); len(d) != 1 || !strings.Contains(d[0], `"connect":"create"`) {
		t.Errorf("gateway.connect details %q", d)
	}

	// With several, the user picks one.
	e.servers.template("tpl2", "rust-dev", "")
	e.servers.set(func(f *fakeFleet) { f.nextID = "ffffffffffffffffffffffffff" })
	e.servers.set(func(f *fakeFleet) { f.onCreate = nil })
	tm = shell(t, e.mustDial("other-one", adminKey))
	tm.expect("Templates you may create from:")
	tm.expect(" 2  rust-dev")
	tm.send("7\r")
	tm.expect("Type a number from 1 to 2, or q to quit.")
	tm.send("2\r")
	tm.expect(`Creating server "other-one"`)
	tm.send("\x03")
	tm.status()
	if _, created := e.servers.recorded(); created[1].Template != "tpl2" {
		t.Errorf("created %+v", created[1])
	}
	// Quitting the picker creates nothing.
	tm = shell(t, e.mustDial("third-one", adminKey))
	tm.expect("Choose [1]: ")
	tm.send("q\r")
	tm.expect("closed without connecting")
	tm.status()
	// Without a PTY the command names the template to choose.
	_, errOut, _ = run(t, e.mustDial("third-one", adminKey), "whoami")
	if !strings.Contains(errOut, "`tidepool create third-one --template <template>`") {
		t.Errorf("stderr %q", errOut)
	}
	if _, created := e.servers.recorded(); len(created) != 2 {
		t.Errorf("created %+v", created)
	}
}

func TestCreatePrompt(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	adminKey := e.key(e.admin)
	e.servers.template("tpl1", "go-dev", "", "local", "remote")
	e.servers.set(func(f *fakeFleet) {
		f.onCreate = func(v vms.VM) { e.servers.boot(v.ID) }
	})
	// on_missing is prompt by default: confirm, then the region.
	tm := shell(t, e.mustDial("new-one", adminKey))
	tm.expect(`You have no server named "new-one". Create it? [Y/n] `)
	tm.send("y\r")
	tm.expect("Regions of go-dev:")
	tm.send("2\r")
	tm.expect("is running; connecting.")
	_ = tm.in.Close()
	tm.status()
	if _, created := e.servers.recorded(); len(created) != 1 || created[0].Region != "remote" {
		t.Errorf("created %+v", created)
	}
	// No creates nothing; neither does quitting the region picker.
	tm = shell(t, e.mustDial("second", adminKey))
	tm.expect("Create it?")
	tm.send("n\r")
	tm.expect(`tidepool: server "second" wasn't created`)
	tm.status()
	tm = shell(t, e.mustDial("second", adminKey))
	tm.expect("Create it?")
	tm.send("\r")
	tm.expect("Regions of go-dev:")
	tm.send("\x03")
	tm.expect("closed without connecting")
	tm.status()
	tm = shell(t, e.mustDial("second", adminKey))
	tm.expect("Create it?")
	tm.send("\x04")
	tm.expect("closed without connecting")
	tm.status()
	if _, created := e.servers.recorded(); len(created) != 1 {
		t.Errorf("created %+v", created)
	}
}

func TestCreateFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setConnect("create", "create")
	key := e.key(e.admin)
	e.servers.template("tpl1", "go-dev", "", "local")
	cases := []struct {
		err  error
		want string
	}{
		{&vms.InvalidError{Field: "template", Problem: "the template's provider doesn't exist"},
			"the server can't be created: the template's provider doesn't exist"},
		{vms.ErrNameTaken, `you have a server named "new-one" already; connect again to reach it`},
		{&quotas.ExceededError{Quota: quotas.Quota{Name: quotas.ConcurrentVMs, Limit: 2}, Used: 2},
			"the server can't be created: you have 2 of your 2 concurrent servers running or starting"},
		{&vms.VolumeInUseError{Kind: vms.VolumeHome, VMID: "v1", VMName: "first"},
			"the server can't be created: your home volume is attached to your server first"},
		{&vms.VolumeStateError{Problem: "your home is being restored; try again once it is made"},
			"the server can't be created: your home is being restored; try again once it is made"},
		{errors.New("database is locked"), "the gateway couldn't create the server; try again in a moment"},
	}
	for _, c := range cases {
		e.servers.set(func(f *fakeFleet) { f.createErr = c.err })
		tm := shell(t, e.mustDial("new-one", key))
		tm.expect("tidepool: " + c.want)
		tm.status()
	}
}

// Events published just as the start returns are matched against the
// server's ID while follow takes the started server. The race detector
// fails the test when the two touch the same memory.
func TestEventsAsTheStartReturns(t *testing.T) {
	t.Parallel()
	e := accessEnv(t)
	e.setConnect("", "start")
	ann := e.user("ann", auth.RoleDeveloper)
	e.serverID(ann, vmID, "calm-heron", vms.StateStopped)
	e.servers.set(func(f *fakeFleet) {
		f.onStart = func(v vms.VM) {
			first := make(chan struct{})
			go func() {
				for i := range 2000 {
					f.hub.Publish(vms.StreamState, vms.VM{ID: "another"})
					if i == 0 {
						close(first)
					}
				}
				f.boot(v.ID)
			}()
			<-first
		}
	})
	if status := command(t, e.mustDial("calm-heron", e.key(ann)), "whoami").status(); status != 0 {
		t.Errorf("exit status %d", status)
	}
}
