package recording

import (
	"bytes"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/gateway"
)

// allInput has every target record all input, terminal or not, or output
// only when policy says so.
func (e *env) allInput(policy string) {
	e.lookupFn = func(gateway.Target) (TargetInfo, error) { return TargetInfo{Policy: policy, AllInput: true}, nil }
}

// TestAllInputIsRecorded checks that commands and shells without a terminal
// have their input recorded when their target asks for it, from its first
// byte, and that large and binary input reaches the server whole.
func TestAllInputIsRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.allInput(PolicyOutputInput)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutputInput)
	c := e.dial(ana, "dev")
	recorded := func() string {
		t.Helper()
		sess := e.session(e.waitEnded(1)[0])
		if sess.Recording == nil || sess.Recording.State != StateLocal {
			t.Fatalf("recording %+v", sess.Recording)
		}
		_, evs := e.cast(sess.Recording)
		return stream(evs, EventInput)
	}

	if out, err := transfer(t, c, "cat", false, []byte("id\nrm -r /srv\n")); err != nil || out != "id\nrm -r /srv\n" {
		t.Fatalf("cat = %q, %v", out, err)
	}
	if got := recorded(); got != "id\nrm -r /srv\n" {
		t.Errorf("a command's input = %q", got)
	}

	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	s.Stdin = strings.NewReader("whoami\nexit\n")
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(); err != nil {
		t.Fatal(err)
	}
	if got := recorded(); got != "whoami\nexit\n" {
		t.Errorf("a shell's input = %q", got)
	}

	text := bytes.Repeat([]byte("0123456789abcde\n"), 3<<16)
	if out, err := transfer(t, c, "cat", false, text); err != nil || out != string(text) {
		t.Fatalf("3 MiB came back as %d bytes, %v", len(out), err)
	}
	if got := recorded(); got != string(text) {
		t.Errorf("%d bytes of 3 MiB recorded", len(got))
	}
	binary := bytes.Repeat([]byte{0, 0xff, 0x1b, 0x80}, 1<<14)
	if out, err := transfer(t, c, "cat", false, binary); err != nil || out != string(binary) {
		t.Fatalf("binary input came back as %d bytes, %v", len(out), err)
	}
	if got := recorded(); got != strings.Repeat("\x00\\xff\x1b\\x80", 1<<14) {
		t.Errorf("binary input recorded as %d bytes", len(got))
	}
}

// TestAllInputOfTransfers checks that file transfers still keep only their
// metadata, and that what isn't one is recorded with all it was sent.
func TestAllInputOfTransfers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.allInput(PolicyOutputInput)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutputInput)
	c := e.dial(ana, "dev")
	e.converse(c, "scp -t /tmp", script{steps: scpSteps(svs("\x00"), scpFileSteps(true, "notes.txt", "hello"))})
	e.converse(c, "scp -f notes.txt", script{steps: scpSteps(cls("\x00"), scpFileSteps(false, "notes.txt", "hello"))})
	e.converse(c, "sftp", script{steps: []step{sftpHello, sftpWelcome}})
	for _, id := range e.waitEnded(3) {
		if sess := e.session(id); sess.Recording != nil || sess.FilesIncomplete {
			t.Errorf("%q is recorded: %+v", sess.Command, sess)
		}
	}
	e.sshd.swap.Store(true)
	if _, err := transfer(t, c, "scp -t /srv", false, []byte("id\nls\n")); err != nil {
		t.Fatal(err)
	}
	sess := e.session(e.waitEnded(1)[0])
	if sess.Recording == nil {
		t.Fatal("a shell instead of scp isn't recorded")
	}
	if _, evs := e.cast(sess.Recording); stream(evs, EventInput) != "id\nls\n" {
		t.Errorf("events %v", evs)
	}
}

// TestAllInputEdges drives the watch directly: what comes before the
// session starts, input a sniffer can't decide on, and a transfer that
// stops being one.
func TestAllInputEdges(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.allInput(PolicyOutputInput)
	run := func(name, typ, command string, steps ...func(*tap) error) *tap {
		t.Helper()
		tp := e.directTap(name)
		for i, step := range steps {
			if i == 1 {
				if err := tp.Request(true, typ, ssh.Marshal(execReq{Command: command})); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			}
			if step == nil {
				continue
			}
			if err := step(tp); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		return tp
	}
	in := func(s string) func(*tap) error { return func(tp *tap) error { return tp.Input([]byte(s)) } }
	out := func(s string) func(*tap) error { return func(tp *tap) error { return tp.Output([]byte(s)) } }
	input := func(tp *tap) string {
		t.Helper()
		tp.Close(gateway.EndClient)
		sess := e.session(e.waitEnded(1)[0])
		if sess.Recording == nil {
			return "not recorded"
		}
		_, evs := e.cast(sess.Recording)
		return stream(evs, EventInput)
	}

	if got := input(run("early", "exec", "bash", in("id\n"), in("ls\n"))); got != "id\nls\n" {
		t.Errorf("early input = %q", got)
	}
	long := "true " + strings.Repeat("x", maxCommand) + "; id"
	if got := input(run("long", "exec", long, nil, nil)); got != long+"\n" {
		t.Errorf("a command that was cut = %d bytes", len(got))
	}
	odd := "true \xf2\xed; true"
	if got := input(run("odd", "exec", odd, nil, nil)); got != `true \xf2\xed; true`+"\n" {
		t.Errorf("a command that isn't text = %q", got)
	}
	// Also when it is recorded only later.
	path := strings.Repeat("d/", maxCommand) + "evil"
	if got := input(run("long-later", "exec", "scp -t "+path, nil, in("id\n"))); got != "scp -t "+path+"\nid\n" {
		t.Errorf("a cut command that is no transfer = %d bytes", len(got))
	}
	// Characters split between two reads stay whole, and the rest of
	// what isn't text is told from what looks like it.
	if got := input(run("split", "exec", "bash", nil, in("\xc3"), in("\xa9 \xf2"), in("m \\"), in("x41 \\"), in("n \\"), in("\xe2\x82"))); got != "é "+`\xf2m \x5cx41 \n \\xe2\x82` {
		t.Errorf("split input = %q", got)
	}
	if got := input(run("end", "exec", "bash", nil, in("a\\"))); got != `a\` {
		t.Errorf("input that ends in a backslash = %q", got)
	}
	// The server says nothing, so nothing shows that it is a transfer.
	if got := input(run("silent", "exec", "scp -t /tmp", nil, in("\x00id\n"))); got != "\x00id\n" {
		t.Errorf("undecided at the end = %q", got)
	}
	big := "\x00" + strings.Repeat("a", maxHeldInput)
	tp := run("much", "exec", "scp -t /tmp", nil, in(big))
	if tp.cast == nil {
		t.Error("a session that is undecided after a lot of input isn't recorded")
	}
	if got := input(tp); got != big {
		t.Errorf("much input = %d bytes", len(got))
	}
	// Recorded from where it stopped being a transfer.
	got := input(run("later", "exec", "scp -t /tmp", nil, out("\x00"), in("C0644 1 a\n"), out("\x00"), in("a\x00"), out("\x00"), in("bash -i\n"), in("id\n")))
	if got != "bash -i\nid\n" {
		t.Errorf("after the transfer = %q", got)
	}

	tp = e.directTap("flood")
	_ = tp.Input(make([]byte, maxEarly+1))
	if err := tp.Request(true, "exec", ssh.Marshal(execReq{Command: "bash"})); !errors.Is(err, refuseRecording) {
		t.Errorf("more early input than is kept = %v", err)
	}
	tp.Close(gateway.EndClient)

	// The environment variables a client sets come first, each on a line
	// of its own, also those of a transfer that stops being one.
	env := func(name, value string) func(*tap) error {
		return func(tp *tap) error { return tp.Request(true, "env", ssh.Marshal(envReq{name, value})) }
	}
	both := func(steps ...func(*tap) error) func(*tap) error {
		return func(tp *tap) error {
			for _, s := range steps {
				if err := s(tp); err != nil {
					return err
				}
			}
			return nil
		}
	}
	want := `env "LC_A"="id\nls"` + "\n" + `env "B"=""` + "\n"
	if got := input(run("env", "exec", `eval "$LC_A"`, both(env("LC_A", "id\nls"), env("B", "")), in("x\n"), env("LATE", "1"))); got != want+"x\n"+`env "LATE"="1"`+"\n" {
		t.Errorf("environment = %q", got)
	}
	got = input(run("env-later", "exec", "scp -t /tmp", both(env("LC_A", "id\nls"), env("B", "")), out("\x00"), in("C0644 1 a\n"), out("\x00"), in("a\x00"), out("\x00"), in("id\n")))
	if got != want+"id\n" {
		t.Errorf("environment of what was a transfer = %q", got)
	}
	many := make([]func(*tap) error, maxGiven)
	for i := range many {
		many[i] = env("A", "1")
	}
	tp = run("env-most", "exec", "bash", both(many...), nil)
	if got := strings.Count(input(tp), "\n"); got != maxGiven {
		t.Errorf("%d of %d variables recorded", got, maxGiven)
	}
	unreadable := func(tp *tap) error { return tp.Request(true, "env", []byte{1}) }
	for name, set := range map[string]func(*tap) error{"many": both(append(many, env("B", "1"))...),
		"long": env("A", strings.Repeat("x", maxGivenBytes)), "unreadable": unreadable} {
		e.allInput(PolicyOutput)
		if got := input(run("may-"+name, "exec", "bash", set, nil)); got != "" {
			t.Errorf("%s variables under output = %q", name, got)
		}
		e.allInput(PolicyOutputInput)
		tp := e.directTap("env-" + name)
		if err := set(tp); err != nil {
			t.Fatal(err)
		}
		if err := tp.Request(true, "exec", ssh.Marshal(execReq{Command: "bash"})); !errors.Is(err, refuseEnv) {
			t.Errorf("%s variables = %v", name, err)
		}
		tp.Close(gateway.EndClient)
	}
	tp = run("env-late", "exec", "bash", nil, nil)
	if err := unreadable(tp); !errors.Is(err, refuseEnv) {
		t.Errorf("an unreadable variable later = %v", err)
	}
	_ = input(tp)

	// What the header and the size changes of a recording leave out of
	// the user's other requests.
	req := func(typ string, v any) func(*tap) error {
		return func(tp *tap) error { return tp.Request(true, typ, ssh.Marshal(v)) }
	}
	raw := func(typ, payload string) func(*tap) error {
		return func(tp *tap) error { return tp.Request(true, typ, []byte(payload)) }
	}
	name := strings.Repeat("x", 64) + ";id\n"
	tp = run("terminal", "exec", `eval "$TERM"`, req("pty-req", ptyReq{Term: name, Columns: 70000, Rows: 24, Width: 7, Height: 8, Modes: "\x81\x00\x00\x96\x00"}),
		req("window-change", windowChange{Columns: 80, Rows: 24}), req("window-change", windowChange{Columns: 80, Rows: 24, Width: 640, Height: 480}),
		raw("window-change", "?"), req("signal", struct{ Name string }{"USR1"}), raw("break", "\x01"))
	if got := input(tp); got != "terminal \""+strings.Repeat("x", 64)+`;id\n" 70000x24, 7x8 pixels, modes 8100009600`+"\n"+"window 80x24, 640x480 pixels\n"+`window "?"`+"\n"+
		`signal "\x00\x00\x00\x04USR1"`+"\n"+`break "\x01"`+"\n" {
		t.Errorf("terminal = %q", got)
	}
	if got := input(run("terminal-odd", "exec", "bash", raw("pty-req", "??"), nil)); got != `terminal "??"`+"\n" {
		t.Errorf("a terminal that can't be read = %q", got)
	}
	tp = e.directTap("terminal-long")
	_ = req("pty-req", ptyReq{Term: strings.Repeat("x", maxGivenBytes)})(tp)
	if err := tp.Request(true, "exec", ssh.Marshal(execReq{Command: "bash"})); !errors.Is(err, refuseEnv) {
		t.Errorf("a terminal's name that is too long = %v", err)
	}
	tp.Close(gateway.EndClient)

	// What comes while it isn't known whether a session is a transfer.
	tp = run("held", "exec", "scp -t /tmp", nil, req("signal", struct{ Name string }{"TERM"}))
	if err := env("A", strings.Repeat("x", maxHeldInput))(tp); err != nil || tp.cast == nil {
		t.Errorf("held too much: %v, recorded %v", err, tp.cast != nil)
	}
	if got := input(tp); !strings.HasPrefix(got, `signal "\x00\x00\x00\x04TERM"`+"\n"+`env "A"="xxx`) {
		t.Errorf("held = %.60q", got)
	}
	long = strings.Repeat("x", maxSignal+1)
	if got := input(run("fits", "exec", "bash", nil, raw("signal", long[1:]))); got != `signal "`+long[1:]+"\"\n" {
		t.Errorf("a signal that fits = %.400q", got)
	}
	for _, typ := range []string{"signal", "break", "window-change"} {
		for _, command := range []string{"bash", "scp -t /tmp"} {
			tp = run("long-"+typ+command[:1], "exec", command, nil, in("id\n"))
			if err := raw(typ, long)(tp); !errors.Is(err, refuseUnfit) {
				t.Errorf("a long %s = %v", typ, err)
			}
			tp.Close(gateway.EndGateway)
			sess := e.session(e.waitEnded(1)[0])
			if sess.EndReason != EndRecordingFailed || sess.Recording == nil {
				t.Errorf("after a long %s: %+v", typ, sess)
			} else if _, evs := e.cast(sess.Recording); !strings.Contains(lastMarker(evs), "can't be recorded") {
				t.Errorf("after a long %s: %q", typ, lastMarker(evs))
			}
		}
		tp = e.directTap("early-" + typ)
		_ = raw(typ, long)(tp)
		if err := tp.Request(true, "exec", ssh.Marshal(execReq{Command: "bash"})); !errors.Is(err, refuseUnfit) {
			t.Errorf("a long %s before the session starts = %v", typ, err)
		}
		tp.Close(gateway.EndClient)
	}

	// Only the last size before the session starts counts.
	resized := func(tp *tap) error {
		for i := range uint32(2 * maxGiven) {
			if err := req("window-change", windowChange{Columns: 80, Rows: 24, Width: i})(tp); err != nil {
				return err
			}
		}
		return nil
	}
	if got := input(run("sizes", "exec", "bash", resized, nil)); got != "window 80x24, 199x0 pixels\n" {
		t.Errorf("sizes = %q", got)
	}
	if got := input(run("two-terminals", "exec", "bash", both(resized, req("pty-req", ptyReq{Term: "xterm", Columns: 80, Rows: 24})), nil)); !strings.HasSuffix(got, "\nwindow 80x24, 199x0 pixels\n") {
		t.Errorf("a size before a second terminal = %q", got)
	}
	even := req("window-change", windowChange{Columns: 80, Rows: 24})
	if got := input(run("even", "exec", "bash", both(resized, even), nil)); got != "" {
		t.Errorf("a size the recording has = %q", got)
	}

	// A file transfer keeps how many variables it was given.
	tp = run("transfer-env", "exec", "scp -t /tmp", both(env("A", "1"), env("B", "2")), nil)
	tp.Close(gateway.EndTarget)
	var vars int
	if err := e.st.DB().QueryRow(`SELECT env_vars FROM sessions WHERE id = ?`, e.waitEnded(1)[0]).Scan(&vars); err != nil || vars != 2 {
		t.Errorf("a transfer with %d variables, %v", vars, err)
	}

	// A file transfer has no recording for a request that says more than
	// its type, also before it is known to be one.
	sig := func(name string) func(*tap) error { return req("signal", struct{ Name string }{name}) }
	for name, tc := range map[string]struct {
		steps []func(*tap) error
		send  func(*tap) error
		ok    bool
	}{
		"known":      {[]func(*tap) error{out("\x00")}, sig("TERM"), true},
		"unknown":    {[]func(*tap) error{out("\x00")}, sig("id;"), false},
		"undecided":  {nil, sig("id;"), false},
		"break":      {[]func(*tap) error{out("\x00")}, raw("break", "\x00\x00\x00\x01"), true},
		"odd-break":  {[]func(*tap) error{out("\x00")}, raw("break", "id;"), false},
		"odd-window": {[]func(*tap) error{out("\x00")}, raw("window-change", "id;"), false},
	} {
		tp = run("scp-"+name, "exec", "scp -t /tmp", append([]func(*tap) error{nil}, tc.steps...)...)
		if len(tc.steps) == 0 {
			_ = tp.Request(true, "exec", ssh.Marshal(execReq{Command: "scp -t /tmp"}))
		}
		if err := tc.send(tp); (err == nil) != tc.ok || err != nil && !errors.Is(err, refuseUnfit) {
			t.Errorf("in a transfer, %s = %v", name, err)
		}
		tp.Close(gateway.EndTarget)
		e.waitEnded(1)
	}

	// Sessions that don't record requests take a long one.
	e.allInput(PolicyOutput)
	tp = run("ordinary", "exec", "bash", raw("signal", long), raw("signal", long))
	if tp.Close(gateway.EndTarget); e.session(e.waitEnded(1)[0]).EndReason != gateway.EndTarget {
		t.Error("a long signal ended an ordinary session")
	}
	e.allInput(PolicyOutputInput)

	// It adds nothing to a policy that records no input.
	e.allInput(PolicyOutput)
	if got := input(run("output", "exec", "bash", in("id\n"), in("ls\n"))); got != "" {
		t.Errorf("input under output = %q", got)
	}
}

// TestRequestsOnFullDisk: requests write to a recording as well, so they
// end the session too once the disk is almost full.
func TestRequestsOnFullDisk(t *testing.T) {
	t.Parallel()
	for typ, payload := range map[string][]byte{
		"signal":        ssh.Marshal(struct{ Name string }{"USR1"}),
		"window-change": ssh.Marshal(windowChange{Columns: 80, Rows: 24}),
	} {
		e := newEnv(t)
		e.allInput(PolicyOutputInput)
		var free atomic.Int64
		free.Store(10 << 30)
		e.withReserve(5<<30, &free)
		tp := e.directTap(typ)
		if err := tp.Request(true, "exec", ssh.Marshal(execReq{Command: "bash"})); err != nil {
			t.Fatal(err)
		}
		if err := tp.Request(true, typ, payload); err != nil {
			t.Errorf("%s = %v", typ, err)
		}
		free.Store(512 << 20)
		e.svc.CheckDisk(e.ctx)
		if err := tp.Request(true, typ, payload); !errors.Is(err, endDisk) {
			t.Errorf("%s on a full disk = %v", typ, err)
		}
		tp.Close(gateway.EndClient)
		if sess := e.session(e.waitEnded(1)[0]); sess.EndReason != EndDiskFull {
			t.Errorf("%s: ended by %s", typ, sess.EndReason)
		}
	}
}
