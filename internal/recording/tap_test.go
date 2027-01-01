package recording

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// directTap is a tap of e's service on server name, driven without a
// gateway.
func (e *env) directTap(name string) *tap {
	e.t.Helper()
	u := e.user("u-" + name)
	e.server(u, name, PolicyOutputInput)
	return e.svc.Open(e.ctx, gateway.TapInfo{User: u, ClientIP: "192.0.2.1",
		Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: serverID(name)}, Name: name, Login: u.Username}}).(*tap)
}

func TestTapEdges(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tp := e.directTap("dev")
	// Terminal requests that can't be read change nothing, and a shell,
	// command or subsystem that can't be read is refused; a session that
	// never started closes without a trace.
	for _, typ := range []string{"pty-req", "window-change"} {
		if err := tp.Request(true, typ, []byte{1}); err != nil {
			t.Errorf("%s = %v", typ, err)
		}
	}
	for _, typ := range []string{"shell", "exec", "subsystem"} {
		if err := tp.Request(true, typ, []byte{1}); !errors.Is(err, refuseStart) {
			t.Errorf("%s = %v", typ, err)
		}
	}
	_ = tp.Request(false, "exit-status", []byte{1})
	_ = tp.Request(false, "exit-signal", []byte{1})
	_ = tp.Request(false, "keepalive@openssh.com", nil)
	if err := tp.Request(true, "env", nil); err != nil {
		t.Error(err)
	}
	if err := tp.Output([]byte("x")); err != nil {
		t.Error(err)
	}
	tp.Close(gateway.EndClient)
	if list, _ := e.svc.List(e.ctx, Filter{}); len(list) != 0 {
		t.Errorf("sessions %v", list)
	}

	// A second shell starts nothing new; a pty request after the start
	// is ignored.
	tp = e.directTap("two")
	pty := ssh.Marshal(ptyReq{Term: "vt100", Columns: 10, Rows: 5})
	_ = tp.Request(true, "pty-req", pty)
	if err := tp.Request(true, "shell", nil); err != nil {
		t.Fatal(err)
	}
	_ = tp.Request(true, "pty-req", ssh.Marshal(ptyReq{Term: "other", Columns: 99, Rows: 99}))
	if err := tp.Request(true, "exec", ssh.Marshal(execReq{Command: "ls"})); err != nil {
		t.Fatal(err)
	}
	_ = tp.Input([]byte("typed"))
	tp.Close(gateway.EndTarget)
	sess := e.session(e.waitEnded(1)[0])
	if sess.Kind != KindSSH || sess.EndReason != gateway.EndTarget || sess.BytesIn != 5 {
		t.Errorf("session %+v", sess)
	}
	h, evs := e.cast(sess.Recording)
	if h.Width != 10 || h.Height != 5 || h.Env["TERM"] != "vt100" || stream(evs, EventInput) != "typed" {
		t.Errorf("header %+v, events %v", h, evs)
	}
	if got := lastMarker(evs); got != "session ended: the server closed the connection" {
		t.Errorf("marker %q", got)
	}
}

func TestTapStartFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// The file exists already.
	tp := e.directTap("dup")
	e.svc.create = func(string) (File, error) { return nil, os.ErrExist }
	if err := tp.Request(true, "shell", nil); !errors.Is(err, refuseRecording) {
		t.Errorf("shell = %v", err)
	}

	// The header can't be written; the file is removed.
	var made string
	e.svc.create = func(path string) (File, error) {
		made = path
		f, err := openFile(path)
		return &failingFile{f: f, failSync: false, failWrite: true, writes: 1}, err
	}
	tp = e.directTap("header")
	if err := tp.Request(true, "shell", nil); !errors.Is(err, refuseRecording) {
		t.Errorf("shell = %v", err)
	}
	if _, err := os.Stat(made); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("file left behind: %v", err)
	}

	// The row can't be written; the file is removed.
	e.svc.create = func(path string) (File, error) { made = path; return openFile(path) }
	tp = e.directTap("db")
	if _, err := e.st.DB().Exec(`DROP TABLE sessions`); err != nil {
		t.Fatal(err)
	}
	if err := tp.Request(true, "shell", nil); !errors.Is(err, refuseStart) {
		t.Errorf("shell = %v", err)
	}
	if _, err := os.Stat(made); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("file left behind: %v", err)
	}
	if !strings.Contains(e.logs.String(), "starting a session") {
		t.Error("the failure wasn't logged")
	}
}

func TestTapEndFailureIsLogged(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tp := e.directTap("dev")
	if err := tp.Request(true, "exec", ssh.Marshal(execReq{Command: "make"})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`DROP TABLE recordings`); err != nil {
		t.Fatal(err)
	}
	tp.Close(gateway.EndClient)
	e.waitEnded(1)
	if !strings.Contains(e.logs.String(), "ending a session") {
		t.Error("the failure wasn't logged")
	}
}

func TestNewDefaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s, err := New(Options{Store: e.st, Recorder: e.rec, Feed: e.feed, Lookup: e.lookup, DataDir: func() string { return filepath.Join(e.dir, "x") }})
	if err != nil || s.clk == nil || s.log == nil || s.o.Retention() != (Retention{}) {
		t.Errorf("New = %+v, %v", s, err)
	}
}

// The gateway is told the target's policy, not that a file transfer isn't
// recorded, once the session started.
func TestTapPolicy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("u-policy")
	e.server(u, "policy", PolicyOutput)
	var pt gateway.PolicyTap = e.svc.Open(e.ctx, gateway.TapInfo{User: u,
		Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: serverID("policy")}, Name: "policy"}}).(*tap)
	if got := pt.Policy(); got != "" {
		t.Errorf("before it starts = %q", got)
	}
	tp := pt.(*tap)
	if err := tp.Request(true, "subsystem", ssh.Marshal(execReq{Command: "sftp"})); err != nil {
		t.Fatal(err)
	}
	if got := pt.Policy(); got != PolicyOutput {
		t.Errorf("an sftp session's = %q", got)
	}
	for policy, want := range map[string]string{PolicyOutputInput: gateway.PolicyEverything, PolicyOutput: PolicyOutput} {
		e.allInput(policy)
		all := e.directTap("all-" + policy)
		if err := all.Request(true, "exec", ssh.Marshal(execReq{Command: "bash"})); err != nil {
			t.Fatal(err)
		}
		if got := all.Policy(); got != want {
			t.Errorf("%s with all input = %q, want %q", policy, got, want)
		}
		all.Close(gateway.EndTarget)
	}
	tp.Close(gateway.EndTarget)
}

// A command that ended before its session did says how the session ended, also
// when the user closed it first.
func TestAnExitAfterTheUsersClose(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tp := e.directTap("dev")
	if err := tp.Request(true, "shell", nil); err != nil {
		t.Fatal(err)
	}
	if err := tp.Request(false, "exit-status", ssh.Marshal(struct{ Status uint32 }{7})); err != nil {
		t.Fatal(err)
	}
	tp.Close(gateway.EndClient)
	s := e.session(e.waitEnded(1)[0])
	if s.EndReason != EndExit || s.ExitStatus == nil || *s.ExitStatus != 7 {
		t.Errorf("ended for %q with status %v, want %q with 7", s.EndReason, s.ExitStatus, EndExit)
	}
}

// What comes after a session's end, which the gateway can reach without the
// server, is refused and changes nothing.
func TestNothingIsRecordedAfterTheEnd(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tp := e.directTap("dev")
	if err := tp.Request(true, "shell", nil); err != nil {
		t.Fatal(err)
	}
	if err := tp.Output([]byte("out")); err != nil {
		t.Fatal(err)
	}
	tp.Close(gateway.EndClient)
	before := e.session(e.waitEnded(1)[0])
	for name, err := range map[string]error{
		"output":      tp.Output([]byte("late")),
		"stderr":      tp.Stderr([]byte("late")),
		"input":       tp.Input([]byte("late")),
		"exit status": tp.Request(false, "exit-status", ssh.Marshal(struct{ Status uint32 }{7})),
		"start":       tp.Request(true, "exec", ssh.Marshal(execReq{Command: "ls"})),
	} {
		if !errors.Is(err, errEnded) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if tp.exit != nil || tp.bytesOut != 3 || tp.bytesIn != 0 {
		t.Errorf("exit %v, %d out, %d in", tp.exit, tp.bytesOut, tp.bytesIn)
	}
	// A job's stderr is counted apart.
	jt := e.directTap("job")
	jt.info.Job = "job"
	jt.Close(gateway.EndClient)
	if err := jt.Stderr([]byte("late")); !errors.Is(err, errEnded) || jt.bytesOut != 0 {
		t.Errorf("a job's stderr: %v, %d out", err, jt.bytesOut)
	}
	if after := e.session(before.ID); after.ExitStatus != nil || after.BytesOut != before.BytesOut {
		t.Errorf("session %+v", after)
	}
}
