package recording

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// A mosh session's shell, or its command, is a mosh session recorded
// like any other, with input under output_input, and a refusal is
// audited from mosh.
func TestTapMoshSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("u-mosh")
	e.server(u, "mosh", PolicyOutputInput)
	info := gateway.TapInfo{User: u, ClientIP: "192.0.2.1", Mosh: true,
		Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: serverID("mosh")}, Name: "mosh", Login: u.Username}}
	tp := e.svc.Open(e.ctx, info).(*tap)
	_ = tp.Request(true, "pty-req", ssh.Marshal(ptyReq{Term: "xterm-256color", Columns: 80, Rows: 24}))
	if err := tp.Request(true, "shell", nil); err != nil {
		t.Fatal(err)
	}
	_ = tp.Input([]byte("ls\r"))
	_ = tp.Output([]byte("$ "))
	tp.Close(gateway.EndClient)
	sess := e.session(e.waitEnded(1)[0])
	if sess.Kind != KindMosh || sess.Path != PathGateway || !sess.PTY || sess.Command != "" {
		t.Errorf("session %+v", sess)
	}
	h, evs := e.cast(sess.Recording)
	if h.Command != "" || stream(evs, EventOutput) != "$ " || stream(evs, EventInput) != "ls\r" ||
		markers(evs)[0] != "mosh session started" {
		t.Errorf("header %+v, events %v", h, evs)
	}

	// mosh host -- command: its command line is the session's.
	tp = e.svc.Open(e.ctx, info).(*tap)
	_ = tp.Request(true, "pty-req", ssh.Marshal(ptyReq{Term: "xterm", Columns: 80, Rows: 24}))
	if err := tp.Request(true, "exec", ssh.Marshal(execReq{Command: "'top'"})); err != nil {
		t.Fatal(err)
	}
	tp.Close(gateway.EndTarget)
	ended := e.waitEnded(1)
	sess = e.session(ended[len(ended)-1])
	if sess.Kind != KindMosh || sess.Command != "'top'" {
		t.Errorf("session %+v", sess)
	}
	if h, _ := e.cast(sess.Recording); h.Command != "'top'" {
		t.Errorf("header %+v", h)
	}

	// The recordings folder can't be made: the shell is refused.
	if err := os.RemoveAll(filepath.Join(e.dir, Dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, Dir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tp = e.svc.Open(e.ctx, info).(*tap)
	if err := tp.Request(true, "shell", nil); err == nil {
		t.Error("a shell that can't be recorded started")
	}
	tp.Close(gateway.EndClient)
}

// A session whose end came before it started doesn't start: nothing would
// end it.
func TestTapStartsNothingAfterItsEnd(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("u-late")
	e.server(u, "late", PolicyOutput)
	tp := e.svc.Open(e.ctx, gateway.TapInfo{User: u, ClientIP: "192.0.2.1",
		Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: serverID("late")}, Name: "late", Login: u.Username}})
	tp.Close(gateway.EndMaxDuration)
	if err := tp.Request(true, "shell", nil); err == nil {
		t.Error("the session started")
	}
	var n int
	if err := e.st.DB().QueryRow(`SELECT count(*) FROM sessions`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d sessions, %v", n, err)
	}
}
