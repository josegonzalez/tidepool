package recording

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// A web terminal's shell is a web session, recorded like any other, and
// a refusal is audited from the web.
func TestTapWebSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("u-web")
	e.server(u, "web", PolicyOutput)
	info := gateway.TapInfo{User: u, ClientIP: "192.0.2.1", Web: true,
		Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: serverID("web")}, Name: "web", Login: u.Username}}
	tp := e.svc.Open(e.ctx, info).(*tap)
	_ = tp.Request(true, "pty-req", ssh.Marshal(ptyReq{Term: "xterm-256color", Columns: 80, Rows: 24}))
	if err := tp.Request(true, "shell", nil); err != nil {
		t.Fatal(err)
	}
	_ = tp.Output([]byte("$ "))
	tp.Close(gateway.EndClient)
	sess := e.session(e.waitEnded(1)[0])
	if sess.Kind != KindWeb || sess.Path != PathGateway || !sess.PTY {
		t.Errorf("session %+v", sess)
	}
	h, evs := e.cast(sess.Recording)
	if h.Command != "" || stream(evs, EventOutput) != "$ " || markers(evs)[0] != "web session started" {
		t.Errorf("header %+v, events %v", h, evs)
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
