package gateway

import (
	"bytes"
	"slices"
	"sync"
	"testing"
)

// syncBuffer is a buffer written from another goroutine.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// A job's session takes the gateway's path as its user, without a
// terminal: its output is its command's alone, and its stderr goes
// apart.
func TestJobSession(t *testing.T) {
	t.Parallel()
	e, vera, tap := webEnv(t)
	stderr := &syncBuffer{}
	w, err := e.gw.OpenJob(e.ctx, JobRequest{User: vera, ClientIP: "127.0.0.1", Server: vmID, Command: "whoami", Stderr: stderr})
	if err != nil {
		t.Fatal(err)
	}
	out := readWeb(w)
	// The command may have ended already, and its input with it.
	_ = w.CloseInput()
	if got := out.waitEnd(t); got != "vera\n" {
		t.Errorf("the session's output = %q", got)
	}
	if status, ok := w.Exit(); !ok || status != 0 {
		t.Errorf("Exit() = %d, %v", status, ok)
	}
	_ = w.Close()
	if r := tap.waitClosed(t); r != EndTarget {
		t.Errorf("closed %q", r)
	}
	if _, reqs, _ := e.sshd.recorded(); !slices.Equal(reqs, []string{"exec"}) {
		t.Errorf("the server saw %q", reqs)
	}
	if len(tap.info) != 1 || tap.info[0].Job != JobCommand || tap.info[0].Web || tap.info[0].User.Username != "vera" {
		t.Errorf("info %+v", tap.info)
	}
	e.waitAudited("gateway.connect success  vera " + vmID)
	if audits := e.webAudits(); len(audits) == 0 || audits[0]["via"] != "job" || audits[0]["client_ip"] == "" {
		t.Errorf("audits %+v", audits)
	}

	// The session that reads artifacts says so, and a command that fails
	// has its stderr and its status.
	w, err = e.gw.OpenJob(e.ctx, JobRequest{User: vera, Server: vmID, Command: "fail", Artifacts: true, Stderr: stderr})
	if err != nil {
		t.Fatal(err)
	}
	if got := readWeb(w).waitEnd(t); got != "" {
		t.Errorf("the failing session's output = %q", got)
	}
	if status, ok := w.Exit(); !ok || status != 3 || stderr.String() != "boom\n" {
		t.Errorf("Exit() = %d, %v; stderr %q", status, ok, stderr.String())
	}
	_ = w.Close()
	tap.waitClosed(t)
	if len(tap.info) != 2 || tap.info[1].Job != JobArtifacts {
		t.Errorf("info %+v", tap.info)
	}
}
