package gateway

import (
	"bytes"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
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

// A job's user is read again once the session counts as theirs, so one
// disabled since the job read them gets none.
func TestJobUserReadAgain(t *testing.T) {
	t.Parallel()
	var read atomic.Pointer[func(string) (auth.User, error)]
	e, vera, _ := webEnv(t, func(c *envConfig) { c.users = func(u Users) Users { return rereadUsers{u, &read} } })
	counted := 0
	disabled := vera
	disabled.DisabledAt = e.clock.Now()
	for _, c := range []struct {
		code string
		user auth.User
		err  error
	}{
		{CodeUserDisabled, disabled, nil},
		{CodeUnavailable, auth.User{}, errors.New("unreadable")},
	} {
		f := func(id string) (auth.User, error) {
			// Disabling them from now on finds the connection.
			counted += len(e.gw.userConns(id, ""))
			return c.user, c.err
		}
		read.Store(&f)
		_, err := e.gw.OpenJob(e.ctx, JobRequest{User: vera, ClientIP: "127.0.0.1", Server: vmID, Command: "whoami", Stderr: &syncBuffer{}})
		if r, ok := errors.AsType[*Refusal](err); !ok || r.Code != c.code {
			t.Errorf("OpenJob() = %v, want a %s refusal", err, c.code)
		}
		if n := e.gw.Conns(); n != 0 {
			t.Errorf("%s: %d connections stay open", c.code, n)
		}
	}
	e.waitAudited("gateway.refuse failure user_disabled vera ", "gateway.refuse failure gateway_unavailable vera ")
	if counted != 2 {
		t.Errorf("the connection counted as the user's in %d of 2 reads", counted)
	}
}

// A session a signal ended has no exit status: its command, which gave
// none, didn't fail by itself.
func TestJobSessionKilled(t *testing.T) {
	t.Parallel()
	e, vera, _ := webEnv(t)
	e.sshd.mu.Lock()
	e.sshd.exec = func(_ string, ch ssh.Channel) uint32 {
		_, _ = ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
			Signal     string
			CoreDumped bool
			Error      string
			Lang       string
		}{Signal: "TERM"}))
		_ = ch.Close()
		return 0
	}
	e.sshd.mu.Unlock()
	w, err := e.gw.OpenJob(e.ctx, JobRequest{User: vera, Server: vmID, Command: "killed", Artifacts: true, Stderr: &syncBuffer{}})
	if err != nil {
		t.Fatal(err)
	}
	_ = readWeb(w).waitEnd(t)
	if status, ok := w.Exit(); ok || w.Refusal() != nil {
		t.Errorf("Exit() = %d, %v; refusal %v", status, ok, w.Refusal())
	}
	_ = w.Close()
}
