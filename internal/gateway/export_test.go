package gateway

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// JobEnv is the gateway's test environment for the tests of what opens
// job sessions through it (jobs_through_test.go, in package
// gateway_test, which may import the packages that import this one): a
// real gateway, a server of User's behind a real agent tunnel, and an
// sshd whose commands the test runs.
type JobEnv struct {
	e *env
	// User owns the server.
	User auth.User
}

// NewJobEnv returns a JobEnv whose server's agent is connected.
func NewJobEnv(t *testing.T) *JobEnv {
	t.Helper()
	e, vera, _ := webEnv(t)
	return &JobEnv{e: e, User: vera}
}

// Write sends p as Send does, for the tests that type as an io.Writer.
func (w *Watcher) Write(p []byte) (int, error) {
	if err := w.Send(context.Background(), p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// BlockedInput is a live session whose server reads nothing and whose input is
// blocked, for the tests of who joins it on the page.
type BlockedInput struct{ b *blockedLive }

// NewBlockedInput returns a BlockedInput.
func NewBlockedInput(t *testing.T) *BlockedInput {
	t.Helper()
	return &BlockedInput{newBlockedLive(t, false)}
}

// Gateway is the gateway, User the session's user and Session its id.
func (i *BlockedInput) Gateway() *Server { return i.b.gw }
func (i *BlockedInput) User() auth.User  { return i.b.vera }
func (i *BlockedInput) Session() string  { return i.b.id }

// WantOnlyFull has the server read, and fails unless it got and recorded
// nothing but what blocked the input.
func (i *BlockedInput) WantOnlyFull() {
	i.b.t.Helper()
	i.b.wantOnlyFull()
}

// Gateway is the gateway.
func (j *JobEnv) Gateway() *Server { return j.e.gw }

// ServerID is the id of the user's server.
func (j *JobEnv) ServerID() string { return vmID }

// OnExec makes the server's sshd run its commands with run, which gets
// the session's input and writes its output, and returns its exit
// status. It returns when the session should end.
func (j *JobEnv) OnExec(run func(command string, stdin io.Reader, stdout, stderr io.Writer) int) {
	j.e.sshd.mu.Lock()
	defer j.e.sshd.mu.Unlock()
	j.e.sshd.exec = func(command string, ch ssh.Channel) uint32 {
		return uint32(run(command, ch, ch, ch.Stderr())) // #nosec G115 -- a test's exit status.
	}
}

// DisconnectAgent closes the server's agent tunnel, as a control server
// that restarted has none until its agents connect again.
func (j *JobEnv) DisconnectAgent(t *testing.T) {
	t.Helper()
	_ = j.e.agent.Close()
	eventually(t, "the tunnel to close", func() bool {
		_, ok := j.e.hub.Get(pki.Identity{Kind: pki.KindVM, ID: vmID})
		return !ok
	})
}

// ConnectAgent connects the server's agent again.
func (j *JobEnv) ConnectAgent() {
	j.e.agent = j.e.connectAgent(slog.New(slog.DiscardHandler), nil)
}
