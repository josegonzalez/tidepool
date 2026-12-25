package gateway

import (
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
