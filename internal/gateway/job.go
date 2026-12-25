package gateway

import (
	"context"
	"io"

	"github.com/josegonzalez/tidepool/internal/auth"
)

// JobRequest is a session of a non-interactive job to open (§7.31).
type JobRequest struct {
	// User is the user the job runs as, whom the request that started the
	// job authenticated.
	User auth.User
	// ClientIP is the address the job was started from, for the audit
	// log and the session's metadata.
	ClientIP string
	// Server is the id of the job's server.
	Server string
	// Command is run by the user's shell, without a terminal.
	Command string
	// Artifacts makes the session the one that reads the job's artifacts
	// (JobArtifacts), a file transfer whose content is never recorded,
	// rather than the one that runs or follows its command (JobCommand).
	Artifacts bool
	// Stderr gets the session's stderr, apart from its output: a job
	// session's stderr is the job runner's own, not its command's.
	// Required.
	Stderr io.Writer
}

// OpenJob opens a session of a job on its server and runs its command,
// as the user who started the job. It takes the path a web terminal's
// session does (OpenWeb): an in-memory SSH connection from the user that
// asks for the server by its id, so it is routed and limited like any
// other connection, its hop logs in with a certificate, it is audited
// (gateway.connect with "via": "job"), the Tap sees it (TapInfo.Job), it
// counts as an open session for the server's idle timer, and disabling
// the user or stopping the gateway closes it. The session has no
// terminal and takes no notices; Read returns its stdout. It ends when
// ctx ends.
func (s *Server) OpenJob(ctx context.Context, r JobRequest) (*WebSession, error) {
	job := JobCommand
	if r.Artifacts {
		job = JobArtifacts
	}
	return s.openMem(ctx, memRequest{via: viaJob, job: job, user: r.User, ip: r.ClientIP, server: r.Server,
		command: r.Command, stderr: r.Stderr})
}

// Refusal is why the gateway refused the session rather than run its
// command, nil when it didn't: the server couldn't be routed to or
// reached (its agent isn't connected, the hop failed), or a limit on
// sessions refused it. The gateway tells a refused session as it tells
// an SSH client, with the message on its stderr and exit status 1, which
// reads like a command that failed; this tells the two apart. It is set
// by the time Read returned io.EOF.
func (w *WebSession) Refusal() *Refusal { return w.refusal() }

// CloseInput ends the session's input, for a command that reads none.
func (w *WebSession) CloseInput() error { return w.stdin.Close() }
