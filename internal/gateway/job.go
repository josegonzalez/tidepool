package gateway

import (
	"context"
	"io"
	"log/slog"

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

// jobUserValid reads the job's user again, once their connection counts
// as theirs: disabling them before that is seen here, and after it closes
// the connection. The job may have started hours ago. It audits and
// returns the refusal of a user who is disabled or can't be read.
func (s *Server) jobUserValid(ctx context.Context, c *conn, r *memRequest) error {
	if g, ok := s.o.Users.(userGetter); ok {
		u, err := g.GetUser(ctx, r.user.ID)
		if err != nil {
			s.log.Warn("gateway: reading a job's user", slog.String("user", r.user.Username), slog.String("error", err.Error()))
			s.audit(ctx, c, &r.user, auditRefuse, Target{}, CodeUnavailable, map[string]any{"requested": requested(r.server),
				"error": "user unreadable"})
			return &Refusal{Code: CodeUnavailable, Message: "the gateway couldn't read the job's owner; try again in a moment"}
		}
		r.user = u
	}
	if r.user.Disabled() {
		s.audit(ctx, c, &r.user, auditRefuse, Target{}, CodeUserDisabled, map[string]any{"requested": requested(r.server)})
		return &Refusal{Code: CodeUserDisabled, Message: "the job's owner is disabled"}
	}
	return nil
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
