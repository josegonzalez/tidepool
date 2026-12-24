package recording

import (
	"context"
	"log/slog"

	"github.com/josegonzalez/tidepool/internal/audit"
)

// Export bundles (PRD §7.30.3): the recording service reads what a
// bundle holds about a session (its related audit entries) and audits
// each export; internal/recording/bundle writes the bundle.

const auditExport = "recording.export"

// MaxBundleAudit is the most audit entries a bundle holds.
const MaxBundleAudit = 10000

// sessionActions are the entries a bundle holds for someone who doesn't
// see the whole audit: the session's own start and end, its joins and
// leaves, and its recording's rehydrates; never silent watches, holds,
// exports or deletions.
var sessionActions = []string{auditStart, auditEnd, "session.join", "session.leave", auditRehydrate}

// watchActions are silent watches, which only admins see.
var watchActions = []string{"session.watch", "session.watch_end"}

// AuditView is how much of the audit a bundle holds.
type AuditView int

// The audit views: the session's own entries (sessionActions), every
// entry but silent watches, and every entry.
const (
	AuditSession AuditView = iota
	AuditAll
	AuditAdmin
)

// RelatedAudit calls each with the audit entries about the session and
// its recording, oldest first: those on its target since it started
// whose details name its recording or the session, at most
// MaxBundleAudit, as much as view lets through. With through set it reads only the entries up to
// that id, as a first reading returned it, so a second reading sees the
// same ones. It returns the last entry's id, and more when there were
// more.
func (s *Service) RelatedAudit(ctx context.Context, sess Session, view AuditView, through int64,
	each func(audit.Event) error) (last int64, more bool, err error) {
	q := audit.RelatedQuery{Target: sessionTarget(sess), Since: sess.StartedAt, Details: map[string]string{"session": sess.ID},
		Through: through, Limit: MaxBundleAudit}
	if sess.Recording != nil {
		q.Details["recording_id"] = sess.Recording.ID
	}
	switch view {
	case AuditSession:
		q.Actions = sessionActions
	case AuditAll:
		q.Except = watchActions
	}
	return s.o.Recorder.Related(ctx, q, each)
}

// AuditExport records that the actor exported the session's recording
// as a bundle whose manifest has the SHA-256, or that the export failed
// with err.
func (s *Service) AuditExport(ctx context.Context, sess Session, actor *audit.Actor, manifestSHA256 string, err error) {
	e := audit.Entry{Action: auditExport, Actor: actor, Target: sessionTarget(sess),
		Details: map[string]any{"recording_id": sess.Recording.ID, "session": sess.ID}}
	if err != nil {
		e.Outcome, e.Code = audit.OutcomeFailure, "export_failed"
		e.Details["error"] = err.Error()
	} else {
		e.Details["manifest_sha256"] = manifestSHA256
	}
	if rerr := s.o.Recorder.Record(ctx, e); rerr != nil {
		s.log.Error("recording: auditing an export", slog.String("error", rerr.Error()))
	}
}
