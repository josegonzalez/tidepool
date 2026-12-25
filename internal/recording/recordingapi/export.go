package recordingapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/audit/auditapi"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/bundle"
	"github.com/josegonzalez/tidepool/internal/server"
)

// Export bundles (PRD §7.30.3): GET /api/recordings/{id}/export streams
// a recording's signed bundle (internal/recording/bundle), built as the
// recording is read, from the disk or straight from the archive, so an
// archived recording needs no rehydrate. Whoever sees the recording may
// export it, and so may a user whose permission sets give
// recordings.export all, for any recording. The route can outlast the
// request timeout, so it is mounted with the streams, each write given
// exportWriteWindow to reach the client. GET
// /api/recordings/export-key publishes the key that signs bundles.

// exportWriteWindow is how long each write of a bundle may take to reach
// the client.
const exportWriteWindow = 30 * time.Second

// The limits of exports (§7.30.3): how many run at once for one user
// and in all, answered 429 past them with exportRetryAfter, and how
// long one may take in all: exportBaseWindow plus a second for each
// exportRate bytes of the recording, at most exportMaxWindow.
const (
	MaxUserExports   = 2
	MaxExports       = 8
	exportRetryAfter = 30 * time.Second
	exportBaseWindow = 5 * time.Minute
	exportRate       = 256 << 10
	exportMaxWindow  = 30 * time.Minute
)

// exportWindow is how long an export of a recording of size bytes may
// take in all.
func exportWindow(size int64) time.Duration {
	return min(exportBaseWindow+time.Duration(size/exportRate)*time.Second, exportMaxWindow)
}

// StreamOptions configures the export route.
type StreamOptions struct {
	// Service is sessions and recordings. Required.
	Service *recording.Service
	// Signer returns the key that signs bundles: the gateway host key.
	// Required.
	Signer func() ssh.Signer
	// PublicURL returns the installation's public URL, which bundles
	// name; optional.
	PublicURL func() string
	// Permissions returns a user's permission sets' union, for
	// recordings.export; without it only those who see a recording
	// export it.
	Permissions Perms
	Clock       clock.Clock
	Logger      *slog.Logger
}

type exporter struct {
	o StreamOptions

	mu     sync.Mutex
	total  int
	byUser map[string]int
}

// begin claims a place for one of the user's exports, false past the
// limits; end gives it back.
func (e *exporter) begin(userID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.total >= MaxExports || e.byUser[userID] >= MaxUserExports {
		return false
	}
	e.total++
	e.byUser[userID]++
	return true
}

func (e *exporter) end(userID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.total--
	if e.byUser[userID]--; e.byUser[userID] == 0 {
		delete(e.byUser, userID)
	}
}

// MountStreams returns the function that adds the export routes to a
// router, for server.Options.MountStreams.
func MountStreams(o StreamOptions) func(chi.Router) {
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.PublicURL == nil {
		o.PublicURL = func() string { return "" }
	}
	e := &exporter{o: o, byUser: map[string]int{}}
	return func(r chi.Router) {
		r.Get("/api/recordings/export-key", e.key)
		r.Get("/api/recordings/{id}/export", e.export)
		// A HEAD would read and audit nothing, so it is refused.
		r.Head("/api/recordings/{id}/export", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Allow", http.MethodGet)
			server.WriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Export a bundle with GET.")
		})
	}
}

// SigningKeyJSON is the key that signs bundles as the API shows it.
func SigningKeyJSON(pub ssh.PublicKey) gen.RecordingSigningKey {
	s := bundle.SignerOf(pub)
	return gen.RecordingSigningKey{PublicKey: s.PublicKey, Fingerprint: s.Fingerprint, Namespace: bundle.Namespace,
		AllowedSigners: "tidepool namespaces=\"" + bundle.Namespace + "\" " + s.PublicKey}
}

func (e *exporter) key(w http.ResponseWriter, _ *http.Request) {
	server.WriteJSON(w, http.StatusOK, SigningKeyJSON(e.o.Signer().PublicKey()))
}

// exports reports whether the principal may export the session's
// recording: they see it, or their permission sets give
// recordings.export all, through a token not limited to other servers.
// A token limited to servers never exports a host's session.
func (e *exporter) exports(ctx context.Context, p *auth.Principal, s recording.Session) (bool, error) {
	if p == nil || (p.Method == auth.MethodToken && len(p.Servers) > 0 && s.TargetKind != pki.KindVM) {
		return false, nil
	}
	if ok, err := SeesShared(ctx, p, s, LevelExport); ok || err != nil {
		return ok, err
	}
	if e.o.Permissions == nil || p.ActsAsAdmin() || (s.TargetKind == pki.KindVM && !p.AllowsServer(s.TargetID)) {
		return false, nil
	}
	ps, err := e.o.Permissions(ctx, p.User.ID)
	return ps.Recordings.Export == permissions.RecordingsAll, err
}

// bundleSession is session.json in a bundle.
type bundleSession struct {
	Session    gen.Session `json:"session"`
	ExportedAt time.Time   `json:"exported_at"`
	ExportedBy struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"exported_by"`
	// AuditTruncated says audit.jsonl stops at recording.MaxBundleAudit
	// entries.
	AuditTruncated bool `json:"audit_truncated"`
}

// deadlineWriter gives each write to a response exportWriteWindow to
// reach the client, never past the export's end, and fails once ctx
// ends: signing out, disabling the user or revoking the token ends an
// export as it ends a stream.
type deadlineWriter struct {
	ctx context.Context
	w   http.ResponseWriter
	rc  *http.ResponseController
	end time.Time
}

func (d deadlineWriter) Write(p []byte) (int, error) {
	if err := d.ctx.Err(); err != nil {
		return 0, err
	}
	// A network deadline is wall-clock time, not the injected clock's.
	dl := time.Now().Add(exportWriteWindow)
	if d.end.Before(dl) {
		dl = d.end
	}
	_ = d.rc.SetWriteDeadline(dl)
	return d.w.Write(p)
}

// auditLine is an audit entry as audit.jsonl holds it: for someone who
// doesn't see the whole audit, without the addresses, token ids and
// request ids of who acted.
func auditLine(ev audit.Event, full bool) gen.AuditEvent {
	out := auditapi.EventJSON(ev)
	if !full {
		out.ClientIp, out.RequestId, out.Actor.TokenId = nil, nil, nil
	}
	return out
}

// writeAudit writes the session's audit.jsonl lines to w, up to through
// when it is set.
func (e *exporter) writeAudit(ctx context.Context, w io.Writer, s recording.Session, view recording.AuditView,
	through int64) (int64, bool, error) {
	enc := json.NewEncoder(w)
	return e.o.Service.RelatedAudit(ctx, s, view, through, func(ev audit.Event) error {
		return enc.Encode(auditLine(ev, view != recording.AuditSession))
	})
}

// auditView is how much of the audit the principal's bundle holds:
// silent watches for admins only, every other entry for those who see
// holds, and the session's own for everyone else.
func auditView(p *auth.Principal, full bool) recording.AuditView {
	switch {
	case p.ActsAsAdmin():
		return recording.AuditAdmin
	case full:
		return recording.AuditAll
	}
	return recording.AuditSession
}

// countingHash counts and hashes what is written to it.
type countingHash struct {
	n int64
	h hash.Hash
}

func (c *countingHash) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return c.h.Write(p)
}

func (e *exporter) export(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := auth.FromContext(ctx)
	s, err := e.o.Service.ByRecording(ctx, chi.URLParam(r, "id"))
	if err == nil {
		var ok bool
		if ok, err = e.exports(ctx, p, s); err == nil && !ok {
			err = recording.ErrNotFound
		}
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	if !e.begin(p.User.ID) {
		w.Header().Set("Retry-After", strconv.Itoa(int(exportRetryAfter/time.Second)))
		server.WriteError(w, http.StatusTooManyRequests, "rate_limited",
			"Too many exports are running; try again after Retry-After seconds.")
		return
	}
	defer e.end(p.User.ID)
	end := time.Now().Add(exportWindow(s.Recording.Size))
	ctx, cancel := context.WithDeadline(WithHolds(ctx, e.o.Permissions), end)
	defer cancel()
	view := auditView(p, SeesHolds(ctx))
	cast, err := e.o.Service.OpenContent(ctx, *s.Recording)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer func() { _ = cast.Close() }()
	// The audit lines are read twice, never held whole: once to size
	// and hash them, and again as the bundle is written, through the
	// same last entry.
	ch := &countingHash{h: sha256.New()}
	last, more, err := e.writeAudit(ctx, ch, s, view, 0)
	if err != nil {
		writeErr(w, err)
		return
	}
	now := e.o.Clock.Now().UTC()
	meta := bundleSession{Session: SessionJSON(s), ExportedAt: now, AuditTruncated: more}
	meta.Session.Recording = RecordingJSON(ctx, e.o.Service, s)
	meta.ExportedBy.ID, meta.ExportedBy.Name = p.User.ID, p.User.Username
	session, _ := json.MarshalIndent(meta, "", "  ")
	h := w.Header()
	h.Set("Content-Type", "application/gzip")
	h.Set("Content-Disposition", `attachment; filename="`+s.Recording.ID+`.tidepool-export.tar.gz"`)
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	pr, pw := io.Pipe()
	written := make(chan struct{})
	go func() {
		defer close(written)
		if last == 0 {
			_ = pw.Close()
			return
		}
		_, _, err := e.writeAudit(ctx, pw, s, view, last)
		_ = pw.CloseWithError(err)
	}()
	sum, err := bundle.Write(deadlineWriter{ctx: ctx, w: w, rc: http.NewResponseController(w), end: end}, bundle.Input{
		Signer: e.o.Signer(), RecordingID: s.Recording.ID, SessionID: s.ID, Installation: e.o.PublicURL(), CreatedAt: now,
		Session: append(session, '\n'), Audit: pr, AuditSize: ch.n, AuditSHA256: hex.EncodeToString(ch.h.Sum(nil)),
		Cast: cast, CastSize: s.Recording.Size, CastSHA256: s.Recording.SHA256})
	_ = pr.CloseWithError(io.ErrClosedPipe)
	<-written
	actor := p.Actor()
	e.o.Service.AuditExport(context.WithoutCancel(ctx), s, &actor, sum, err)
	if err != nil {
		e.o.Logger.Error("recording: an export failed", slog.String("recording", s.Recording.ID), slog.String("error", err.Error()),
			slog.String("request_id", server.RequestID(ctx)))
		// The status is sent: end the response short, so the client
		// sees a failure rather than a bundle without its manifest.
		panic(http.ErrAbortHandler)
	}
}
