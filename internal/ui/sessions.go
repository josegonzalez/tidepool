package ui

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/recordingapi"
	"github.com/josegonzalez/tidepool/internal/server"
)

// Sessions in the UI (PRD §7.15, §14.3, §14.4, the session player in
// docs/internals/ui-layout.md's main screens): a server's recent
// sessions on its detail page, and the session player page, which plays
// a recording with asciinema-player, loaded only there. Both read
// through recording.Service with recordingapi's access rules, the API's
// own, so a session the caller can't see is missing here as it is
// there. Search in the session, export, legal hold and live view join
// with their features (§7.16, §7.17). Search in the session asks
// GET /api/sessions/{id}/matches for where the words appear and jumps
// the player there (static/player/player.js); the sessions page searches every
// session the viewer may search (sessions_search.go).

// sessionsPage is the session player's path prefix.
const sessionsPage = "/sessions"

// serverSessions is the most sessions a server's page lists.
const serverSessions = 10

// PlayerContentSecurityPolicy is the session player page's policy: the
// UI's own, plus the WebAssembly asciinema-player runs and the inline
// styles it sets on the terminal (PRD §11).
const PlayerContentSecurityPolicy = "default-src 'self'; " +
	"script-src 'self' 'wasm-unsafe-eval'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; " +
	"font-src 'self'; " +
	"connect-src 'self'; " +
	"object-src 'none'; " +
	"base-uri 'none'; " +
	"form-action 'self'; " +
	"frame-ancestors 'none'"

// kindNames say a session's kind as the pages do.
var kindNames = map[string]string{recording.KindSSH: "ssh", recording.KindExec: "exec", recording.KindSFTP: "sftp",
	recording.KindWeb: "web", recording.KindMosh: "mosh", recording.KindForward: "forward", recording.KindAgent: "agent",
	recording.KindJob: "job"}

// policyNames say a recording policy as the pages do.
var policyNames = map[string]string{recording.PolicyOutput: "output", recording.PolicyOutputInput: "output+input"}

// endNames say why a session ended.
var endNames = map[string]string{
	recording.EndExit:            "exited",
	recording.EndSignal:          "killed by a signal",
	"client_closed":              "the client disconnected",
	"target_closed":              "the server closed it",
	"gateway_closed":             "Tidepool closed it",
	recording.EndRecordingFailed: "recording failed",
	recording.EndServerRestart:   "Tidepool restarted",
	recording.EndAccessRevoked:   "access was taken away",
	recording.EndDiskFull:        "the control server's disk was almost full",
	"max_duration":               "it reached the longest a session may last",
	"idle_disconnect":            "it was idle too long",
}

// sessionView is a session as the pages show it.
type sessionView struct {
	ID, Href   string
	User       string
	Target     string
	TargetHref string
	// Kind is "ssh via gateway" and the like.
	Kind    string
	Command string
	// CommandCut says how much of a command line that was cut is kept.
	CommandCut string
	Started    dateText
	// Ended is empty while the session runs.
	Ended dateText
	// Duration is what became of it for a request for a remote forward.
	Duration string
	Live     bool
	// WatchHref and JoinHref are a live session's live page, view-only
	// and read-write, when the viewer may use them (live.go).
	WatchHref, JoinHref string
	End                 string
	// Recording is the policy as the page says it ("output+input"), or
	// "not recorded".
	Recording string
	CastURL   string
	// RecordingID is set with CastURL.
	RecordingID string
	// ExportURL downloads the recording's signed export bundle
	// (§7.30.3), once it is closed and until it is deleted.
	ExportURL  string
	Size       string
	Incomplete bool
	// Waiting says why there is nothing to play yet, or at all.
	Waiting string
	// Query and StartAt come from a search match the player was opened
	// from: the search to fill in, and the time to start at, in seconds.
	Query, StartAt string
	// Archive is the archive card of the session page (§7.16), and
	// Hold its legal hold card, for admins (§7.30.4).
	Archive *archiveView
	Hold    *holdView
	// Transfer is a file transfer's protocol (scp, sftp or rsync), and
	// Files its files on the session page (§7.11.4).
	Transfer        string
	Files           []fileView
	FilesIncomplete bool
	FilesOmitted    int
}

// fileView is a file of a transfer as the session page lists it.
type fileView struct {
	Path, Direction, Size, Outcome, Error string
	// Partly is set when only part of the file went through.
	Partly      bool
	Transferred string
}

// outcomeNames say how a file's transfer ended.
var outcomeNames = map[string]string{
	recording.OutcomeComplete: "complete",
	recording.OutcomePartial:  "partial",
	recording.OutcomeFailed:   "failed",
	recording.OutcomeUnknown:  "unknown",
}

func viewFiles(files []recording.TransferFile) []fileView {
	out := make([]fileView, len(files))
	for i, f := range files {
		out[i] = fileView{Path: f.Path, Direction: f.Direction, Size: size(f.Size), Outcome: outcomeNames[f.Outcome],
			Error: f.Error, Partly: f.Transferred < f.Size && f.Outcome != recording.OutcomeComplete,
			Transferred: size(f.Transferred)}
	}
	return out
}

func viewSession(s recording.Session, now time.Time) sessionView {
	v := sessionView{ID: s.ID, Href: sessionsPage + "/" + s.ID, User: s.Username, Target: s.TargetName,
		Kind: kindNames[s.Kind] + " via " + s.Path, Command: s.Command, Started: secondsOf(s.StartedAt), Live: s.Live(),
		Recording: "not recorded"}
	if s.CommandBytes > 0 {
		v.CommandCut = fmt.Sprintf("cut: only its start was kept, of %d bytes in all", s.CommandBytes)
	}
	if s.Path == recording.PathDirect {
		// Recorded on the server by its agent, not by the gateway
		// (§7.12).
		on := "server"
		if s.TargetKind == pki.KindHost {
			on = "host"
		}
		v.Kind = kindNames[s.Kind] + " direct, recorded by the " + on + "'s agent"
	}
	if v.User == "" {
		v.User = "a deleted user"
	}
	if s.TargetKind == pki.KindVM && s.OwnerID != "" {
		v.TargetHref = serversPage + "/" + s.TargetID
	} else if s.TargetKind == pki.KindHost {
		v.TargetHref = hostsPage + "/" + s.TargetID
	}
	end := now
	if !v.Live {
		v.Ended, end = secondsOf(s.EndedAt), s.EndedAt
		v.End = endNames[s.EndReason]
		if s.EndReason == recording.EndExit && s.ExitStatus != nil && *s.ExitStatus != 0 {
			v.End = "exited " + itoa(*s.ExitStatus)
		}
	}
	v.Duration = recording.Short(end.Sub(s.StartedAt))
	says := recording.ForwardSays(s.Command, s.ForwardAnswer, s.ForwardPort)
	switch {
	case says == "":
	case v.Live:
		v.Duration += ", " + says
	default:
		// Its end is the request's, which the forward can outlive.
		v.Duration, v.Ended = says, dateText{}
		if s.EndReason == gateway.EndTarget {
			v.End = ""
		}
	}
	v.Transfer, v.FilesIncomplete, v.FilesOmitted = s.Transfer, s.FilesIncomplete, s.FilesOmitted
	switch r := s.Recording; {
	case r == nil && s.Transfer == recording.TransferRsync:
		v.Waiting = "This session was an rsync file transfer, kept as metadata only: its contents are never recorded."
	case r == nil && s.Transfer != "":
		v.Waiting = "This session was a file transfer, kept as metadata only: its files are listed, never their contents."
	case r == nil && s.UnlistedTransfer():
		v.Waiting = "This session was a file transfer, kept as metadata only, from before transfers listed their files."
	case r == nil && says != "":
		v.Waiting = "This session was a request for a remote forward, kept as metadata only. Each forwarded channel that the gateway relays has a session of its own."
	case r == nil && s.Kind == recording.KindForward:
		v.Waiting = "This session was a forwarded channel, kept as metadata only: forwarded channels are never recorded."
	case r == nil && s.Kind == recording.KindAgent:
		v.Waiting = "This session was a forwarded agent channel, kept as metadata only: agent channels are never recorded."
	case r == nil && s.CommandBytes > 0 && s.Path == recording.PathDirect:
		// Its agent may not have said that it was a transfer.
		v.Waiting = "This session has no recording: its template records no sessions, or it was a file transfer, which its cut command doesn't show."
	case r == nil:
		v.Waiting = "This session wasn't recorded: its template records no sessions."
	case r.State == recording.StateRecording:
		v.Recording = policyNames[r.Policy]
		v.Waiting = "The session is still running; its recording plays once it ends."
	case r.OnDisk():
		v.Recording, v.RecordingID, v.CastURL, v.Size, v.Incomplete = policyNames[r.Policy], r.ID, recordingapi.CastURL(r.ID), size(r.Size), r.Incomplete
	case r.State == recording.StateDeleted:
		v.Recording, v.Incomplete = policyNames[r.Policy], r.Incomplete
		v.Waiting = "The recording was deleted under its retention."
	case r.ArchiveRef != "":
		v.Recording, v.Incomplete = policyNames[r.Policy], r.Incomplete
		v.Waiting = "The recording is in the archive, not on this server's disk. Fetch it back to play or download it."
	default:
		v.Recording = policyNames[r.Policy]
		v.Waiting = "The recording isn't on this server's disk any more."
	}
	return v
}

// secondsOf is t for a <time data-local="seconds">.
func secondsOf(t time.Time) dateText {
	t = t.UTC()
	return dateText{Text: t.Format("Jan 2 15:04:05"), ISO: t.Format(time.RFC3339)}
}

func itoa(n int) string { return strconv.Itoa(n) }

// size says a byte count in the largest unit that keeps it at least 1.
func size(n int64) string {
	const unit = 1024
	if n < unit {
		return itoa(int(n)) + " B"
	}
	units := []string{"KiB", "MiB", "GiB", "TiB"}
	f, i := float64(n)/unit, 0
	for f >= unit && i < len(units)-1 {
		f /= unit
		i++
	}
	whole := int(f)
	tenth := int((f - float64(whole)) * 10)
	if whole >= 100 || tenth == 0 {
		return itoa(whole) + " " + units[i]
	}
	return itoa(whole) + "." + itoa(tenth) + " " + units[i]
}

// recentSessions are the latest sessions the caller sees on a server or a
// registered host, by its kind (pki.KindVM or pki.KindHost), or none when
// sessions aren't served.
func (u *UI) recentSessions(r *http.Request, kind, id string) ([]sessionView, error) {
	if u.sessions == nil {
		return nil, nil
	}
	f := recording.Filter{TargetKind: kind, TargetID: id, Limit: serverSessions}
	if err := recordingapi.NarrowShared(r.Context(), auth.FromContext(r.Context()), false, recordingapi.LevelSee, &f); err != nil {
		return nil, err
	}
	list, err := u.sessions.List(r.Context(), f)
	if err != nil {
		return nil, err
	}
	now := u.clock.Now()
	out := make([]sessionView, 0, len(list))
	for _, s := range list {
		v := viewSession(s, now)
		u.liveLinks(r, &v)
		out = append(out, v)
	}
	return out, nil
}

func (u *UI) sessionPage(w http.ResponseWriter, r *http.Request) {
	s, err := recordingapi.Visible(r.Context(), u.sessions, auth.FromContext(r.Context()), chi.URLParam(r, "id"))
	if errors.Is(err, recording.ErrNotFound) {
		u.renderStatus(w, r, http.StatusNotFound, "session-missing", pageData{Title: "No such session", Nav: nav("Servers")})
		return
	}
	if err != nil {
		u.sessionPageFailed(w, r, err)
		return
	}
	v := viewSession(s, u.clock.Now())
	if v.CastURL != "" {
		v.Query = r.URL.Query().Get("q")
		if t, err := strconv.ParseFloat(r.URL.Query().Get("t"), 64); err == nil && t >= 0 {
			v.StartAt = strconv.FormatFloat(t, 'f', -1, 64)
		}
	}
	if s.TargetKind == pki.KindHost && !u.seesHost(r, s.TargetID) {
		v.TargetHref = ""
	}
	v.Archive = u.archiveOf(r, s)
	u.liveLinks(r, &v)
	v.Hold = holdOf(r, s)
	if rec := s.Recording; rec != nil && rec.State != recording.StateRecording && rec.State != recording.StateDeleted {
		v.ExportURL = "/api/recordings/" + rec.ID + "/export"
	}
	// rsync's files aren't listed (§7.11.4).
	if s.ListsFiles() && !s.Live() {
		files, err := u.sessions.Files(r.Context(), s.ID)
		if err != nil {
			u.sessionPageFailed(w, r, err)
			return
		}
		v.Files = viewFiles(files)
	}
	w.Header().Set("Content-Security-Policy", PlayerContentSecurityPolicy)
	u.renderPage(w, r, "session", pageData{Title: v.User + " on " + v.Target, Nav: nav("Servers"), Page: v})
}

// sessionPageFailed logs why the session page failed and says so.
func (u *UI) sessionPageFailed(w http.ResponseWriter, r *http.Request, err error) {
	u.logger.Error("ui: the session page failed", slog.String("error", err.Error()),
		slog.String("request_id", server.RequestID(r.Context())))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	http.Error(w, "The page could not be rendered.", http.StatusInternalServerError)
}
