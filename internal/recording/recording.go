// Package recording keeps Tidepool's sessions and their recordings (PRD
// §7.15, §10.1, §10.2): a row in sessions for every shell, command and
// subsystem a user runs through the gateway, and, when the template's
// recording policy asks for it, an asciicast v2 file of its terminal
// under <data_dir>/recordings/YYYY/MM/DD/<recording id>.cast.
//
// The gateway reports each session through Service.Open (a
// gateway.Tap). A session starts when the client asks for a shell, a
// command or a subsystem: its row is written, with a session.start audit
// entry and an activity line, and its recording opened. The policy is the
// one of the template version the server was made from: off records
// metadata only, output the terminal's output with its timing and size
// changes, and output_input also what the user types, in sessions with a
// terminal. sftp sessions and scp and rsync commands are file transfers,
// whose contents are never recorded (§7.11.4); scp and sftp sessions
// list their files (files.go), and one that stops speaking its protocol
// is recorded under the policy from there. A recording that can't be
// opened refuses the session, and one that can't be written ends it, with
// a message to the user: a session the policy says to record never runs
// unrecorded. When the session ends, however it ends, the recording is
// flushed, fsynced and closed, and the row gets its end, exit status and
// byte counts, with a session.end entry.
//
// Recover closes, at startup, what a stopped server left open.
// Recordings are archived, deleted and rehydrated under the retention
// stored with them when they started (retention.go, rehydrate.go), and
// a free-space reserve on the disk refuses new sessions and ends
// recorded ones when it runs low (disk.go). Search, export, legal hold
// and live view come later (§7.30, §7.17).
package recording

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Recording policies (§7.15.1).
const (
	PolicyOff         = "off"
	PolicyOutput      = "output"
	PolicyOutputInput = "output_input"
)

// Session kinds and paths (§10.1).
const (
	KindSSH  = "ssh"
	KindExec = "exec"
	KindSFTP = "sftp"
	// KindWeb is a web terminal's shell (§7.14).
	KindWeb = "web"
	// KindMosh is a mosh session's shell, or its command, through the
	// gateway (§7.13.2).
	KindMosh = "mosh"
	// KindJob is a non-interactive job's command, or the read of its
	// artifacts, through the gateway (§7.31).
	KindJob = "job"
	// KindForward and KindAgent are forwarded channels (§7.11.4):
	// metadata only, with their direction and address as the command.
	KindForward = gateway.ForwardPort
	KindAgent   = gateway.ForwardAgent

	PathGateway = "gateway"
)

// Recording states (§10.1).
const (
	StateRecording = "recording"
	StateLocal     = "local"
	// StateArchived is a recording copied to the archive backend, whose
	// local copy may still be kept (LocalPath) until its local
	// retention.
	StateArchived = "archived"
	// StateRehydrated is an archived recording whose local copy was
	// fetched back for playback.
	StateRehydrated = "rehydrated"
	StateDeleted    = "deleted"
)

// Why a session ended, beyond gateway.EndClient, gateway.EndTarget and
// gateway.EndGateway.
const (
	EndExit            = "exit"
	EndSignal          = "signal"
	EndRecordingFailed = "recording_failed"
	EndServerRestart   = "server_restart"
	// EndAccessRevoked is a direct session its agent ended because the
	// owner's access to the server was taken away (§7.12).
	EndAccessRevoked = "access_revoked"
)

// Audit actions.
const (
	auditStart = "session.start"
	auditEnd   = "session.end"
)

// Dir is the folder of the recordings under the data directory.
const Dir = "recordings"

// maxCommand is the most bytes of a command line kept.
const maxCommand = 4 << 10

// Default terminal size of a session without one, as OpenSSH's.
const (
	defaultWidth  = 80
	defaultHeight = 24
)

// What a user sees when their session can't be recorded.
var (
	refuseRecording = &gateway.Refusal{Code: EndRecordingFailed,
		Message: "the session can't be recorded right now, and this server's template requires it; try again later"}
	refuseEnv = &gateway.Refusal{Code: EndRecordingFailed,
		Message: "this session sends more environment variables, or a longer terminal name (TERM), than can be recorded, and your access needs them recorded; send less (SendEnv and SetEnv in your SSH config)"}
	refuseUnfit = &gateway.Refusal{Code: EndRecordingFailed,
		Message: "session ended: your client sent a signal, a break or a change of the terminal's size that can't be recorded, and your access needs them recorded"}
	refuseStart = &gateway.Refusal{Code: "session_failed",
		Message: "the gateway couldn't start the session; try again in a moment"}
	// errEnded refuses what comes after a session's Close, which nothing
	// would record.
	errEnded = errors.New("recording: the session has ended")
)

// ErrNotFound means there is no such session or recording.
var ErrNotFound = errors.New("recording: not found")

// ErrNotReady means a recording's file can't be read now: it is still
// being recorded, or isn't on this disk.
var ErrNotReady = errors.New("recording: the recording isn't ready")

// TargetInfo is what a session needs to know about its target.
type TargetInfo struct {
	// OwnerID is the user whose server it is.
	OwnerID string
	// Policy is its template's recording policy: off, output or
	// output_input.
	Policy string
	// AllInput has the input of a session without a terminal recorded
	// too, with the policy output_input: by default it isn't, as it is
	// usually data piped to a command.
	AllInput bool
	// Retention is the recording retention of its template's current
	// version, or of its host profile (§7.16), stored with each
	// recording it starts; a value of 0 is the global one.
	Retention Retention
}

// Retention is the retention in force when a recording starts (§7.16).
type Retention struct {
	ArchiveAfter, Local, Archive time.Duration
}

// RetentionOf is a template's or host profile's recording retention.
func RetentionOf(r config.RetentionTimes) Retention {
	return Retention{ArchiveAfter: r.ArchiveAfter.Std(), Local: r.Local.Std(), Archive: r.Archive.Std()}
}

// or returns r with each value it doesn't set taken from g.
func (r Retention) or(g Retention) Retention {
	pick := func(v, d time.Duration) time.Duration {
		if v > 0 {
			return v
		}
		return d
	}
	return Retention{ArchiveAfter: pick(r.ArchiveAfter, g.ArchiveAfter), Local: pick(r.Local, g.Local),
		Archive: pick(r.Archive, g.Archive)}
}

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Recorder *audit.Recorder
	Feed     *activity.Feed
	// Lookup finds the owner of a session's target and the policy it is
	// recorded with. Required.
	Lookup func(ctx context.Context, info gateway.TapInfo) (TargetInfo, error)
	// DirectHosts says whose the direct sessions on registered hosts are.
	// Without it their agents' sessions are refused.
	DirectHosts DirectHosts
	// DataDir returns the data directory; recordings go in its
	// recordings folder. Required.
	DataDir func() string
	// Retention returns the retention values in force. Optional.
	Retention func() Retention
	// Finished, when set, is called in the transaction that ends a
	// session whose recording was kept on disk, with the recording's id,
	// so search can index it once it commits (§7.30.1). Optional.
	Finished func(ctx context.Context, tx *sql.Tx, recordingID string) error
	// Config returns the configuration in force, for the archive
	// backend, the retention floor and the disk reserve (§7.16).
	// Optional: without it nothing is archived and there is no reserve.
	Config func() *config.Config
	// Queue runs the archive's jobs (retention.go). Optional: without
	// it nothing is archived, deleted or rehydrated.
	Queue *jobs.Queue
	// HTTP makes the S3 archive backend's requests; http.DefaultClient
	// when nil.
	HTTP *http.Client
	// FreeSpace returns the space available on the filesystem holding
	// a path, for the disk reserve; statfs when nil.
	FreeSpace func(path string) (int64, error)
	Clock     clock.Clock
	Logger    *slog.Logger
}

// Service keeps sessions and recordings.
type Service struct {
	o   Options
	st  *store.Store
	clk clock.Clock
	log *slog.Logger
	// onEnd, when set, is called with each session's id once it has
	// ended, for tests.
	onEnd func(id string)
	// create makes a recording's file; openFile but in tests.
	create func(path string) (File, error)
	// sink keeps the sessions taps record: the Service itself, or a
	// Spool's.
	sink sink
	// locks serializes the writes of a direct session's recording.
	locks *sessionLocks
	// beforeClose, when set, is called with each session's id as
	// closeOpen comes to it, for tests.
	beforeClose func(id string)
	// disk watches the free space under the recordings folder
	// (disk.go).
	disk *diskWatch
	// rehydrates follows the rehydrations running (rehydrate.go).
	rehydrates *rehydrates
}

// New returns a Service.
func New(o Options) (*Service, error) {
	if o.Store == nil || o.Recorder == nil || o.Feed == nil || o.Lookup == nil || o.DataDir == nil {
		return nil, errors.New("recording: Store, Recorder, Feed, Lookup and DataDir are required")
	}
	s := &Service{o: o, st: o.Store, clk: o.Clock, log: o.Logger,
		create: func(path string) (File, error) { return openFile(path) }, locks: &sessionLocks{},
		disk: newDiskWatch(), rehydrates: newRehydrates()}
	s.sink = s
	if s.clk == nil {
		s.clk = clock.New()
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.o.Retention == nil {
		s.o.Retention = func() Retention { return Retention{} }
	}
	if o.FreeSpace != nil {
		s.disk.free = o.FreeSpace
	}
	if s.o.Queue != nil {
		s.registerJobs(s.o.Queue)
	}
	return s, nil
}

// WithClock returns a Service like s that times what it records on clk,
// for the UI test server, which records a session with a timeline
// without waiting through it.
func (s *Service) WithClock(clk clock.Clock) *Service {
	c := *s
	c.clk = clk
	if s.sink == sink(s) {
		c.sink = &c
	}
	return &c
}

func newID() string { return strings.ToLower(rand.Text()) }

// Session is one session, with its recording when it has one.
type Session struct {
	ID         string
	Seq        int64
	TargetKind string
	TargetID   string
	TargetName string
	// OwnerID is the target's owner, "" when the target is gone.
	OwnerID  string
	UserID   string
	Username string
	Login    string
	Kind     string
	Path     string
	Command  string
	// CommandBytes is the command line's full length when Command holds
	// only its start, 0 when it is whole.
	CommandBytes int64
	// ForwardAnswer is what became of a request for a remote forward
	// (gateway.AnswerGranted and the others), "" for any other session, and
	// ForwardPort the port that the host granted, 0 when it isn't known.
	ForwardAnswer string
	ForwardPort   int
	// EnvVars is how many environment variables the client of a file
	// transfer set whose input is recorded otherwise (TargetInfo.AllInput):
	// only their number is kept. It is 0 for any other session.
	EnvVars    int
	PTY        bool
	StartedAt  time.Time
	EndedAt    time.Time
	EndReason  string
	ExitStatus *int
	ClientAddr string
	BytesIn    int64
	BytesOut   int64
	Recording  *Recording
	// Transfer is the protocol of a file transfer (scp, sftp or rsync),
	// "" for any other session. Its files are read with Files; an rsync
	// session lists none (§7.11.4).
	Transfer string
	// FilesIncomplete marks a transfer whose file list stopped early,
	// and FilesOmitted counts the files past MaxFiles.
	FilesIncomplete bool
	FilesOmitted    int
}

// Live reports whether the session is still running.
func (s Session) Live() bool { return s.EndedAt.IsZero() }

// TransferRsync is the Transfer of an rsync session, which lists no
// files.
const TransferRsync = transferRsync

// ListsFiles reports whether s is a transfer that lists its files once it
// ends: scp and sftp.
func (s Session) ListsFiles() bool { return s.Transfer == transferSCP || s.Transfer == transferSFTP }

// UnlistedTransfer reports whether s is a file transfer from before
// transfers listed their files, which has no Transfer. One whose command
// line was cut isn't: what was cut off can make it something else.
func (s Session) UnlistedTransfer() bool {
	return s.Transfer == "" && s.CommandBytes == 0 && fileTransfer(s.Kind, s.Command, s.PTY) != ""
}

// Recording is a session's terminal capture.
type Recording struct {
	ID        string
	SessionID string
	Policy    string
	State     string
	// LocalPath is the file's path under the data directory.
	LocalPath string
	Size      int64
	SHA256    string
	// Incomplete marks a recording that stopped early: a write or
	// fsync failed, or the server stopped while it ran.
	Incomplete bool
	// ArchiveRef names its copy in the archive backend, once archived
	// (§7.16); ArchivedAt is when it got there.
	ArchiveRef string
	ArchivedAt time.Time
	// RehydratedAt is when its local copy was fetched back from the
	// archive, while it is rehydrated.
	RehydratedAt time.Time
	// DeletedAt is when it was deleted for good, and DeletingAt when
	// its deletion from the archive began.
	DeletedAt  time.Time
	DeletingAt time.Time
	// LegalHold exempts it from every deletion (§7.30.4), and Hold
	// says why, who placed it and when, while it is held.
	LegalHold bool
	Hold      Hold
	// Retention is the retention stored with it when its session
	// started; a value of 0 is unset, and the global one applies.
	Retention Retention
	// ArchiveError is why its last archive run failed, until it is
	// archived.
	ArchiveError string
}

// OnDisk reports whether the recording has a local copy to read: a
// closed recording not yet archived, an archived one whose local copy
// is still kept, or a rehydrated one.
func (r Recording) OnDisk() bool {
	return r.LocalPath != "" && (r.State == StateLocal || r.State == StateArchived || r.State == StateRehydrated)
}

// localPath is where a recording made at t is kept, under the data
// directory (§10.2).
func localPath(id string, t time.Time) string {
	t = t.UTC()
	return filepath.Join(Dir, t.Format("2006"), t.Format("01"), t.Format("02"), id+".cast")
}

// abs is a recording's path under the data directory as an absolute
// path, refusing one that leaves the recordings folder.
func (s *Service) abs(rel string) (string, error) {
	clean := filepath.Clean(rel)
	if filepath.IsAbs(clean) || !strings.HasPrefix(clean, Dir+string(filepath.Separator)) {
		return "", fmt.Errorf("recording: path %q is outside the recordings folder", rel)
	}
	return filepath.Join(s.o.DataDir(), clean), nil
}

// cut shortens s to at most n bytes of valid UTF-8, which don't keep the
// rest of s in memory.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.Clone(strings.ToValidUTF8(s[:n], ""))
}

// cutCommand shortens a command line to what is kept of it, and returns
// its full length when that isn't all of it. Each byte that isn't UTF-8
// becomes U+FFFD, so what the command hid in such bytes still shows.
func cutCommand(s string) (string, int64) {
	var b strings.Builder
	for _, r := range s {
		if b.Len()+utf8.RuneLen(r) > maxCommand {
			return b.String(), int64(len(s))
		}
		b.WriteRune(r)
	}
	return b.String(), 0
}

// nullBytes is n for a column that is NULL for 0.
func nullBytes(n int64) sql.NullInt64 { return sql.NullInt64{Int64: n, Valid: n > 0} }

// Short is a duration as the activity feed says it: 1h2m, 4m12s, 9s.
func Short(d time.Duration) string {
	d = d.Round(time.Second)
	h, m, sec := int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60
	switch {
	case h > 0:
		return fmt.Sprintf("%dh%dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm%ds", m, sec)
	}
	return fmt.Sprintf("%ds", sec)
}

// Recover closes what a server that stopped without closing its
// sessions left open: each session still running ends with
// server_restart, at its recording's last write when it has one, and
// each recording still recording is cut to its last whole line, fsynced
// and marked local and incomplete, or deleted when its file is gone. A
// file it can't repair is logged and its recording marked incomplete,
// so one bad file doesn't keep the server from starting. Recording files
// no row names, left by a crash between making the file and recording
// it, are removed once they are older than OrphanGrace. Call it at
// startup, before the gateway listens. It returns how many sessions it
// closed.
func (s *Service) Recover(ctx context.Context) (int, error) {
	s.sweep(ctx)
	// A direct session is its agent's to end (§7.12), unless its server
	// is gone.
	return s.closeOpen(ctx, `s.path != 'direct' OR `+goneTarget, EndServerRestart)
}

// goneTarget is that the session's server is terminated or gone, or its host
// deregistered.
const goneTarget = `(s.target_kind = 'vm' AND (v.id IS NULL OR v.state = 'terminated') OR
	s.target_kind = 'host' AND NOT EXISTS (SELECT 1 FROM hosts h WHERE h.id = s.target_id AND h.deregistered_at IS NULL))`

// DirectSweepEvery is how often the control server ends the open direct
// sessions of servers that are gone (RunDirectSweep).
const DirectSweepEvery = time.Minute

// CloseGoneDirect ends the open direct sessions of servers that are
// terminated or gone, and of deregistered hosts, whose agents can't end them any more, as the
// server closing them: each recording is cut to its last whole line and
// marked incomplete (§7.12). It returns how many it ended.
func (s *Service) CloseGoneDirect(ctx context.Context) (int, error) {
	return s.closeOpen(ctx, `s.path = 'direct' AND `+goneTarget, gateway.EndTarget)
}

// RunDirectSweep runs CloseGoneDirect every DirectSweepEvery until ctx
// ends, logging what fails.
func (s *Service) RunDirectSweep(ctx context.Context) {
	t := s.clk.NewTicker(DirectSweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
			if _, err := s.CloseGoneDirect(ctx); err != nil && ctx.Err() == nil {
				s.log.Error("recording: ending the direct sessions of servers that are gone", slog.String("error", err.Error()))
			}
		}
	}
}

// closeOpen ends the open sessions where cond holds, with reason.
func (s *Service) closeOpen(ctx context.Context, cond, reason string) (int, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, sessionQuery+` WHERE s.ended_at IS NULL AND (`+cond+`) ORDER BY s.seq`)
	if err != nil {
		return 0, err
	}
	open, err := scanSessions(rows)
	if err != nil {
		return 0, err
	}
	closed := 0
	for _, sess := range open {
		if s.beforeClose != nil {
			s.beforeClose(sess.ID)
		}
		ok, err := s.closeOne(ctx, sess.ID, reason)
		if err != nil {
			return closed, err
		}
		if ok {
			closed++
			s.log.Info("recording: closed a session left open", slog.String("session", sess.ID))
		}
	}
	return closed, nil
}

// errClosed means a session closeOne came to had already ended.
var errClosed = errors.New("recording: the session has already ended")

// closeOne ends the session with the id, which closeOpen found open,
// with reason. It holds the session's lock, so an agent's append or end
// doesn't run meanwhile. The recording is repaired first, and the
// session is then claimed and finished in one transaction, so a crash or
// a failed transaction leaves it open for the next sweep or Recover. It
// reports false for a session that ended meanwhile, as through
// EndDirect, which is neither repaired nor audited again.
func (s *Service) closeOne(ctx context.Context, id, reason string) (bool, error) {
	defer s.locks.lock(id)()
	// Read under the lock: an append may have made its recording since,
	// or an end finished it.
	sess, err := s.Get(ctx, id)
	if err != nil {
		return false, err
	}
	end := s.clk.Now()
	r := sess.Recording
	var res *Result
	state := ""
	if r != nil && r.State == StateRecording {
		var mod time.Time
		out, mt, err := s.repair(r.LocalPath)
		switch {
		case errors.Is(err, os.ErrNotExist):
			state = StateDeleted
		case err != nil:
			s.log.Error("recording: repairing a recording left open; marking it incomplete", slog.String("recording", r.ID),
				slog.String("error", err.Error()))
			state = StateLocal
		default:
			state, res, mod = StateLocal, &out, mt
		}
		if !mod.IsZero() && mod.After(sess.StartedAt) && mod.Before(end) {
			end = mod
		}
	}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		// A transfer's files are kept when it ends, so one left open has
		// an incomplete list.
		claim, err := tx.ExecContext(ctx, `UPDATE sessions SET ended_at = ?, end_reason = ?,
			files_incomplete = COALESCE(transfer IN ('scp', 'sftp'), 0) WHERE id = ? AND ended_at IS NULL`,
			end.UTC(), reason, sess.ID)
		if err != nil {
			return err
		}
		if n, _ := claim.RowsAffected(); n == 0 {
			return errClosed
		}
		if state != "" {
			if err := s.finishRecording(ctx, tx, r.ID, state, res, true); err != nil {
				return err
			}
		}
		if sess.Kind == KindForward || sess.Kind == KindAgent {
			// Forwarded channels are metadata only, never audited.
			return nil
		}
		return s.o.Recorder.RecordTx(ctx, tx, audit.Entry{At: end, Action: auditEnd,
			Actor:   &audit.Actor{Kind: audit.KindSystem, Name: "system"},
			Target:  audit.Target{Type: sess.TargetKind, ID: sess.TargetID, Name: sess.TargetName},
			Details: map[string]any{"session": sess.ID, "kind": sess.Kind, "reason": reason, "user_id": sess.UserID}})
	})
	if errors.Is(err, errClosed) {
		return false, nil
	}
	return err == nil, err
}

// repair cuts a recording's file to its last whole line, fsyncs it, and
// returns its size, SHA-256 and when it was last written.
func (s *Service) repair(rel string) (Result, time.Time, error) {
	path, err := s.abs(rel)
	if err != nil {
		return Result{}, time.Time{}, err
	}
	return repairFile(path)
}

// repairFile is repair for a file at path.
func repairFile(path string) (Result, time.Time, error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return Result{}, time.Time{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return Result{}, time.Time{}, err
	}
	sum := sha256.New()
	var size, whole int64
	br := bufio.NewReader(f)
	for {
		line, err := br.ReadBytes('\n')
		size += int64(len(line))
		if bytes.HasSuffix(line, []byte{'\n'}) {
			sum.Write(line)
			whole = size
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Result{}, time.Time{}, err
		}
	}
	if whole != size {
		if err := f.Truncate(whole); err != nil {
			return Result{}, time.Time{}, err
		}
	}
	if err := f.Sync(); err != nil {
		return Result{}, time.Time{}, err
	}
	return Result{Size: whole, SHA256: hex.EncodeToString(sum.Sum(nil))}, info.ModTime(), nil
}

// finishRecording records a recording's end state and its file's size
// and checksum, and hands a recording kept on disk to Options.Finished.
func (s *Service) finishRecording(ctx context.Context, tx *sql.Tx, id, state string, res *Result, incomplete bool) error {
	var err error
	if res == nil {
		_, err = tx.ExecContext(ctx, `UPDATE recordings SET state = ?, incomplete = ?,
			local_path = CASE WHEN ? = 'deleted' THEN NULL ELSE local_path END WHERE id = ?`, state, incomplete, state, id)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE recordings SET state = ?, size_bytes = ?, sha256 = ?, incomplete = ? WHERE id = ?`,
			state, res.Size, res.SHA256, incomplete, id)
	}
	if err != nil || state != StateLocal || s.o.Finished == nil {
		return err
	}
	return s.o.Finished(ctx, tx, id)
}

// Servers reads servers (vms.Service).
type Servers interface {
	Get(ctx context.Context, id string) (vms.VM, error)
}

// Versions reads templates and their versions (templates.Service).
type Versions interface {
	Version(ctx context.Context, id string, version int) (templates.Version, error)
	Get(ctx context.Context, id string) (templates.Template, error)
}

// ServerLookup is LookupByKind's for servers: the owner, the recording
// policy of the template version the server was made from (§7.28), and
// the recording retention of its template's current version, so
// publishing a new version changes the recordings made after it
// (§7.16). A policy this release doesn't know records output, so a
// session is never recorded less than asked. Registered hosts have their
// own (LookupByKind).
func ServerLookup(servers Servers, versions Versions) func(ctx context.Context, t gateway.Target) (TargetInfo, error) {
	return func(ctx context.Context, t gateway.Target) (TargetInfo, error) {
		if t.Agent.Kind != pki.KindVM {
			return TargetInfo{}, fmt.Errorf("recording: no lookup for %s targets", t.Agent.Kind)
		}
		v, err := servers.Get(ctx, t.Agent.ID)
		if err != nil {
			return TargetInfo{}, err
		}
		ver, err := versions.Version(ctx, v.TemplateID, v.TemplateVersion)
		if err != nil {
			return TargetInfo{}, err
		}
		policy := ver.Settings.Recording
		switch policy {
		case PolicyOff, PolicyOutput, PolicyOutputInput:
		default:
			policy = PolicyOutput
		}
		// A guest's sessions on a shared server are always recorded in
		// full, whatever the template says (§7.17.1).
		if t.Guest {
			policy = PolicyOutputInput
		}
		tpl, err := versions.Get(ctx, v.TemplateID)
		if err != nil {
			return TargetInfo{}, err
		}
		return TargetInfo{OwnerID: v.OwnerID, Policy: policy, Retention: RetentionOf(tpl.Settings.RecordingRetention)}, nil
	}
}
