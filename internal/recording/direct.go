package recording

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Direct sessions (§7.12, §7.13.4) are recorded by the server's agent,
// which reports each one to the control server as it can: StartDirect
// when it starts, AppendDirect with its recording's bytes as they are
// written, and EndDirect when it has ended and its recording has been
// sent. Everything the agent says is about its own server: the server's
// id comes from its certificate, never from what it sends, a session
// belongs to the account of that server's owner or, on a registered host, to
// the user of the lease it logged in with (§7.35.4), and only a direct
// session of that server that hasn't ended takes bytes or an end. So an
// agent can neither write another server's sessions nor touch a gateway
// session. What the agent records is only as trustworthy as the server
// it runs on: root there can change it (§7.6.5).

// PathDirect is the path of a direct session.
const PathDirect = "direct"

// Limits on what an agent sends.
const (
	// MaxDirectRecording is the most bytes a direct session's recording
	// takes; past it the agent stops sending and the recording is
	// incomplete.
	MaxDirectRecording = 1 << 30
	// MaxDirectOpen is the most direct sessions a server may have open
	// on the control server at once.
	MaxDirectOpen = 256
	// maxAddr is the most bytes of a client's address kept.
	maxAddr = 64
)

// Errors of the direct session calls.
var (
	// ErrDirectInvalid means the agent sent something that breaks the
	// rules: an unknown kind or end reason, a login that isn't an
	// account of the server, a bad file entry.
	ErrDirectInvalid = errors.New("recording: the agent's report isn't valid")
	// ErrDirectServer means the agent's server takes no direct
	// sessions: it is gone, terminating or terminated.
	ErrDirectServer = errors.New("recording: the server doesn't take direct sessions")
	// ErrDirectEnded means the session has already ended.
	ErrDirectEnded = errors.New("recording: the session has ended")
	// ErrDirectNotRecorded means the session's template doesn't record
	// sessions, so it takes no recording.
	ErrDirectNotRecorded = errors.New("recording: the session's template doesn't record sessions")
	// ErrDirectTooLarge means the recording would pass
	// MaxDirectRecording.
	ErrDirectTooLarge = errors.New("recording: the recording is too large")
	// ErrDirectTooMany means the server has MaxDirectOpen direct sessions
	// open.
	ErrDirectTooMany = errors.New("recording: the server has too many direct sessions open")
	// ErrDiskFull means the control server's disk is almost full
	// (disk.go), so it takes no more of a recording for now; the agent
	// keeps it in its spool and sends it later.
	ErrDiskFull = errors.New("recording: the control server's disk is almost full")
)

// OffsetError means an upload's offset isn't where the recording ends:
// Size is where it does, which the agent sends from.
type OffsetError struct{ Size int64 }

func (e *OffsetError) Error() string {
	return fmt.Sprintf("recording: the recording is %d bytes long", e.Size)
}

// refRE is an agent's name for a session.
var refRE = regexp.MustCompile(`^[a-z0-9]{1,64}$`)

// directKinds are the kinds a direct session can be.
var directKinds = []string{KindSSH, KindExec, KindSFTP, KindMosh}

// directEnds are the reasons a direct session can end.
var directEnds = []string{EndExit, EndSignal, gateway.EndClient, gateway.EndTarget, EndRecordingFailed, EndAccessRevoked}

// directDetails are a direct session's start audit details; a key
// fingerprint is marked unverified, as the server reported it.
func directDetails(sess Session, policy string, start DirectStart) map[string]any {
	d := map[string]any{"session": sess.ID, "kind": sess.Kind, "login": sess.Login, "path": PathDirect, "policy": policy}
	if start.KeyFingerprint != "" {
		d["key_fingerprint"], d["key_fingerprint_verified"] = cut(start.KeyFingerprint, maxAddr), false
	}
	if start.Lease != "" {
		d["lease"] = start.Lease
	}
	return d
}

// DirectStart is a direct session as its agent reports it starting.
type DirectStart struct {
	// Ref is the agent's own name for it, unique on its server.
	Ref string
	// Kind is ssh, exec, sftp or mosh.
	Kind string
	// Login is the account it logged in to.
	Login string
	// Lease is the lease it logged in with, on a registered host.
	Lease   string
	Command string
	// CommandBytes is its full length when the agent sent only its start.
	CommandBytes int64
	// Transfer is the protocol of a file transfer (scp, sftp or rsync),
	// used only when the command was cut: a whole one says it itself.
	Transfer   string
	PTY        bool
	StartedAt  time.Time
	ClientAddr string
	// KeyFingerprint is the key the session logged in with as the
	// server's wrapper read it, kept in the audit entry marked
	// unverified: the user can change what the wrapper reads.
	KeyFingerprint string
}

// DirectEnd is how a direct session ended, as its agent reports it.
type DirectEnd struct {
	EndedAt    time.Time
	Reason     string
	ExitStatus *int
	BytesIn    int64
	BytesOut   int64
	// Files is a transfer's file list, with FilesIncomplete and
	// FilesOmitted.
	Files           []TransferFile
	FilesIncomplete bool
	FilesOmitted    int
	// Recording is set when the session had one: what the agent wrote.
	Recording *DirectRecording
}

// DirectRecording is what the agent says it recorded: its size and
// SHA-256, and whether it stopped early or couldn't all be sent.
type DirectRecording struct {
	Size       int64
	SHA256     string
	Incomplete bool
}

// DirectHosts says whose the direct sessions on registered hosts are
// (§7.35.4).
type DirectHosts interface {
	// DirectOwner reads whose a session is that logged in with the lease,
	// ErrDirectInvalid for a lease that isn't the host's.
	DirectOwner(ctx context.Context, hostID, lease string) (DirectOwner, error)
	// DirectOpened is called once a session of the lease is kept.
	DirectOpened(ctx context.Context, hostID, lease string) error
}

// DirectOwner is whose a direct session on a registered host is.
type DirectOwner struct {
	HostName, UserID, Username, Login string
	// Since is when the lease was made.
	Since     time.Time
	Policy    string
	Retention Retention
}

// directTarget is a server or registered host as a direct session needs it.
// ownerID is "" for a host, which nobody owns.
type directTarget struct {
	name, ownerID, userID, username, login string
	since                                  time.Time
	policy                                 string
	retention                              Retention
}

// directTarget reads the target with the id for a direct session, which on a
// host logged in with the lease.
func (s *Service) directTarget(ctx context.Context, id pki.Identity, lease string) (directTarget, error) {
	if id.Kind != pki.KindHost {
		return s.directServer(ctx, id.ID)
	}
	if s.o.DirectHosts == nil {
		return directTarget{}, ErrDirectServer
	}
	o, err := s.o.DirectHosts.DirectOwner(ctx, id.ID, lease)
	if err != nil {
		return directTarget{}, err
	}
	return directTarget{name: o.HostName, userID: o.UserID, username: o.Username, login: o.Login, since: o.Since, policy: o.Policy, retention: o.Retention}, nil
}

// directServer reads the server with the id for a direct session.
func (s *Service) directServer(ctx context.Context, id string) (directTarget, error) {
	var d directTarget
	var uid int
	var state string
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT v.name, v.owner_id, u.username, u.uid, v.created_at, v.state
		FROM vms v JOIN users u ON u.id = v.owner_id WHERE v.id = ?`, id).
		Scan(&d.name, &d.ownerID, &d.username, &uid, &d.since, &state)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (state == string(vms.StateTerminating) || state == string(vms.StateTerminated)) {
		return d, ErrDirectServer
	}
	if err != nil {
		return d, err
	}
	d.userID, d.login = d.ownerID, vms.Login(d.username, uid)
	ti, err := s.o.Lookup(ctx, gateway.TapInfo{User: auth.User{ID: d.ownerID, Username: d.username},
		Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: id}, Name: d.name, Login: d.login}})
	if err != nil {
		return d, err
	}
	d.policy, d.retention = ti.Policy, ti.Retention
	return d, nil
}

// StartDirect keeps a direct session the agent of the server or host with
// the id reports, and returns it. A session the agent reported before under
// the same Ref is returned as it is, so a report sent again doesn't make
// another. A start time outside the server's life is taken as now.
func (s *Service) StartDirect(ctx context.Context, id pki.Identity, d DirectStart) (Session, error) {
	if !refRE.MatchString(d.Ref) || !slices.Contains(directKinds, d.Kind) ||
		!slices.Contains([]string{"", transferSCP, transferSFTP, transferRsync}, d.Transfer) {
		return Session{}, ErrDirectInvalid
	}
	if (d.Lease != "") != (id.Kind == pki.KindHost) {
		return Session{}, ErrDirectInvalid
	}
	if sess, err := s.directByRef(ctx, id, d.Ref); !errors.Is(err, ErrNotFound) {
		return sess, err
	}
	srv, err := s.directTarget(ctx, id, d.Lease)
	if err != nil {
		return Session{}, err
	}
	if d.Login != srv.login {
		return Session{}, ErrDirectInvalid
	}
	now := s.clk.Now()
	at := d.StartedAt
	if at.IsZero() || at.After(now) || at.Before(srv.since) {
		at = now
	}
	sess := Session{ID: newID(), TargetKind: id.Kind, TargetID: id.ID, TargetName: srv.name, OwnerID: srv.ownerID,
		UserID: srv.userID, Username: srv.username, Login: srv.login, Kind: d.Kind, Path: PathDirect,
		PTY: d.PTY, StartedAt: at, ClientAddr: cut(d.ClientAddr, maxAddr)}
	sess.Command, sess.CommandBytes = cutCommand(d.Command)
	sess.CommandBytes = max(sess.CommandBytes, d.CommandBytes)
	if sess.CommandBytes == 0 {
		sess.Transfer = fileTransfer(d.Kind, sess.Command, d.PTY)
	} else {
		// What was cut off can make it something else than its start
		// looks like; the agent saw all of it.
		sess.Transfer = d.Transfer
	}
	err = s.o.Feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		var open int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sessions WHERE target_kind = ? AND target_id = ?
			AND path = 'direct' AND ended_at IS NULL`, id.Kind, id.ID).Scan(&open); err != nil {
			return err
		}
		if open >= MaxDirectOpen {
			return ErrDirectTooMany
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, login, kind,
			path, command, command_bytes, pty, started_at, client_addr, transfer, agent_ref, direct_lease)
			VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM sessions), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			sess.ID, sess.TargetKind, sess.TargetID, sess.TargetName, sess.UserID, sess.Login, sess.Kind, PathDirect,
			nullString(sess.Command), nullBytes(sess.CommandBytes), sess.PTY, at.UTC(), nullString(sess.ClientAddr), nullString(sess.Transfer), d.Ref, nullString(d.Lease)); err != nil {
			return err
		}
		if err := s.o.Recorder.RecordTx(ctx, tx, audit.Entry{At: at, Action: auditStart, Actor: directActor(sess),
			Target:  audit.Target{Type: sess.TargetKind, ID: sess.TargetID, Name: sess.TargetName},
			Details: directDetails(sess, srv.policy, d)}); err != nil {
			return err
		}
		return record(activity.Entry{At: at, Kind: activity.KindSession, Action: auditStart, ActorID: sess.UserID,
			ActorName: sess.Username, OwnerID: sess.OwnerID, TargetType: sess.TargetKind, TargetID: sess.TargetID,
			TargetName: sess.TargetName, Summary: "direct " + sess.Kind + " session started"})
	})
	if err != nil {
		// Two reports of one session at once: the other made it.
		if again, gerr := s.directByRef(ctx, id, d.Ref); gerr == nil {
			return again, nil
		}
		return Session{}, err
	}
	if d.Lease != "" {
		// The session is kept, and every lease is looked at each minute.
		if err := s.o.DirectHosts.DirectOpened(ctx, id.ID, d.Lease); err != nil {
			s.log.Warn("recording: a direct session of a host", slog.String("session", sess.ID), slog.String("error", err.Error()))
		}
	}
	return sess, nil
}

// directActor is who a direct session's audit entries name: its user, as
// the agent reported it.
func directActor(s Session) *audit.Actor {
	return &audit.Actor{Kind: audit.KindUser, ID: s.UserID, Name: s.Username}
}

// directByRef is the session the agent reported under ref.
func (s *Service) directByRef(ctx context.Context, id pki.Identity, ref string) (Session, error) {
	return scanSession(s.st.ReadDB().QueryRowContext(ctx, sessionQuery+` WHERE s.target_kind = ? AND s.target_id = ?
		AND s.agent_ref = ?`, id.Kind, id.ID, ref))
}

// direct is the direct session with the id on the agent's server or host, which only its
// agent may write: ErrNotFound for any other.
func (s *Service) direct(ctx context.Context, agent pki.Identity, id string) (Session, error) {
	sess, err := s.Get(ctx, id)
	if err != nil {
		return Session{}, err
	}
	if sess.Path != PathDirect || sess.TargetKind != agent.Kind || sess.TargetID != agent.ID {
		return Session{}, ErrNotFound
	}
	return sess, nil
}

// AppendDirect adds the next n bytes of a direct session's recording,
// read from r, at offset, which must be where the recording ends so far
// (an OffsetError says where it does). The first bytes make the
// recording, under the policy of the session's template. Each append is
// fsynced before it is acknowledged. It returns the recording's size.
func (s *Service) AppendDirect(ctx context.Context, agent pki.Identity, id string, offset int64, r io.Reader, n int64) (int64, error) {
	// Appends to one session, its end and a sweep closing it take turns,
	// so none of them reads a file another is writing.
	defer s.locks.lock(id)()
	sess, err := s.direct(ctx, agent, id)
	if err != nil {
		return 0, err
	}
	if !sess.Live() {
		return 0, ErrDirectEnded
	}
	if s.diskCritical() {
		return 0, ErrDiskFull
	}
	rec := sess.Recording
	if rec == nil {
		if rec, err = s.directRecording(ctx, sess); err != nil {
			return 0, err
		}
	}
	path, err := s.abs(rec.LocalPath)
	if err != nil {
		return 0, err
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := info.Size()
	if offset != size {
		return size, &OffsetError{Size: size}
	}
	if size+n > MaxDirectRecording {
		return size, ErrDirectTooLarge
	}
	if _, err := f.Seek(size, io.SeekStart); err != nil {
		return size, err
	}
	w, err := io.CopyN(f, r, n)
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		// What reached the file stays; the agent sends again from where
		// it ends.
		return size + w, err
	}
	return size + w, nil
}

// directRecording makes a direct session's recording and its empty file.
func (s *Service) directRecording(ctx context.Context, sess Session) (*Recording, error) {
	var lease string
	if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT coalesce(direct_lease, '') FROM sessions WHERE id = ?`, sess.ID).Scan(&lease); err != nil {
		return nil, err
	}
	srv, err := s.directTarget(ctx, pki.Identity{Kind: sess.TargetKind, ID: sess.TargetID}, lease)
	if err != nil {
		return nil, err
	}
	if srv.policy != PolicyOutput && srv.policy != PolicyOutputInput {
		return nil, ErrDirectNotRecorded
	}
	rec := &Recording{ID: newID(), SessionID: sess.ID, Policy: srv.policy, State: StateRecording}
	path, err := s.file(rec, sess.StartedAt)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := s.create(path)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	ret := s.retention(srv.retention)
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		// Two first appends at once: the other made it.
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM recordings WHERE session_id = ?`, sess.ID).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return errRecordingExists
		}
		return insertRecording(ctx, tx, rec, ret)
	})
	if errors.Is(err, errRecordingExists) {
		_ = os.Remove(path)
		again, gerr := s.Get(ctx, sess.ID)
		if gerr != nil {
			return nil, gerr
		}
		return again.Recording, nil
	}
	if err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	return rec, nil
}

var errRecordingExists = errors.New("recording: the session already has a recording")

// EndDirect ends a direct session the server's agent reports ended. Its
// recording is cut to its last whole line, fsynced, and kept with the
// size and SHA-256 the control server reads from it; it is marked
// incomplete when the agent says so, or when what reached the control
// server isn't what the agent says it recorded. A session that already
// ended answers ErrDirectEnded.
func (s *Service) EndDirect(ctx context.Context, agent pki.Identity, id string, e DirectEnd) error {
	if !slices.Contains(directEnds, e.Reason) || len(e.Files) > MaxFiles || e.FilesOmitted < 0 || e.BytesIn < 0 || e.BytesOut < 0 {
		return ErrDirectInvalid
	}
	for _, f := range e.Files {
		if !validFile(f) {
			return ErrDirectInvalid
		}
	}
	// A sweep closing the session (CloseGoneDirect) waits, or has
	// finished it.
	defer s.locks.lock(id)()
	sess, err := s.direct(ctx, agent, id)
	if err != nil {
		return err
	}
	if !sess.Live() {
		return ErrDirectEnded
	}
	now := s.clk.Now()
	at := e.EndedAt
	if at.IsZero() || at.After(now) || at.Before(sess.StartedAt) {
		at = now
	}
	reason := e.Reason
	var res *Result
	state, incomplete := "", false
	if rec := sess.Recording; rec != nil {
		out, _, rerr := s.repair(rec.LocalPath)
		switch {
		case errors.Is(rerr, os.ErrNotExist):
			state, incomplete = StateDeleted, true
		case rerr != nil:
			return rerr
		default:
			state, res = StateLocal, &out
			incomplete = e.Recording == nil || e.Recording.Incomplete || e.Recording.Size != out.Size || e.Recording.SHA256 != out.SHA256
		}
	}
	// An agent that lists files saw a transfer, also when the command it
	// sent, cut, didn't show one. Of the commands only scp lists files.
	unnamed := sess.Transfer == "" && sess.Kind == KindExec && (len(e.Files) > 0 || e.FilesIncomplete || e.FilesOmitted > 0)
	if unnamed {
		sess.Transfer = transferSCP
	}
	var files *fileLog
	if sess.ListsFiles() {
		files = &fileLog{incomplete: e.FilesIncomplete, omitted: e.FilesOmitted}
		for _, f := range e.Files {
			files.add(f)
		}
	}
	dur := at.Sub(sess.StartedAt)
	return s.o.Feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		var exit any
		if e.ExitStatus != nil {
			exit = *e.ExitStatus
		}
		r, err := tx.ExecContext(ctx, `UPDATE sessions SET ended_at = ?, end_reason = ?, exit_status = ?, bytes_in = ?,
			bytes_out = ? WHERE id = ? AND ended_at IS NULL`, at.UTC(), reason, exit, e.BytesIn, e.BytesOut, sess.ID)
		if err != nil {
			return err
		}
		if n, _ := r.RowsAffected(); n == 0 {
			return ErrDirectEnded
		}
		if unnamed {
			if _, err := tx.ExecContext(ctx, `UPDATE sessions SET transfer = ? WHERE id = ?`, sess.Transfer, sess.ID); err != nil {
				return err
			}
		}
		if files != nil {
			if err := saveFiles(ctx, tx, sess.ID, files); err != nil {
				return err
			}
		}
		details := map[string]any{"session": sess.ID, "kind": sess.Kind, "path": PathDirect, "reason": reason,
			"bytes_in": e.BytesIn, "bytes_out": e.BytesOut, "duration_seconds": int64(dur.Seconds())}
		if e.ExitStatus != nil {
			details["exit_status"] = *e.ExitStatus
		}
		if rec := sess.Recording; rec != nil {
			if err := s.finishRecording(ctx, tx, rec.ID, state, res, incomplete || reason == EndRecordingFailed); err != nil {
				return err
			}
			details["recording_id"] = rec.ID
			if res != nil {
				details["size_bytes"], details["sha256"] = res.Size, res.SHA256
			}
		}
		ae := audit.Entry{At: at, Action: auditEnd, Actor: directActor(sess),
			Target: audit.Target{Type: sess.TargetKind, ID: sess.TargetID, Name: sess.TargetName}, Details: details}
		if reason == EndRecordingFailed {
			ae.Outcome, ae.Code = audit.OutcomeFailure, EndRecordingFailed
		}
		if err := s.o.Recorder.RecordTx(ctx, tx, ae); err != nil {
			return err
		}
		return record(activity.Entry{At: at, Kind: activity.KindSession, Action: auditEnd, ActorID: sess.UserID,
			ActorName: sess.Username, OwnerID: sess.OwnerID, TargetType: sess.TargetKind, TargetID: sess.TargetID,
			TargetName: sess.TargetName, Summary: "direct " + sess.Kind + " session ended  " + Short(dur)})
	})
}

// validFile reports whether an agent's file entry is one a parser makes.
func validFile(f TransferFile) bool {
	return (f.Direction == DirUpload || f.Direction == DirDownload) && f.Size >= 0 && f.Transferred >= 0 &&
		slices.Contains([]string{OutcomeComplete, OutcomePartial, OutcomeFailed, OutcomeUnknown}, f.Outcome)
}

// DirectSize is how many bytes of a direct session's recording the
// control server holds, which the agent sends from after a restart.
func (s *Service) DirectSize(rec Recording) (int64, error) {
	if rec.State != StateRecording {
		return rec.Size, nil
	}
	path, err := s.abs(rec.LocalPath)
	if err != nil {
		return 0, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}
