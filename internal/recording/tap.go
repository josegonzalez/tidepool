package recording

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

var (
	_ gateway.Tap       = (*Service)(nil)
	_ gateway.StderrTap = (*tap)(nil)
)

// Open returns the watch of a session channel the gateway opened, for
// gateway.Options.Tap. Nothing is written until the client asks for a
// shell, a command or a subsystem.
func (s *Service) Open(ctx context.Context, info gateway.TapInfo) gateway.SessionTap {
	if info.Forward != "" {
		return s.openForward(ctx, info)
	}
	return &tap{s: s, ctx: context.WithoutCancel(ctx), info: info, width: defaultWidth, height: defaultHeight}
}

// tap is one session channel's watch.
type tap struct {
	s    *Service
	ctx  context.Context
	info gateway.TapInfo

	mu      sync.Mutex
	pty     bool
	term    string
	width   int
	height  int
	started bool
	ended   bool
	sess    Session
	// uptime is the machine's at the session's start (SpoolEntry).
	uptime time.Duration
	owner  string
	// retention is the target's template's or profile's recording
	// retention when the session started (§7.16).
	retention Retention
	cast      *Cast
	input     bool
	failed    bool
	// diskFull is set once the disk reserve ended the session (disk.go).
	diskFull bool
	exit     *int
	signal   string
	bytesIn  int64
	bytesOut int64

	// A file transfer whose template records sessions is checked to
	// speak its protocol (sniff), with the output it sent held until it
	// is decided; one that doesn't is recorded under policy, from the
	// start (§7.11.4).
	sniff  *sniffer
	policy string
	// targetPolicy is the policy of the session's target when it started.
	targetPolicy string
	held         []heldOutput
	timer        clock.Timer

	// files reads an scp or sftp session's files from its stdout and
	// input (§7.11.4); lost is set once it can't follow the stream.
	files fileParser
	lost  bool
	// fromStart is set when a transfer is recorded from its start, with
	// the output it held.
	fromStart bool
	// early is the user's input that came before the session started:
	// a client sends its first bytes without waiting for its request's
	// answer, and the gateway passes data and requests on apart. It is
	// given to the sniffer and the file parser when the session starts;
	// earlyLost is set when there was more than maxEarly of it.
	early     []byte
	earlyLost bool

	// token resumes a direct session after its agent restarts, and
	// resume is what was last saved for that (resume.go).
	token  string
	resume *SpoolResume
	// suspended is set once the session is left for the next agent:
	// closing the watch then changes nothing.
	suspended bool
}

// maxEarly is the most input before a session starts that is kept for
// its transfer checks.
const maxEarly = 64 << 10

// heldOutput is output a file transfer sent before its sniffer decided.
type heldOutput struct {
	at   time.Time
	data []byte
}

// The payloads of the session requests a tap reads (RFC 4254 §6).
type (
	ptyReq struct {
		Term          string
		Columns, Rows uint32
		Width, Height uint32
		Modes         string
	}
	windowChange struct {
		Columns, Rows uint32
		Width, Height uint32
	}
	execReq struct {
		Command string
	}
	exitStatus struct {
		Status uint32
	}
	exitSignal struct {
		Signal     string
		CoreDumped bool
		Error      string
		Lang       string
	}
)

// size is a terminal dimension from a request, within what a player
// shows: at least 1 and at most 1000.
func size(n uint32, def int) int {
	switch {
	case n == 0:
		return def
	case n > 1000:
		return 1000
	}
	return int(n)
}

func (t *tap) Request(fromUser bool, typ string, payload []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !fromUser {
		switch typ {
		case "exit-status":
			var m exitStatus
			if ssh.Unmarshal(payload, &m) == nil {
				n := int(m.Status)
				t.exit = &n
			}
		case "exit-signal":
			var m exitSignal
			if ssh.Unmarshal(payload, &m) == nil {
				t.signal = cut(m.Signal, 32)
			}
		}
		return nil
	}
	switch typ {
	case "pty-req":
		var m ptyReq
		if ssh.Unmarshal(payload, &m) == nil && !t.started {
			t.pty, t.term = true, cut(m.Term, 64)
			t.width, t.height = size(m.Columns, defaultWidth), size(m.Rows, defaultHeight)
		}
	case "window-change":
		var m windowChange
		if ssh.Unmarshal(payload, &m) == nil {
			t.width, t.height = size(m.Columns, t.width), size(m.Rows, t.height)
			if t.cast != nil {
				return t.check(t.cast.Resize(t.width, t.height))
			}
		}
	case "shell":
		if len(payload) != 0 {
			// A server might still start a shell it can't read the
			// request of, unrecorded.
			return refuseStart
		}
		switch {
		case t.info.Web:
			return t.start(KindWeb, "")
		case t.info.Mosh:
			return t.start(KindMosh, "")
		}
		return t.start(KindSSH, "")
	case "exec", "subsystem":
		var m execReq
		if err := ssh.Unmarshal(payload, &m); err != nil {
			return refuseStart
		}
		kind := KindExec
		switch {
		case typ == "subsystem" && m.Command == "sftp":
			kind = KindSFTP
		case t.info.Mosh:
			// A mosh session's command (mosh host -- command).
			kind = KindMosh
		case t.info.Job != "":
			kind = KindJob
		}
		return t.start(kind, m.Command)
	}
	return nil
}

// Policy is the recording policy of the session's target when the session
// started, for gateway.PolicyTap.
func (t *tap) Policy() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.targetPolicy
}

// check turns a recording's write error into the refusal that ends the
// session. t.mu is held.
func (t *tap) check(err error) error {
	if err == nil || errors.Is(err, ErrClosed) {
		return nil
	}
	if !t.failed {
		t.failed = true
		t.s.log.Error("recording: writing a recording; ending the session", slog.String("session", t.sess.ID),
			slog.String("error", err.Error()))
	}
	return refuseRecording
}

func (t *tap) Output(p []byte) error { return t.output(p, false) }

// Stderr sees the server's stderr, which is recorded as its output is
// but isn't part of a transfer's protocol.
//
// A job session's stderr isn't its command's, which the job's runner
// merges into its output on the server: it carries the runner's own
// result line and messages (§7.31), which are counted but not recorded.
func (t *tap) Stderr(p []byte) error {
	if t.info.Job != "" {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.bytesOut += int64(len(p))
		return nil
	}
	return t.output(p, true)
}

func (t *tap) output(p []byte, stderr bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bytesOut += int64(len(p))
	if t.failed {
		return refuseRecording
	}
	if err := t.diskCheck(); err != nil {
		return err
	}
	if t.files != nil && !stderr {
		t.files.output(p)
	}
	// Output held while a sniffer decides is written with the rest
	// when the session is recorded from its start, and dropped when the
	// transfer speaks its protocol.
	held := t.sniff != nil
	if held {
		t.held = append(t.held, heldOutput{at: t.s.clk.Now(), data: bytes.Clone(p)})
		v := undecided
		if stderr {
			t.sniff.stderr = true
		} else {
			v = t.sniff.output(p)
		}
		if err := t.sniffed(v); err != nil {
			return err
		}
	}
	if err := t.parsed(); err != nil {
		return err
	}
	if t.cast == nil || held && t.fromStart {
		return nil
	}
	return t.check(t.cast.Event(EventOutput, p))
}

func (t *tap) Input(p []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bytesIn += int64(len(p))
	if t.failed {
		return refuseRecording
	}
	if err := t.diskCheck(); err != nil {
		return err
	}
	if !t.started {
		if len(t.early)+len(p) > maxEarly {
			t.earlyLost = true
		} else {
			t.early = append(t.early, p...)
		}
		return nil
	}
	if t.files != nil {
		t.files.input(p)
	}
	if t.sniff != nil {
		if err := t.sniffed(t.sniff.input(p)); err != nil {
			return err
		}
	}
	if err := t.parsed(); err != nil {
		return err
	}
	if t.cast == nil || !t.input {
		return nil
	}
	return t.check(t.cast.Event(EventInput, p))
}

// diskCheck ends a recorded session once the disk is almost full
// (disk.go). t.mu is held.
func (t *tap) diskCheck() error {
	if t.diskFull || (t.cast != nil && t.s.diskCritical()) {
		if !t.diskFull {
			t.diskFull = true
			t.s.log.Warn("recording: the disk is almost full; ending a recorded session", slog.String("session", t.sess.ID))
		}
		return endDisk
	}
	return nil
}

// parsed acts on a file parser that has just lost the stream: a transfer
// whose template records sessions is recorded, from its start while its
// output is still held and otherwise from here (§7.11.4). t.mu is held.
func (t *tap) parsed() error {
	if t.files == nil || t.lost || !t.files.log().violated {
		return nil
	}
	t.lost = true
	if t.policy == "" || t.cast != nil || t.ended {
		return nil
	}
	if t.sniff != nil {
		return t.record()
	}
	return t.recordFromHere()
}

// start starts the session: its row, its audit entry and activity line,
// and its recording when the policy asks for one. A second shell, command
// or subsystem on the channel starts nothing; the server refuses it.
// t.mu is held.
func (t *tap) start(kind, command string) error {
	if t.started {
		return nil
	}
	s, ctx := t.s, t.ctx
	target := t.info.Target
	ti, err := s.sink.lookup(ctx, target)
	if err != nil {
		s.log.Error("recording: looking up a session's target", slog.String("target", target.Agent.String()),
			slog.String("error", err.Error()))
		return refuseStart
	}
	if err := s.diskRefusal(ctx, t.info, kind); err != nil {
		return err
	}
	now := s.clk.Now()
	t.owner, t.retention = ti.OwnerID, ti.Retention
	t.sess = Session{ID: newID(), TargetKind: target.Agent.Kind, TargetID: target.Agent.ID, TargetName: target.Name,
		OwnerID: ti.OwnerID, UserID: t.info.User.ID, Username: t.info.User.Username, Login: target.Login, Kind: kind,
		Path: s.sink.path(), Command: cut(command, maxCommand), PTY: t.pty, StartedAt: now, ClientAddr: t.info.ClientIP}
	policy := ti.Policy
	t.targetPolicy = policy
	transfer := fileTransfer(kind, command, t.pty)
	t.sess.Transfer = transfer
	switch {
	case t.info.Job == gateway.JobArtifacts:
		// A job's artifacts are files, whose contents are never recorded
		// (§7.31): the session is metadata only.
		policy = PolicyOff
	case transfer != "" && (policy == PolicyOutput || policy == PolicyOutputInput):
		t.sniff, t.policy, policy = &sniffer{proto: transfer}, policy, PolicyOff
	}
	var rec *Recording
	var abs string
	if policy == PolicyOutput || policy == PolicyOutputInput {
		rec = &Recording{ID: newID(), SessionID: t.sess.ID, Policy: policy, State: StateRecording}
		if t.cast, abs, err = t.create(rec, now); err != nil {
			s.log.Error("recording: opening a recording; refusing the session", slog.String("user", t.info.User.Username),
				slog.String("target", target.Agent.String()), slog.String("error", err.Error()))
			s.sink.refused(ctx, t.info, kind, err)
			return refuseRecording
		}
		t.input = policy == PolicyOutputInput && t.pty
		t.sess.Recording = rec
	}
	err = s.sink.started(ctx, t, rec)
	if err != nil {
		s.log.Error("recording: starting a session", slog.String("error", err.Error()))
		if t.cast != nil {
			_, _ = t.cast.Close()
			_ = os.Remove(abs)
			t.cast = nil
		}
		t.sniff = nil
		return refuseStart
	}
	t.started = true
	t.files = newFileParser(transfer, command)
	if t.sniff != nil {
		t.timer = s.clk.AfterFunc(sniffTimeout, t.sniffExpired)
	}
	return t.replayEarly()
}

// replayEarly gives the input that came before the session started to
// its sniffer and file parser. t.mu is held.
func (t *tap) replayEarly() error {
	early := t.early
	t.early = nil
	if t.files != nil {
		if t.earlyLost {
			t.files.stop()
		} else {
			t.files.input(early)
		}
	}
	if t.sniff != nil && len(early) > 0 {
		if err := t.sniffed(t.sniff.input(early)); err != nil {
			return err
		}
	}
	return t.parsed()
}

// sniffed acts on what the sniffer decided: a transfer that speaks its
// protocol is no longer watched, and one that doesn't is recorded.
// t.mu is held.
func (t *tap) sniffed(v verdict) error {
	switch v {
	case speaks:
		t.stopSniffing()
	case doesnt:
		return t.record()
	}
	return nil
}

// sniffExpired records a transfer still undecided after sniffTimeout.
func (t *tap) sniffExpired() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sniff != nil && !t.ended {
		_ = t.record()
	}
}

func (t *tap) stopSniffing() {
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
	t.sniff, t.held = nil, nil
}

// record records a file transfer that didn't speak its protocol, under
// its template's policy and from its start, with the output it held.
// When the recording can't be made, the session ends. t.mu is held.
func (t *tap) record() error {
	proto, held := t.sniff.proto, t.held
	t.stopSniffing()
	t.fromStart = true
	return t.recordLate(proto, held, "the session didn't speak the "+proto+" protocol, so it is recorded",
		"recording: a file transfer didn't speak its protocol; recording the session")
}

// recordFromHere records a file transfer that stopped speaking its
// protocol after its first message, under its template's policy, from
// now on. t.mu is held.
func (t *tap) recordFromHere() error {
	proto := t.sess.Transfer
	return t.recordLate(proto, nil, "the session stopped speaking the "+proto+" protocol, so it is recorded from here",
		"recording: a file transfer stopped speaking its protocol; recording the rest of the session")
}

// recordLate starts the recording of a file transfer that turned out not
// to speak its protocol (proto), as of the session's start, with the
// output it held and a marker saying why, and logs logMsg. When the
// recording can't be made, the session ends. t.mu is held.
func (t *tap) recordLate(proto string, held []heldOutput, marker, logMsg string) error {
	s, ctx := t.s, t.ctx
	start := t.sess.StartedAt
	rec := &Recording{ID: newID(), SessionID: t.sess.ID, Policy: t.policy, State: StateRecording}
	c, abs, err := t.create(rec, start)
	if err == nil {
		if err = s.sink.recorded(ctx, t, rec); err != nil {
			_, _ = c.Close()
			_ = os.Remove(abs)
		}
	}
	if err != nil {
		t.failed = true
		s.log.Error("recording: recording a file transfer that didn't speak its protocol; ending the session",
			slog.String("session", t.sess.ID), slog.String("error", err.Error()))
		return refuseRecording
	}
	s.log.Warn(logMsg, slog.String("session", t.sess.ID), slog.String("protocol", proto), slog.String("user", t.sess.Username),
		slog.String("target", t.sess.TargetName))
	t.cast, t.sess.Recording = c, rec
	for _, h := range held {
		if err := t.check(c.eventAt(h.at, EventOutput, h.data)); err != nil {
			return err
		}
	}
	return t.check(c.Marker(marker))
}

// create opens a recording's file and writes its header, for a session
// that started at now.
func (t *tap) create(rec *Recording, now time.Time) (*Cast, string, error) {
	abs, err := t.s.sink.file(rec, now)
	if err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, "", err
	}
	f, err := t.s.create(abs)
	if err != nil {
		return nil, "", err
	}
	h := Header{Width: t.width, Height: t.height, Timestamp: now.Unix(), Title: t.info.User.Username + " on " + t.info.Target.Name}
	if t.sess.Command != "" && t.sess.Kind != KindSSH && t.sess.Kind != KindWeb {
		h.Command = t.sess.Command
	}
	if t.term != "" {
		h.Env = map[string]string{"TERM": t.term}
	}
	c, err := newCastAt(f, h, t.s.clk, now)
	if err == nil {
		// The session's start is the timeline's first marker; its end,
		// the last event, is past where the player shows markers.
		err = c.eventAt(now, EventMarker, []byte(t.sess.Kind+" session started"))
	}
	if err != nil {
		_ = f.Close()
		_ = os.Remove(abs)
		return nil, "", err
	}
	return c, abs, nil
}

func (t *tap) actor() *audit.Actor {
	return &audit.Actor{Kind: audit.KindUser, ID: t.info.User.ID, Name: t.info.User.Username}
}

func (t *tap) target() audit.Target {
	return audit.Target{Type: t.info.Target.Agent.Kind, ID: t.info.Target.Agent.ID, Name: t.info.Target.Name}
}

// Close ends the session: the recording gets a marker saying how it
// ended and is flushed, fsynced and closed, and the row its end.
func (t *tap) Close(reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.started || t.suspended {
		return
	}
	t.ended = true
	if t.sniff != nil {
		if t.sniff.quiet() {
			t.stopSniffing()
		} else {
			_ = t.record()
		}
	}
	s, ctx := t.s, t.ctx
	now := s.clk.Now()
	var files *fileLog
	if t.files != nil {
		files = t.files.log()
	}
	var label string
	_, spooled := s.sink.(*spoolSink)
	switch {
	case t.failed:
		reason, label = EndRecordingFailed, "recording failed; session ended"
	case t.diskFull:
		reason, label = EndDiskFull, "session ended: the control server's disk is almost full"
	case reason == gateway.EndGateway && (!spooled || t.exit == nil && t.signal == ""):
		// Before the exit status, which is recorded as well: a server can
		// send one while its session goes on, and Tidepool ended that. A
		// direct session's status comes from its wrapper, once it ended.
		label = "session ended: Tidepool closed the connection"
	case t.exit != nil:
		reason, label = EndExit, fmt.Sprintf("session ended: exit %d", *t.exit)
	case t.signal != "":
		reason, label = EndSignal, "session ended: signal "+t.signal
	case reason == gateway.EndClient:
		label = "session ended: the client disconnected"
	case reason == EndRecordingFailed:
		label = "recording stopped: the agent that records the session stopped"
	case reason == EndAccessRevoked:
		label = "session ended: the owner's access to the server was taken away"
	case reason == gateway.EndMaxDuration:
		label = "session ended: it reached the longest a session may last"
	case reason == gateway.EndIdle:
		label = "session ended: it was idle too long"
	default:
		label = "session ended: the server closed the connection"
	}
	var res *Result
	state := ""
	if t.cast != nil {
		if !t.failed {
			_ = t.cast.Marker(label)
		}
		out, err := t.cast.Close()
		if err != nil {
			s.log.Error("recording: closing a recording", slog.String("session", t.sess.ID), slog.String("error", err.Error()))
			reason = EndRecordingFailed
		}
		res, state = &out, StateLocal
	}
	err := s.sink.ended(ctx, t, ending{at: now, reason: reason, files: files, res: res, state: state})
	if err != nil {
		// The row stays open; Recover closes it at the next start.
		s.log.Error("recording: ending a session", slog.String("session", t.sess.ID), slog.String("error", err.Error()))
	}
	t.cast = nil
	if s.onEnd != nil {
		s.onEnd(t.sess.ID)
	}
}

// saveFiles stores a transfer's file list with its session.
func saveFiles(ctx context.Context, tx *sql.Tx, id string, l *fileLog) error {
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET files_incomplete = ?, files_omitted = ? WHERE id = ?`,
		l.incomplete, l.omitted, id); err != nil {
		return err
	}
	if len(l.files) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO session_files (session_id, seq, path, direction, size_bytes,
		transferred_bytes, outcome, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for i, f := range l.files {
		if _, err := stmt.ExecContext(ctx, id, i+1, f.Path, f.Direction, f.Size, f.Transferred, f.Outcome,
			nullString(f.Error)); err != nil {
			return err
		}
	}
	return nil
}

func nullString(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

// seconds is a retention value as stored: whole seconds, null when unset.
func seconds(d time.Duration) sql.NullInt64 {
	// Rounded up, so a value under a second isn't stored as 0.
	return sql.NullInt64{Int64: int64((d + time.Second - 1) / time.Second), Valid: d > 0}
}
