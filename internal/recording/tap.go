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
	"slices"
	"sync"
	"time"
	"unicode/utf8"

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
	// input is set when the user's input is recorded, and allInput when
	// it is without a terminal too (TargetInfo.AllInput).
	input    bool
	allInput bool
	failed   bool
	// diskFull is set once the disk reserve ended the session (disk.go).
	diskFull bool
	exit     *int
	signal   string
	bytesIn  int64
	bytesOut int64

	// A file transfer whose template records sessions is checked to
	// speak its protocol (sniff), with the output it sent, and with
	// allInput the input, held until it is decided; one that doesn't is recorded under policy, from the
	// start (§7.11.4).
	sniff  *sniffer
	policy string
	// targetPolicy is the policy of the session's target when it started.
	targetPolicy string
	held         []heldData
	heldInput    int
	timer        clock.Timer

	// files reads an scp or sftp session's files from its stdout and
	// input (§7.11.4); lost is set once it can't follow the stream.
	files fileParser
	lost  bool
	// fromStart is set when a transfer is recorded from its start, with
	// what it held.
	fromStart bool
	// early is the user's input that came before the session started:
	// a client sends its first bytes without waiting for its request's
	// answer, and the gateway passes data and requests on apart. It is
	// given to the sniffer and the file parser when the session starts;
	// earlyLost is set when there was more than maxEarly of it.
	early     []byte
	earlyLost bool
	// given are the environment variables, the terminal and what else the
	// user's requests gave the session before it started, as lines of
	// input (give), at most maxGiven of them with givenBytes up to
	// maxGivenBytes, and givenLost why one isn't among them. unfit is the
	// type of a request that short refused, which ends the session. envVars is how
	// many are variables. window is the last size change before then, when
	// the recording's own size isn't all of it. preface is what a recording with allInput has
	// before its input (writePreface).
	given      []string
	givenBytes int
	givenLost  error
	unfit      string
	envVars    int
	window     string
	preface    []string
	// text is the input's, with allInput (writeInput).
	text inputText

	// token resumes a direct session after its agent restarts, and
	// resume is what was last saved for that (resume.go).
	token  string
	resume *SpoolResume
	// suspended is set once the session is left for the next agent:
	// closing the watch then changes nothing.
	suspended bool
	// endMissing is set when the end of what a direct session passed on
	// may not have come to its agent.
	endMissing bool
}

// maxGiven and maxGivenBytes are the most environment variables and
// terminal requests, and bytes of what they hold, that a session with
// allInput may start with: one with more is refused, as they are all
// recorded.
const (
	maxGiven      = 100
	maxGivenBytes = 32 << 10
)

// maxSignal is the most bytes of a signal or break request, or of a size
// change that can't be read, that a session with allInput may send: sshd
// writes a signal's name that it doesn't know to its log, so nothing of it
// goes to the host unrecorded.
const maxSignal = 256

// maxEarly is the most input before a session starts that is kept for
// its transfer checks.
const maxEarly = 64 << 10

// maxHeldInput is the most input of a file transfer that is held for its
// sniffer: one that sends more while it is undecided is recorded.
const maxHeldInput = 1 << 20

// heldData is what a file transfer sent, as an event with the code,
// before its sniffer decided.
type heldData struct {
	at   time.Time
	code string
	data []byte
	// line is set for a line of give's, which is recorded as it is.
	line bool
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
	envReq  struct{ Name, Value string }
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
	if t.ended {
		return errEnded
	}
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
		return t.give(terminalLine(payload), len(payload))
	case "signal", "break":
		return t.short(typ, payload)
	case "env":
		return t.setEnv(payload)
	case "window-change":
		var m windowChange
		if ssh.Unmarshal(payload, &m) == nil {
			t.width, t.height = size(m.Columns, t.width), size(m.Rows, t.height)
			if t.cast != nil {
				if err := t.diskCheck(); err != nil {
					return err
				}
				if err := t.check(t.cast.Resize(t.width, t.height)); err != nil {
					return err
				}
			}
			if m == (windowChange{Columns: uint32(t.width), Rows: uint32(t.height)}) { //nolint:gosec // At most 1000.
				if !t.started {
					t.window = ""
				}
				return nil
			}
		}
		if ssh.Unmarshal(payload, &m) != nil {
			return t.short("window", payload)
		}
		line := fmt.Sprintf("window %dx%d, %dx%d pixels\n", m.Columns, m.Rows, m.Width, m.Height)
		if !t.started {
			t.window = line
			return nil
		}
		return t.give(line, len(payload))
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

// setEnv notes an environment variable that the user sets. t.mu is held.
func (t *tap) setEnv(payload []byte) error {
	var m envReq
	if err := ssh.Unmarshal(payload, &m); err != nil {
		if t.started && t.allInput {
			return refuseEnv
		}
		t.givenLost = fmt.Errorf("an environment variable that can't be read: %w", err)
		return nil
	}
	if !t.started {
		t.envVars++
	}
	return t.give(fmt.Sprintf("env %q=%q\n", m.Name, m.Value), len(m.Name)+len(m.Value))
}

// give notes what a request of the user's gives the session, n bytes of
// it, as the line that a recording's input has for it with allInput. What
// comes once the session started is recorded at once, or held as a
// transfer's input is. What the user chose
// is quoted there, so that it stays on one line and can't pass for more
// than it is. t.mu is held.
func (t *tap) give(line string, n int) error {
	switch {
	case t.started && t.cast != nil && t.allInput:
		if err := t.diskCheck(); err != nil {
			return err
		}
		return t.check(t.cast.Event(EventInput, []byte(line)))
	case t.sniff != nil && t.allInput:
		// It is recorded with the rest when this isn't a transfer.
		t.held = append(t.held, heldData{at: t.s.clk.Now(), code: EventInput, data: []byte(line), line: true})
		if t.heldInput += len(line); t.heldInput > maxHeldInput {
			return t.sniffed(doesnt)
		}
	case t.started:
	case len(t.given) == maxGiven || t.givenBytes+n > maxGivenBytes:
		t.givenLost = fmt.Errorf("more than %d environment variables and terminal requests, or %d bytes of them", maxGiven, maxGivenBytes)
	default:
		t.given, t.givenBytes = append(t.given, line), t.givenBytes+n
	}
	return nil
}

// terminalLine is a pty-req whole, for give: a recording's header holds
// only the start of the terminal's name and a size that can be played, and
// neither its modes nor its size in pixels, all of which the session can
// read.
func terminalLine(payload []byte) string {
	var m ptyReq
	if ssh.Unmarshal(payload, &m) != nil {
		return fmt.Sprintf("terminal %q\n", payload)
	}
	return fmt.Sprintf("terminal %q %dx%d, %dx%d pixels, modes %x\n", m.Term, m.Columns, m.Rows, m.Width, m.Height, m.Modes)
}

// short gives a request of the type by its payload. With allInput it
// refuses one over maxSignal, and in a file transfer, which has no
// recording for it, any that isn't plain: at once, or, for one before the
// session starts, then. The gateway passes none on before that. t.mu is
// held.
func (t *tap) short(typ string, payload []byte) error {
	unrecorded := t.started && t.sess.Transfer != "" && t.cast == nil
	if len(payload) <= maxSignal && (!t.allInput || !unrecorded || plain(typ, payload)) {
		return t.give(fmt.Sprintf("%s %q\n", typ, payload), len(payload))
	}
	if !t.started {
		t.unfit = typ
		return nil
	}
	if !t.allInput {
		return nil
	}
	t.unfit = typ
	return refuseUnfit
}

// plain reports whether a request says nothing but what its type is for: a
// signal that sshd knows, which leaves no other name in the host's log, or
// a break's length.
func plain(typ string, payload []byte) bool {
	switch typ {
	case "signal":
		var m struct{ Name string }
		return ssh.Unmarshal(payload, &m) == nil && slices.Contains(signals, m.Name)
	case "break":
		return len(payload) == 4
	}
	return false
}

// signals are those of RFC 4254 §6.10 and OpenSSH's own.
var signals = []string{"ABRT", "ALRM", "FPE", "HUP", "ILL", "INT", "KILL", "PIPE", "QUIT", "SEGV", "TERM", "USR1", "USR2", "INFO@openssh.com"}

// writeInput records input that came at at. t.mu is held.
func (t *tap) writeInput(at time.Time, p []byte) error {
	if t.allInput {
		p = t.text.add(p)
	}
	return t.check(t.cast.eventAt(at, EventInput, p))
}

// writePreface writes to c, as input at the session's start, what a
// session with allInput was given beside its input. t.mu is held.
func (t *tap) writePreface(c *Cast) error {
	for _, l := range t.preface {
		if err := t.check(c.eventAt(t.sess.StartedAt, EventInput, []byte(l))); err != nil {
			return err
		}
	}
	return nil
}

// Policy is the recording policy of the session's target when the session
// started, for gateway.PolicyTap, and gateway.PolicyEverything for one
// with allInput.
func (t *tap) Policy() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.allInput {
		return gateway.PolicyEverything
	}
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
		if t.ended {
			return errEnded
		}
		t.bytesOut += int64(len(p))
		return nil
	}
	return t.output(p, true)
}

func (t *tap) output(p []byte, stderr bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ended {
		return errEnded
	}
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
		t.held = append(t.held, heldData{at: t.s.clk.Now(), code: EventOutput, data: bytes.Clone(p)})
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
	if t.ended {
		return errEnded
	}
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
	return t.sent(p)
}

// sent acts on input of the session, which has started. t.mu is held.
func (t *tap) sent(p []byte) error {
	if t.files != nil {
		t.files.input(p)
	}
	held := t.sniff != nil
	if held {
		if t.allInput {
			t.held = append(t.held, heldData{at: t.s.clk.Now(), code: EventInput, data: bytes.Clone(p)})
			t.heldInput += len(p)
		}
		v := t.sniff.input(p)
		if v == undecided && t.heldInput > maxHeldInput {
			v = doesnt
		}
		if err := t.sniffed(v); err != nil {
			return err
		}
	}
	if err := t.parsed(); err != nil {
		return err
	}
	if t.cast == nil || !t.input || held && t.fromStart {
		return nil
	}
	return t.writeInput(t.s.clk.Now(), p)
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
	if t.ended {
		// Nothing would end it.
		return refuseStart
	}
	s, ctx := t.s, t.ctx
	target := t.info.Target
	ti, err := s.sink.lookup(ctx, t.info)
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
	t.allInput = ti.AllInput && ti.Policy == PolicyOutputInput
	if t.allInput && t.earlyLost {
		s.log.Error("recording: refusing a session that sent too much before it started to record it all", slog.String("user", t.info.User.Username),
			slog.String("target", target.Agent.String()))
		return refuseRecording
	}
	if t.allInput && t.givenLost != nil {
		s.sink.refused(ctx, t.info, kind, t.givenLost)
		return refuseEnv
	}
	if t.allInput && t.unfit != "" {
		s.sink.refused(ctx, t.info, kind, errors.New("a request that can't be recorded: "+t.unfit))
		return refuseUnfit
	}
	t.unfit = ""
	t.sess = Session{ID: newID(), TargetKind: target.Agent.Kind, TargetID: target.Agent.ID, TargetName: target.Name,
		OwnerID: ti.OwnerID, UserID: t.info.User.ID, Username: t.info.User.Username, Login: target.Login, Kind: kind,
		Path: s.sink.path(), PTY: t.pty, StartedAt: now, ClientAddr: t.info.ClientIP}
	t.sess.Command, t.sess.CommandBytes = cutCommand(command)
	policy := ti.Policy
	t.targetPolicy = policy
	transfer := fileTransfer(kind, command, t.pty)
	t.sess.Transfer = transfer
	if transfer != "" && t.allInput {
		t.sess.EnvVars = t.envVars
	}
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
		t.input = policy == PolicyOutputInput && (t.pty || t.allInput)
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
	if t.allInput {
		t.preface = t.given
		if t.window != "" {
			t.preface = append(t.preface, t.window)
		}
		if len(command) > len(t.sess.Command) || !utf8.ValidString(command) {
			// What the session's command lacks is as good a place to hide
			// as the input.
			t.preface = append(t.preface, string(keepBytes([]byte(command)))+"\n")
		}
	}
	t.given = nil
	if t.cast != nil {
		if err := t.writePreface(t.cast); err != nil {
			return err
		}
	}
	return t.replayEarly()
}

// replayEarly gives the input that came before the session started to
// its sniffer and file parser, and to its recording with allInput. t.mu is
// held.
func (t *tap) replayEarly() error {
	early := t.early
	t.early = nil
	if t.allInput {
		if len(early) == 0 {
			return nil
		}
		return t.sent(early)
	}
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
	t.sniff, t.held, t.heldInput = nil, nil, 0
}

// record records a file transfer that didn't speak its protocol, under
// its template's policy and from its start, with what it held.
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
// to speak its protocol (proto), as of the session's start, with what it
// held and a marker saying why, and logs logMsg. When the
// recording can't be made, the session ends. t.mu is held.
func (t *tap) recordLate(proto string, held []heldData, marker, logMsg string) error {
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
	t.input = t.allInput
	if err := t.writePreface(c); err != nil {
		return err
	}
	for _, h := range held {
		write := func() error { return t.check(c.eventAt(h.at, h.code, h.data)) }
		if h.code == EventInput && !h.line {
			write = func() error { return t.writeInput(h.at, h.data) }
		}
		if err := write(); err != nil {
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
	if t.sess.Kind != KindSSH && t.sess.Kind != KindWeb {
		h.Command, h.CommandBytes = t.sess.Command, t.sess.CommandBytes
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
	t.ended = true
	if !t.started || t.suspended {
		return
	}
	if t.sniff != nil {
		if t.sniff.quiet() && t.heldInput == 0 {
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
	switch {
	// For an access that went, closing the recording says why it failed.
	case t.failed && (reason != EndAccessRevoked || t.cast == nil):
		reason, label = EndRecordingFailed, "recording failed; session ended"
	case t.unfit != "":
		reason, label = EndRecordingFailed, "session ended: the client sent a request that can't be recorded: "+t.unfit
	case t.diskFull:
		reason, label = EndDiskFull, "session ended: the control server's disk is almost full"
	case reason == gateway.EndGateway:
		// Before the exit status, which is recorded as well: a server can
		// send one while its session goes on, and Tidepool ended that.
		label = "session ended: Tidepool closed the connection"
	case t.exit != nil:
		reason, label = EndExit, fmt.Sprintf("session ended: exit %d", *t.exit)
	case t.signal != "":
		reason, label = EndSignal, "session ended: signal "+t.signal
	case reason == gateway.EndClient:
		label = "session ended: the client disconnected"
	case reason == EndRecordingFailed:
		label = "recording stopped: the agent couldn't go on recording the session"
	case reason == EndAccessRevoked:
		label = "session ended: the owner's access to the server was taken away"
	case reason == gateway.EndMaxDuration:
		label = "session ended: it reached the longest a session may last"
	case reason == gateway.EndIdle:
		label = "session ended: it was idle too long"
	default:
		label = "session ended: the server closed the connection"
	}
	if t.endMissing {
		label += "; the last of what was typed and printed may be missing"
	}
	var res *Result
	state := ""
	if t.cast != nil {
		if !t.failed {
			if rest := t.text.rest(); len(rest) > 0 {
				_ = t.cast.eventAt(now, EventInput, rest)
			}
			_ = t.cast.Marker(label)
		}
		out, err := t.cast.Close()
		if err != nil {
			s.log.Error("recording: closing a recording", slog.String("session", t.sess.ID), slog.String("error", err.Error()))
			if reason == EndAccessRevoked && isFull(err) {
				// Its user can fill it once the agent ended the session,
				// which doesn't hide why it ended.
				t.endMissing = true
			} else {
				reason = EndRecordingFailed
			}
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

// isFull reports whether err is a limit of what an agent records, and not a
// write that failed.
func isFull(err error) bool {
	return errors.Is(err, ErrDirectTooLarge) || errors.Is(err, ErrSpoolFull)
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
