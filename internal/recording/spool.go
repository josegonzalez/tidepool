package recording

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// A Spool is where a server's agent keeps the direct sessions it records
// (§7.12) until it has sent them to the control server: for each session
// a JSON file of what the control server needs (<id>.json) and, when the
// template's policy records, its asciicast file (<id>.cast), in a folder
// only root reads. Sessions are watched by the same taps as the
// gateway's, so the policy, the file transfer checks and their file
// lists, and failing closed are the same; only where they are kept
// differs.

// SpoolEntry is a direct session as the spool keeps it.
type SpoolEntry struct {
	// ID is the session's id on the agent, its Ref on the control
	// server.
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Login   string `json:"login"`
	Command string `json:"command,omitempty"`
	// CommandBytes is its full length when Command holds only its start.
	CommandBytes int64 `json:"command_bytes,omitempty"`
	// Transfer is the protocol of a file transfer, told from the whole
	// command.
	Transfer   string    `json:"transfer,omitempty"`
	PTY        bool      `json:"pty"`
	StartedAt  time.Time `json:"started_at"`
	ClientAddr string    `json:"client_addr,omitempty"`
	// Uptime is SpoolOptions.Uptime at its start, 0 when unknown.
	Uptime time.Duration `json:"uptime,omitempty"`
	// KeyFingerprint is the key the session logged in with, best
	// effort (gateway.TapInfo.Key).
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	// Lease is the lease of a registered host's direct login (§7.35.4).
	Lease string `json:"lease,omitempty"`
	// Recorded is set when the session has a recording, in Cast.
	Recorded bool `json:"recorded,omitempty"`
	// End is set once the session has ended.
	End *SpoolEnd `json:"end,omitempty"`
	// Resume is set for an open session the next agent can resume. Its
	// CastSize is as much of the recording as may be sent while it is
	// open: what lies past it may be cut when it is resumed.
	Resume *SpoolResume `json:"resume,omitempty"`
}

// Sendable is how much of a spooled session's recording may be sent: all
// of an ended session's, and of an open one that can be resumed, what
// its agent saved; -1 for no limit.
func (e SpoolEntry) Sendable() int64 {
	if e.End == nil && e.Resume != nil {
		return e.Resume.CastSize
	}
	return -1
}

// SpoolEnd is how a spooled session ended.
type SpoolEnd struct {
	At              time.Time      `json:"at"`
	Reason          string         `json:"reason"`
	ExitStatus      *int           `json:"exit_status,omitempty"`
	BytesIn         int64          `json:"bytes_in"`
	BytesOut        int64          `json:"bytes_out"`
	Files           []TransferFile `json:"files,omitempty"`
	FilesIncomplete bool           `json:"files_incomplete,omitempty"`
	FilesOmitted    int            `json:"files_omitted,omitempty"`
	// Size and SHA256 are the closed recording's, and Incomplete says it
	// stopped early.
	Size       int64  `json:"size,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Incomplete bool   `json:"incomplete,omitempty"`
}

// SpoolOptions configures a Spool.
type SpoolOptions struct {
	// Dir is the spool's folder, made with mode 0700. Required.
	Dir string
	// Policy returns the recording policy of the server's template, ""
	// when the agent doesn't know it yet. Required.
	Policy func() string
	// LeasePolicy is Policy for a registered host's session with the lease,
	// "" for one the agent doesn't have. Without it there is none.
	LeasePolicy func(lease string) string
	// MaxBytes is the most the spool holds; a session that starts past
	// it is refused. Zero is DefaultSpoolBytes.
	MaxBytes int64
	// Changed is called when a session started or ended, for the
	// uploader. Optional.
	Changed func()
	// ResumeWindow is how long a session an agent that stopped left open
	// waits for its wrapper (Recover); zero ends them at once.
	ResumeWindow time.Duration
	// Uptime is the time since the machine started, which no change of the
	// clock moves, for EndHeld; 0 when it can't be told. Optional.
	Uptime func() time.Duration
	Clock  clock.Clock
	Logger *slog.Logger
}

// DefaultSpoolBytes is a spool's size when SpoolOptions.MaxBytes is zero.
const DefaultSpoolBytes = 1 << 30

// ErrSpoolFull means the spool holds its MaxBytes.
var ErrSpoolFull = errors.New("recording: the agent's spool of recordings is full")

// errNoPolicy means the agent doesn't know its template's policy yet.
var errNoPolicy = errors.New("recording: the agent doesn't know this server's recording policy yet")

// Spool keeps an agent's direct sessions.
type Spool struct {
	o   SpoolOptions
	svc *Service

	// total is about how many bytes the spool holds, counted again
	// whenever a session starts and as recordings grow.
	total atomic.Int64

	mu sync.Mutex
	// held are the sessions waiting for their wrappers after a restart,
	// each ended when its timer fires; live are those a tap records.
	held map[string]*heldSession
	live map[string]bool
}

// cappedFile is a spooled recording's file: a write that would take it
// past MaxDirectRecording, or the spool past its MaxBytes, fails, which
// ends the session as its recording failing.
type cappedFile struct {
	*os.File
	sp   *Spool
	size int64
}

func (f *cappedFile) Write(p []byte) (int, error) {
	n := int64(len(p))
	if f.size+n > MaxDirectRecording {
		return 0, ErrDirectTooLarge
	}
	if f.sp.total.Load()+n > f.sp.o.MaxBytes {
		return 0, ErrSpoolFull
	}
	w, err := f.File.Write(p)
	f.size += int64(w)
	f.sp.total.Add(int64(w))
	return w, err
}

func (f *cappedFile) Truncate(size int64) error {
	err := f.File.Truncate(size)
	if err == nil {
		f.sp.total.Add(size - f.size)
		f.size = size
	}
	return err
}

// maxResumeFails is how many failed attempts to resume a held session
// end it.
const maxResumeFails = 3

// heldSession is a session waiting for its wrapper after a restart.
type heldSession struct {
	timer  clock.Timer
	login  string
	lease  string
	uptime time.Duration
	// fails counts failed attempts to resume it. busy is set while an
	// attempt reads and reopens it, or its end is saved; expired is set
	// when its window ended meanwhile, and gone when its account's access
	// was taken away.
	fails               int
	busy, expired, gone bool
}

// hold keeps an open session for its wrapper for ResumeWindow,
// then ends it. A failed attempt to resume it doesn't restart the
// window.
func (sp *Spool) hold(e SpoolEntry) {
	id := e.ID
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if _, ok := sp.held[id]; ok {
		return
	}
	sp.held[id] = &heldSession{login: e.Login, lease: e.Lease, uptime: e.Uptime, timer: sp.svc.clk.AfterFunc(sp.o.ResumeWindow, func() { sp.expire(id) })}
}

// expire ends a held session whose wrapper didn't come back; one an
// attempt is resuming is left to the attempt.
func (sp *Spool) expire(id string) {
	sp.mu.Lock()
	h, ok := sp.held[id]
	if ok && h.busy {
		h.expired = true
		ok = false
	} else {
		delete(sp.held, id)
	}
	sp.mu.Unlock()
	if ok {
		sp.endID(id)
	}
}

// Holds reports whether the session waits for its wrapper.
func (sp *Spool) Holds(id string) bool {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	_, ok := sp.held[id]
	return ok
}

// HeldLogins are the logins of the sessions that wait for their wrappers.
func (sp *Spool) HeldLogins() []string {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	var out []string
	for _, h := range sp.held {
		out = append(out, h.login)
	}
	return out
}

// endID ends an open session no tap records.
func (sp *Spool) endID(id string) {
	if e, err := sp.read(id); err == nil && e.End == nil {
		sp.end(e)
	}
}

// claim takes a held session for an attempt to resume it, ok false when
// none is held or another attempt has it.
func (sp *Spool) claim(id string) bool {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	h, ok := sp.held[id]
	if !ok || h.busy {
		return false
	}
	h.busy = true
	return true
}

// release ends an attempt to resume a held session: one that succeeded
// moves the session from held to live in one step, so Sweep never sees it
// in neither, even when the window ended while it read the recording. A
// failed attempt leaves the session held until its window ends, unless
// the window ended meanwhile, access was taken away or it was the last
// attempt allowed, when the session ends. ok false means the attempt
// succeeded but the session ends anyway, its access taken away: undo,
// when given, then closes what the attempt opened before the session
// ends, so its end describes the file as it is. A session that ends
// stays held, its attempt busy, until its end is saved, so neither Sweep
// nor its window's end ends it meanwhile.
func (sp *Spool) release(id string, resumed, failed bool, undo func()) bool {
	sp.mu.Lock()
	h, ok := sp.held[id]
	if !ok {
		sp.mu.Unlock()
		if resumed && undo != nil {
			undo()
		}
		return false
	}
	if failed {
		h.fails++
	}
	end := (h.expired && !resumed) || h.gone || h.fails >= maxResumeFails || (!resumed && !failed)
	if !end {
		h.busy = false
		if resumed {
			delete(sp.held, id)
			h.timer.Stop()
			sp.live[id] = true
		}
		sp.mu.Unlock()
		return resumed
	}
	sp.mu.Unlock()
	if resumed && undo != nil {
		undo()
	}
	sp.endID(id)
	sp.mu.Lock()
	delete(sp.held, id)
	h.timer.Stop()
	sp.mu.Unlock()
	return false
}

// EndHeld ends login's held sessions that started while the machine's
// uptime was at most before, or all when it is 0, as when its access is
// taken away. One whose uptime isn't known ends too: a mosh session goes
// on without sshd, so nothing else would end it. Once it returns none of
// them may be resumed. The caller calls finish to save their ends, which
// reads their recordings and returns how many sessions it ended. They
// stay held, and busy, until then, so nothing else ends them meanwhile.
func (sp *Spool) EndHeld(login string, before time.Duration) (finish func() int) {
	return sp.endHeld(func(h *heldSession) bool { return h.login == login && (before <= 0 || h.uptime <= before) })
}

// EndHeldLeases is EndHeld for the held sessions of a registered host whose
// lease ended says is over.
func (sp *Spool) EndHeldLeases(ended func(lease string) bool) (finish func() int) {
	return sp.endHeld(func(h *heldSession) bool { return h.lease != "" && ended(h.lease) })
}

func (sp *Spool) endHeld(which func(*heldSession) bool) (finish func() int) {
	sp.mu.Lock()
	var ids []string
	for id, h := range sp.held {
		if !which(h) {
			continue
		}
		h.gone = true
		if !h.busy {
			h.busy = true
			h.timer.Stop()
			ids = append(ids, id)
		}
	}
	sp.mu.Unlock()
	return func() int {
		for _, id := range ids {
			sp.endID(id)
			sp.mu.Lock()
			delete(sp.held, id)
			sp.mu.Unlock()
		}
		return len(ids)
	}
}

// end ends a session no tap records: its recording is cut to its last
// whole line and incomplete, at its last write.
func (sp *Spool) end(e SpoolEntry) {
	if err := sp.endEntry(e); err != nil {
		sp.svc.log.Error("recording: ending a spooled session", slog.String("session", e.ID), slog.String("error", err.Error()))
		return
	}
	sp.o.Changed()
}

func (sp *Spool) endEntry(e SpoolEntry) error {
	end := &SpoolEnd{At: sp.svc.clk.Now(), Reason: EndRecordingFailed, Incomplete: true}
	if r := e.Resume; r != nil {
		end.BytesIn, end.BytesOut, end.ExitStatus = r.BytesIn, r.BytesOut, r.Exit
	}
	if e.Recorded {
		res, mod, err := repairFile(sp.CastPath(e.ID))
		if err == nil {
			end.Size, end.SHA256 = res.Size, res.SHA256
			if mod.After(e.StartedAt) && mod.Before(end.At) {
				end.At = mod
			}
		}
	}
	e.End, e.Resume = end, nil
	return sp.write(e)
}

func (sp *Spool) addLive(id string) {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	sp.live[id] = true
}

func (sp *Spool) dropLive(id string) {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	delete(sp.live, id)
}

// Sweep ends the open sessions no tap records and no wrapper may resume,
// as one whose end couldn't be saved, and reports how many it ended.
func (sp *Spool) Sweep() int {
	list, err := sp.List()
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range list {
		sp.mu.Lock()
		_, held := sp.held[e.ID]
		busy := held || sp.live[e.ID]
		sp.mu.Unlock()
		if e.End != nil || busy {
			continue
		}
		if sp.endEntry(e) == nil {
			n++
		}
	}
	if n > 0 {
		sp.o.Changed()
	}
	return n
}

// NewSpool returns a Spool, making its folder.
func NewSpool(o SpoolOptions) (*Spool, error) {
	if o.Dir == "" || o.Policy == nil {
		return nil, errors.New("recording: a spool needs Dir and Policy")
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultSpoolBytes
	}
	if o.Changed == nil {
		o.Changed = func() {}
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(o.Dir, 0o700); err != nil { //nolint:gosec // G302: a folder, which needs its search bit
		return nil, err
	}
	sp := &Spool{o: o, held: map[string]*heldSession{}, live: map[string]bool{}}
	sp.svc = &Service{clk: o.Clock, log: o.Logger, create: func(path string) (File, error) {
		f, err := openFile(path)
		if err != nil {
			return nil, err
		}
		return &cappedFile{File: f, sp: sp}, nil
	}}
	if sp.svc.clk == nil {
		sp.svc.clk = clock.New()
	}
	if sp.svc.log == nil {
		sp.svc.log = slog.Default()
	}
	sp.svc.sink = (*spoolSink)(sp)
	sp.total.Store(sp.used())
	return sp, nil
}

// Open returns the watch of a direct session, as Service.Open does for
// the gateway's. info names the server (Target.Agent), the account
// (Target.Login, and User.Username for the recording's title) and the
// client's address; Mosh is set for a mosh session.
func (sp *Spool) Open(ctx context.Context, info gateway.TapInfo) gateway.SessionTap {
	return &tap{s: sp.svc, ctx: context.WithoutCancel(ctx), info: info, width: defaultWidth, height: defaultHeight}
}

// Dir is the spool's folder.
func (sp *Spool) Dir() string { return sp.o.Dir }

func (sp *Spool) metaPath(id string) string { return filepath.Join(sp.o.Dir, id+".json") }

// CastPath is the path of a spooled session's recording.
func (sp *Spool) CastPath(id string) string { return filepath.Join(sp.o.Dir, id+".cast") }

// List returns the spooled sessions, oldest first. A file that doesn't
// parse is logged and left out.
func (sp *Spool) List() ([]SpoolEntry, error) {
	des, err := os.ReadDir(sp.o.Dir)
	if err != nil {
		return nil, err
	}
	var out []SpoolEntry
	for _, de := range des {
		name := de.Name()
		if !de.Type().IsRegular() || filepath.Ext(name) != ".json" {
			continue
		}
		e, err := sp.read(strings.TrimSuffix(name, ".json"))
		if err != nil {
			sp.svc.log.Error("recording: reading a spooled session", slog.String("file", name), slog.String("error", err.Error()))
			continue
		}
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b SpoolEntry) int { return a.StartedAt.Compare(b.StartedAt) })
	return out, nil
}

// read reads a spooled session.
func (sp *Spool) read(id string) (SpoolEntry, error) {
	b, err := readNoFollow(sp.metaPath(id))
	if err != nil {
		return SpoolEntry{}, err
	}
	var e SpoolEntry
	if err := json.Unmarshal(b, &e); err != nil {
		return SpoolEntry{}, err
	}
	if e.ID != id {
		return SpoolEntry{}, fmt.Errorf("recording: the spooled session %s names %q", id, e.ID)
	}
	return e, nil
}

// Remove drops a session the control server has, and its recording.
func (sp *Spool) Remove(id string) error {
	defer func() { sp.total.Store(sp.used()) }()
	if err := os.Remove(sp.CastPath(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.Remove(sp.metaPath(id))
}

// Recover takes the sessions an agent that stopped left open. One it can
// resume waits ResumeWindow for its wrapper (Resume), its recording cut
// back to what the agent saved; every other is ended as Recover does on
// the control server: its recording is cut to its last whole line and
// marked incomplete, at its last write, and its wrapper has ended it
// (§7.12).
func (sp *Spool) Recover() error {
	defer func() { sp.total.Store(sp.used()) }()
	list, err := sp.List()
	if err != nil {
		return err
	}
	for _, e := range list {
		if e.End != nil {
			continue
		}
		if e.Resume != nil && sp.o.ResumeWindow > 0 && sp.cut(e) == nil {
			sp.hold(e)
			continue
		}
		if err := sp.endEntry(e); err != nil {
			return err
		}
	}
	return nil
}

// cut cuts a resumable session's recording back to what its agent saved.
func (sp *Spool) cut(e SpoolEntry) error {
	if !e.Recorded {
		return nil
	}
	info, err := os.Lstat(sp.CastPath(e.ID))
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() < e.Resume.CastSize {
		return errNotResumable
	}
	return os.Truncate(sp.CastPath(e.ID), e.Resume.CastSize)
}

// write saves a spooled session whole: to a temporary file, fsynced, then
// renamed over the old one.
func (sp *Spool) write(e SpoolEntry) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	tmp := filepath.Join(sp.o.Dir, "."+e.ID+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // G304: in the spool's own folder
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, sp.metaPath(e.ID))
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// used is how many bytes the spool holds.
func (sp *Spool) used() int64 {
	des, err := os.ReadDir(sp.o.Dir)
	if err != nil {
		return 0
	}
	var n int64
	for _, de := range des {
		if info, err := de.Info(); err == nil && info.Mode().IsRegular() {
			n += info.Size()
		}
	}
	return n
}

// spoolSink is the sink of a Spool's taps.
type spoolSink Spool

func (k *spoolSink) sp() *Spool { return (*Spool)(k) }

func (k *spoolSink) lookup(_ context.Context, info gateway.TapInfo) (TargetInfo, error) {
	policy, unknown := k.o.Policy, PolicyOutput
	if info.Lease != "" && k.o.LeasePolicy != nil {
		// As the gateway records on a host (LookupByKind).
		policy, unknown = func() string { return k.o.LeasePolicy(info.Lease) }, PolicyOutputInput
	}
	p := policy()
	if p == "" {
		return TargetInfo{}, errNoPolicy
	}
	switch p {
	case PolicyOff, PolicyOutput, PolicyOutputInput:
	default:
		p = unknown
	}
	return TargetInfo{Policy: p}, nil
}

func (k *spoolSink) path() string { return PathDirect }

func (k *spoolSink) file(rec *Recording, _ time.Time) (string, error) {
	if k.sp().recount() >= k.o.MaxBytes {
		return "", ErrSpoolFull
	}
	rec.LocalPath = rec.SessionID + ".cast"
	return k.sp().CastPath(rec.SessionID), nil
}

// recount counts the spool's bytes again.
func (sp *Spool) recount() int64 {
	n := sp.used()
	sp.total.Store(n)
	return n
}

func (k *spoolSink) entry(t *tap) SpoolEntry {
	return SpoolEntry{ID: t.sess.ID, Kind: t.sess.Kind, Login: t.sess.Login, Command: t.sess.Command,
		CommandBytes: t.sess.CommandBytes, Transfer: t.sess.Transfer, PTY: t.sess.PTY,
		StartedAt: t.sess.StartedAt, ClientAddr: t.sess.ClientAddr, KeyFingerprint: t.info.Key, Lease: t.info.Lease, Recorded: t.sess.Recording != nil,
		Uptime: t.uptime, Resume: t.resume}
}

func (k *spoolSink) started(_ context.Context, t *tap, rec *Recording) error {
	if rec == nil && k.sp().recount() >= k.o.MaxBytes {
		return ErrSpoolFull
	}
	if k.o.Uptime != nil {
		t.uptime = k.o.Uptime()
	}
	e := k.entry(t)
	e.Recorded = rec != nil
	k.sp().addLive(e.ID)
	if err := k.sp().write(e); err != nil {
		k.sp().dropLive(e.ID)
		return err
	}
	k.o.Changed()
	return nil
}

func (k *spoolSink) recorded(_ context.Context, t *tap, _ *Recording) error {
	e := k.entry(t)
	e.Recorded = true
	return k.sp().write(e)
}

func (k *spoolSink) ended(_ context.Context, t *tap, x ending) error {
	e := k.entry(t)
	end := &SpoolEnd{At: x.at, Reason: x.reason, ExitStatus: t.exit, BytesIn: t.bytesIn, BytesOut: t.bytesOut}
	if x.files != nil {
		end.Files, end.FilesIncomplete, end.FilesOmitted = x.files.list(), x.files.incomplete, x.files.omitted
	}
	if x.res != nil {
		end.Size, end.SHA256 = x.res.Size, x.res.SHA256
	}
	end.Incomplete = x.reason == EndRecordingFailed || t.endMissing
	e.End, e.Resume = end, nil
	// An end that can't be saved leaves the session to Sweep.
	defer k.sp().dropLive(e.ID)
	if err := k.sp().write(e); err != nil {
		return err
	}
	k.o.Changed()
	return nil
}

func (k *spoolSink) refused(_ context.Context, info gateway.TapInfo, kind string, err error) {
	k.svc.log.Error("recording: refused a direct session whose recording couldn't be opened", slog.String("login", info.Target.Login),
		slog.String("kind", kind), slog.String("error", err.Error()))
}

// readNoFollow reads a file without following a symbolic link.
func readNoFollow(path string) ([]byte, error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	b := make([]byte, info.Size())
	_, err = f.ReadAt(b, 0)
	return b, err
}
