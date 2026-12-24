package recording

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/recording/archive"
)

// Rehydrating (PRD §7.16): an archived recording whose local copy is
// gone is fetched back from the archive for playback, by a job
// (KindRehydrate) a user starts. The copy is written beside where the
// recording was made, checked against its size and SHA-256, and kept
// for the recording's local retention from then. Its progress is kept in
// memory for the pages that wait on it. A fetch that failed for good is
// reported as failed to whoever asks again within FailureKept, rather
// than started again, unless they ask to retry.

// Rehydrate states.
const (
	RehydrateQueued  = "queued"
	RehydrateRunning = "running"
	RehydrateFailed  = "failed"
	// RehydrateDone means the recording is on the disk.
	RehydrateDone = "done"
)

// partSuffix ends the name of a copy being fetched.
const partSuffix = ".part"

// FailureKept is how long a fetch that failed for good is reported to
// those who ask again, before asking starts a new one.
const FailureKept = 10 * time.Minute

// ErrNoArchive means a recording can't be fetched back: there is no job
// queue or archive backend to fetch it with.
var ErrNoArchive = errors.New("recording: recordings can't be fetched from the archive here")

// RehydrateStatus is how fetching a recording back is going.
type RehydrateStatus struct {
	// State is one of the Rehydrate states, "" when none was asked for.
	State string
	// Fetched is how many bytes have come so far, of Size.
	Fetched, Size int64
	// Error is why it failed, as anyone who can see the recording is
	// told; Detail is the whole error, with an archive script's stderr,
	// for admins.
	Error, Detail string
}

// rehydrates follows the rehydrations asked for since the server
// started, by recording id.
type rehydrates struct {
	mu sync.Mutex
	m  map[string]*rehydrate
}

type rehydrate struct {
	jobID   string
	running atomic.Bool
	fetched atomic.Int64
	mu      sync.Mutex
	// err and detail are a failure's public and whole message, and
	// failedAt when it failed.
	err, detail string
	failedAt    time.Time
}

// fail keeps why a fetch failed for good.
func (e *rehydrate) fail(err error, at time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.detail = cut(err.Error(), 1024)
	e.err = e.detail
	if se, ok := errors.AsType[*archive.ScriptError](err); ok {
		// The script's stderr may say more than users should read.
		e.err = fmt.Sprintf("the archive script's %s exited %d; an admin can see why", se.Mode, se.Code)
	}
	e.failedAt = at
}

func newRehydrates() *rehydrates { return &rehydrates{m: map[string]*rehydrate{}} }

func (r *rehydrates) get(id string) *rehydrate {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[id]
}

// entry returns the recording's entry, made when missing.
func (r *rehydrates) entry(id string) *rehydrate {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.m[id]
	if e == nil {
		e = &rehydrate{}
		r.m[id] = e
	}
	return e
}

func (r *rehydrates) drop(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.m, id)
}

// readable checks that a recording can be read or fetched: not running,
// not deleted.
func readable(sess Session) (*Recording, error) {
	r := sess.Recording
	switch {
	case r == nil:
		return nil, ErrNotFound
	case r.State == StateRecording:
		return nil, ErrNotReady
	case r.State == StateDeleted:
		return nil, ErrDeleted
	}
	return r, nil
}

// Rehydrate starts fetching a session's archived recording back for
// playback, as actor, audited as recording.rehydrate, and returns how it
// is going. A recording already on the disk is done; one already being
// fetched isn't fetched twice; one whose fetch failed for good within
// FailureKept is reported failed unless retry is set. A running
// recording answers ErrNotReady, a deleted one ErrDeleted, and one in an
// archive backend that isn't configured ErrArchiveUnavailable.
func (s *Service) Rehydrate(ctx context.Context, sess Session, actor *audit.Actor, retry bool) (RehydrateStatus, error) {
	r, err := readable(sess)
	if err != nil {
		return RehydrateStatus{}, err
	}
	if r.OnDisk() {
		return RehydrateStatus{State: RehydrateDone, Fetched: r.Size, Size: r.Size}, nil
	}
	if r.ArchiveRef == "" {
		return RehydrateStatus{}, ErrNotReady
	}
	if s.o.Queue == nil {
		return RehydrateStatus{}, ErrNoArchive
	}
	if _, err := s.backendOf(r.ArchiveRef); err != nil {
		return RehydrateStatus{}, err
	}
	if st := s.RehydrateStatus(ctx, sess); !retry && st.State == RehydrateFailed {
		if e := s.rehydrates.get(r.ID); e != nil {
			e.mu.Lock()
			at := e.failedAt
			e.mu.Unlock()
			if !at.IsZero() && s.clk.Now().Sub(at) < FailureKept {
				return st, nil
			}
		}
	}
	job, deduped, err := s.o.Queue.Enqueue(ctx, KindRehydrate, recordingPayload{RecordingID: r.ID}, jobs.DedupeKey(r.ID),
		jobs.MaxAttempts(rehydrateAttempts))
	if err != nil {
		return RehydrateStatus{}, err
	}
	e := s.rehydrates.entry(r.ID)
	e.mu.Lock()
	if !deduped {
		e.err, e.detail, e.failedAt = "", "", time.Time{}
		e.fetched.Store(0)
	}
	e.jobID = job.ID
	e.mu.Unlock()
	if !deduped {
		if err := s.o.Recorder.Record(ctx, audit.Entry{Action: auditRehydrate, Actor: actor,
			Target:  audit.Target{Type: sess.TargetKind, ID: sess.TargetID, Name: sess.TargetName},
			Details: map[string]any{"recording_id": r.ID, "session": sess.ID}}); err != nil {
			s.log.Error("recording: auditing a rehydrate", slog.String("error", err.Error()))
		}
	}
	return s.RehydrateStatus(ctx, sess), nil
}

// RehydrateStatus returns how fetching the session's recording back is
// going, without starting it.
func (s *Service) RehydrateStatus(ctx context.Context, sess Session) RehydrateStatus {
	r := sess.Recording
	if r == nil {
		return RehydrateStatus{}
	}
	st := RehydrateStatus{Size: r.Size}
	if r.OnDisk() {
		st.State, st.Fetched = RehydrateDone, r.Size
		return st
	}
	e := s.rehydrates.get(r.ID)
	if e == nil {
		return st
	}
	e.mu.Lock()
	jobID, msg, detail := e.jobID, e.err, e.detail
	e.mu.Unlock()
	st.Fetched = e.fetched.Load()
	switch {
	case msg != "":
		st.State, st.Error, st.Detail = RehydrateFailed, msg, detail
	case e.running.Load():
		st.State = RehydrateRunning
	default:
		st.State = RehydrateQueued
		if s.o.Queue != nil && jobID != "" {
			if j, err := s.o.Queue.Get(ctx, jobID); err == nil && j.State.Final() {
				// Finished without the copy landing, as one cancelled or
				// timed out: it failed.
				msg := j.Error
				if msg == "" {
					msg = "the fetch ended without the recording coming back"
				}
				e.fail(errors.New(msg), s.clk.Now())
				return s.RehydrateStatus(ctx, sess)
			}
		}
	}
	return st
}

// runRehydrate fetches a recording back from the archive.
func (s *Service) runRehydrate(ctx context.Context, job jobs.Job) error {
	sess, err := s.payload(job)
	if err != nil {
		return err
	}
	r := sess.Recording
	if r.State != StateArchived || r.LocalPath != "" || r.ArchiveRef == "" {
		s.rehydrates.drop(r.ID)
		return nil
	}
	e := s.rehydrates.entry(r.ID)
	e.running.Store(true)
	defer e.running.Store(false)
	e.fetched.Store(0)
	err = s.fetch(ctx, sess, e)
	if err == nil {
		s.rehydrates.drop(r.ID)
		return nil
	}
	s.log.Error("recording: rehydrating a recording", slog.String("recording", r.ID), slog.String("error", err.Error()))
	if jobs.IsPermanent(err) || (job.MaxAttempts > 0 && job.Attempts >= job.MaxAttempts) {
		e.fail(err, s.clk.Now())
	}
	return jobs.Safe(err)
}

// fetch writes the recording's archived copy to the disk, checked, and
// marks it rehydrated.
func (s *Service) fetch(ctx context.Context, sess Session, e *rehydrate) error {
	r := sess.Recording
	b, err := s.backendOf(r.ArchiveRef)
	if err != nil {
		return jobs.Permanent(err)
	}
	// The copy must leave the whole reserve free; a script's get keeps
	// its own copy in its working directory meanwhile, so it needs the
	// room twice.
	need := r.Size
	if b.Name() == archive.BackendScript {
		need *= 2
	}
	if st := s.CheckDisk(ctx); st.Reserve > 0 && st.Err == "" && st.Free-need < st.Reserve {
		return jobs.Permanent(fmt.Errorf("the control server's disk has %s free, and fetching the recording back needs %s "+
			"while keeping the reserve of %s free", humanBytes(st.Free), humanBytes(need), humanBytes(st.Reserve)))
	}
	rel := localPath(r.ID, sess.StartedAt)
	final, err := s.abs(rel)
	if err != nil {
		return jobs.Permanent(err)
	}
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		return err
	}
	// The .part is made once the backend answers: a script's get runs
	// to its end inside Open, and a .part left that long untouched could
	// look abandoned to the sweep.
	src, err := b.Open(ctx, r.ArchiveRef, r.Size)
	if errors.Is(err, archive.ErrTooLarge) {
		return jobs.Permanent(err)
	}
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	part := final + partSuffix
	_ = os.Remove(part)
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- under the recordings folder (abs).
	if err != nil {
		return err
	}
	done := false
	defer func() {
		_ = f.Close()
		if !done {
			_ = os.Remove(part)
		}
	}()
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum, progress{&e.fetched}), io.LimitReader(src, r.Size+1))
	if errors.Is(err, archive.ErrTooLarge) {
		n, err = r.Size+1, nil
	}
	if err != nil {
		return err
	}
	if n != r.Size || (r.SHA256 != "" && hex.EncodeToString(sum.Sum(nil)) != r.SHA256) {
		return jobs.Permanent(fmt.Errorf("the archived copy doesn't match the recording: %d bytes, want %d, or another checksum",
			n, r.Size))
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := os.Rename(part, final); err != nil {
		return err
	}
	done = true
	res, err := s.st.DB().ExecContext(ctx, `UPDATE recordings SET state = 'rehydrated', local_path = ?, rehydrated_at = ?
		WHERE id = ? AND state = 'archived' AND local_path IS NULL`, rel, s.clk.Now().UTC(), r.ID)
	if err != nil {
		_ = os.Remove(final)
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// Deleted or fetched meanwhile.
		_ = os.Remove(final)
	}
	return nil
}

// progress counts the bytes written through it.
type progress struct{ n *atomic.Int64 }

func (p progress) Write(b []byte) (int, error) {
	p.n.Add(int64(len(b)))
	return len(b), nil
}

// OpenContent returns a recording's asciicast content for reading, for
// search, export and the like: its local copy when it has one (a
// closed recording not yet archived, an archived one whose local copy is
// still kept, or a rehydrated one), and otherwise its archived copy,
// streamed from the archive backend without keeping it on the disk.
// Read fails at the end of an archived copy that doesn't match the
// recording's size and SHA-256. A recording still being recorded
// answers ErrNotReady, and one deleted under its retention ErrDeleted.
func (s *Service) OpenContent(ctx context.Context, r Recording) (io.ReadCloser, error) {
	switch r.State {
	case StateRecording:
		return nil, ErrNotReady
	case StateDeleted:
		return nil, ErrDeleted
	}
	if r.OnDisk() {
		f, err := s.OpenFile(r)
		if err == nil || !errors.Is(err, ErrNotReady) || r.ArchiveRef == "" {
			return f, err
		}
	}
	if r.ArchiveRef == "" {
		return nil, ErrNotReady
	}
	b, err := s.backendOf(r.ArchiveRef)
	if err != nil {
		return nil, err
	}
	// A script's get writes its copy under the data directory first, so
	// it must leave the whole reserve free, as a rehydrate does.
	if b.Name() == archive.BackendScript {
		if st := s.CheckDisk(ctx); st.Reserve > 0 && st.Err == "" && st.Free-r.Size < st.Reserve {
			return nil, ErrNoRoom
		}
	}
	rc, err := b.Open(ctx, r.ArchiveRef, r.Size)
	if errors.Is(err, archive.ErrTooLarge) {
		return nil, errMismatch
	}
	if err != nil {
		return nil, err
	}
	return &checked{rc: rc, sum: sha256.New(), size: r.Size, want: r.SHA256}, nil
}

// ErrNoRoom means reading an archived copy through the archive script
// would leave less than the disk reserve free.
var ErrNoRoom = errors.New("recording: the control server's disk has no room for the archive script's copy")

// errMismatch means an archived copy doesn't match its recording.
var errMismatch = errors.New("recording: the archived copy doesn't match the recording")

// checked reads an archived copy, checking its size and SHA-256 at its
// end.
type checked struct {
	rc   io.ReadCloser
	sum  hash.Hash
	n    int64
	size int64
	want string
}

func (c *checked) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if errors.Is(err, archive.ErrTooLarge) {
		return n, errMismatch
	}
	c.n += int64(n)
	c.sum.Write(p[:n])
	if c.n > c.size {
		return n, errMismatch
	}
	if errors.Is(err, io.EOF) && (c.n != c.size || (c.want != "" && hex.EncodeToString(c.sum.Sum(nil)) != c.want)) {
		return n, errMismatch
	}
	return n, err
}

func (c *checked) Close() error { return c.rc.Close() }
