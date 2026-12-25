package runs

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/recording/archive"
	"github.com/josegonzalez/tidepool/internal/vms"
)

var (
	// errTooLarge ends the read of artifacts larger than the cap.
	errTooLarge = errors.New("runs: the artifacts are larger than allowed")
	// errDiskLow ends a read of artifacts when the control server's disk
	// falls below its reserve.
	errDiskLow = errors.New("runs: the disk is below its reserve")
	// errTotal ends a read of artifacts that would take the user past
	// what they may keep.
	errTotal = errors.New("runs: the user's artifacts are past their total")
	// errLate ends a read of artifacts that CollectTimeout cut short.
	errLate = errors.New("reading the artifacts took longer than " + config.FormatDuration(CollectTimeout))
	// errEarly ends a read of artifacts that says nothing more of why.
	errEarly = errors.New("the read of the artifacts ended early")
)

// sessionError is a session that read a job's artifacts in vain and says
// nothing about them: it couldn't be opened, was refused by the gateway,
// or ended without an exit status. Another session may read them.
type sessionError struct {
	// msg is why the artifacts are missing when no other session reads
	// them, safe to show and to log.
	msg string
	err error
}

func (e *sessionError) Error() string { return e.msg }
func (e *sessionError) Unwrap() error { return e.err }

// unreached is a session that couldn't be opened, or that the gateway
// refused.
func unreached(err error) *sessionError {
	msg := err.Error()
	if refused, ok := errors.AsType[*gateway.Refusal](err); ok {
		msg = refused.Message
	}
	return &sessionError{msg: "the job's server couldn't be reached: " + serverText(msg), err: err}
}

// ending notes that the session it reads ended, whether or not what came
// of it was read to its end.
type ending struct {
	r     io.Reader
	ended bool
}

func (e *ending) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	e.ended = e.ended || err != nil
	return n, err
}

// limited fails with errTooLarge once more than left bytes were read.
type limited struct {
	r    io.Reader
	left int64
}

func (l *limited) Read(p []byte) (int, error) {
	if l.left < 0 {
		return 0, errTooLarge
	}
	n, err := l.r.Read(p)
	if l.left -= int64(n); l.left < 0 {
		return n, errTooLarge
	}
	return n, err
}

// counter counts the bytes written through it, the bundle as it is
// kept. It fails with errTotal once more than room bytes were written,
// and with errDiskLow when low, looked at every DiskCheckEvery bytes,
// says the disk is below its reserve.
type counter struct {
	w    io.Writer
	n    int64
	room int64
	low  func() bool
	next int64
}

func (c *counter) Write(p []byte) (int, error) {
	if c.n+int64(len(p)) > c.room {
		return 0, errTotal
	}
	if c.low != nil && c.n >= c.next {
		if c.next += DiskCheckEvery; c.low() {
			return 0, errDiskLow
		}
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// The reasons artifacts aren't collected for want of room.
const diskLowError = "the control server's disk is almost full, so the artifacts weren't collected"

func (s *Service) totalError() string {
	return "collecting them would take you past the " + config.FormatSize(int64(s.o.Config().JobStorage.ArtifactsMaxTotal)) +
		" of artifacts kept for one user; download and wait for older jobs' artifacts to be deleted, or leave less"
}

// kept is how much the artifacts kept for the user take, the job's own
// left out.
func (s *Service) kept(ctx context.Context, j Job) (int64, error) {
	var n int64
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT coalesce(sum(artifacts_bytes), 0) FROM run_jobs
		WHERE user_id = ? AND id != ? AND artifacts_state = 'collected'`, j.UserID, j.ID).Scan(&n)
	return n, err
}

// setArtifacts records what came of reading the job's artifacts, with
// the files of a bundle that was collected.
func (s *Service) setArtifacts(ctx context.Context, id string, a Artifacts, files []File) {
	if err := s.recordArtifacts(ctx, id, a, files, nil); err != nil {
		s.log.Error("runs: recording a job's artifacts", "job", id, "error", err.Error())
	}
	s.changed(id)
}

// setCollected records the job's bundle, unless it takes the user's
// bundles past jobs.artifacts_max_total. The total is counted again here,
// in the transaction that records the bundle, so two jobs of one user
// that collect at once can't both fit in the room one of them takes; the
// count before the read (readArtifacts) only spares a read that can't
// fit. An error, errTotal for a bundle past the total, means the bundle
// isn't recorded, and so isn't kept.
func (s *Service) setCollected(ctx context.Context, j Job, a Artifacts, files []File) error {
	total := int64(s.o.Config().JobStorage.ArtifactsMaxTotal)
	err := s.recordArtifacts(ctx, j.ID, a, files, func(tx *sql.Tx) error {
		var used int64
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(sum(artifacts_bytes), 0) FROM run_jobs
			WHERE user_id = ? AND id != ? AND artifacts_state = 'collected'`, j.UserID, j.ID).Scan(&used); err != nil {
			return err
		}
		if used+a.Bytes > total {
			return errTotal
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.changed(j.ID)
	return nil
}

// recordArtifacts writes the job's artifacts and their files in one
// transaction, which check, when given, may refuse first.
func (s *Service) recordArtifacts(ctx context.Context, id string, a Artifacts, files []File, check func(tx *sql.Tx) error) error {
	ctx = context.WithoutCancel(ctx)
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		if check != nil {
			if err := check(tx); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE run_jobs SET artifacts_state = ?, artifacts_bytes = ?, artifacts_files = ?,
			artifacts_ref = ?, artifacts_error = ? WHERE id = ?`, a.State, a.Bytes, a.Files, sql.NullString{String: a.ref, Valid: a.ref != ""},
			sql.NullString{String: a.Error, Valid: a.Error != ""}, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM run_job_files WHERE job_id = ?`, id); err != nil {
			return err
		}
		for i, f := range files {
			if _, err := tx.ExecContext(ctx, `INSERT INTO run_job_files (job_id, seq, path, size_bytes) VALUES (?, ?, ?, ?)`,
				id, i+1, f.Path, f.Size); err != nil {
				return err
			}
		}
		return nil
	})
}

// collect reads the job's artifacts: the files under its artifact path
// on the server, as a tar the user's own session writes, kept gzipped on
// the disk and then in the archive backend when there is one. It is
// bounded by the deadline, which the job's other tries share, by
// jobs.artifacts_max_size (the tar, before it is compressed), by
// jobs.artifacts_max_total (the bundles kept for the user, as they are
// kept) and by the disk's reserve, which is looked at before the read
// and while it goes on. Whatever comes of it is recorded with the job;
// it never fails the job, which keeps its own result. A session that failed is recorded as nothing and leaves nothing
// behind: it is returned, for the caller to try again or give up (run).
func (s *Service) collect(ctx context.Context, r *runner, j Job, deadline time.Time) *sessionError {
	file := filepath.Join(s.dir(j.ID), artifactsName)
	a, files, err := s.readArtifacts(ctx, r, j, file, deadline)
	if ctx.Err() != nil && a.ref == "" {
		// The service is stopping: the next one reads them again. A bundle
		// that is in the archive already is recorded, so it isn't left
		// there with nothing pointing at it.
		_ = os.Remove(file)
		return nil
	}
	ctx = context.WithoutCancel(ctx)
	if err != nil {
		_ = os.Remove(file)
		if failed, ok := errors.AsType[*sessionError](err); ok {
			return failed
		}
		a = Artifacts{State: ArtifactsFailed, Error: err.Error()}
		switch {
		case errors.Is(err, errTooLarge):
			a = Artifacts{State: ArtifactsTooLarge, Error: "the artifacts are larger than " +
				config.FormatSize(int64(s.o.Config().JobStorage.ArtifactsMaxSize)) + ", the most a job may leave"}
		case errors.Is(err, errTotal):
			a = Artifacts{State: ArtifactsTooLarge, Error: s.totalError()}
		case errors.Is(err, errDiskLow):
			a.Error = diskLowError
		}
		s.setArtifacts(ctx, j.ID, a, nil)
		return nil
	}
	err = s.setCollected(ctx, j, a, files)
	if err == nil {
		return nil
	}
	// The bundle isn't recorded, because another job of the user's took
	// the room meanwhile or the record couldn't be written: it goes,
	// from the disk or from the archive, where nothing would point at it.
	_ = os.Remove(file)
	if a.ref != "" {
		b, derr := s.archive()
		if derr == nil {
			derr = b.Delete(ctx, a.ref)
		}
		if derr != nil {
			s.log.Warn("runs: deleting a job's archived artifacts that weren't recorded", "job", j.ID, "ref", a.ref,
				"error", derr.Error())
		}
	}
	if errors.Is(err, errTotal) {
		s.setArtifacts(ctx, j.ID, Artifacts{State: ArtifactsTooLarge, Error: s.totalError()}, nil)
		return nil
	}
	s.log.Error("runs: recording a job's artifacts", "job", j.ID, "error", err.Error())
	s.setArtifacts(ctx, j.ID, Artifacts{State: ArtifactsFailed, Error: "the artifacts were read, but couldn't be recorded"}, nil)
	return nil
}

// readArtifacts reads the job's artifacts into file and, when there is
// an archive backend, moves them there.
func (s *Service) readArtifacts(ctx context.Context, r *runner, j Job, file string, deadline time.Time) (Artifacts, []File, error) {
	low := func() bool { return s.o.DiskLow != nil && s.o.DiskLow(ctx) }
	if low() {
		return Artifacts{}, nil, errDiskLow
	}
	used, err := s.kept(ctx, j)
	if err != nil {
		return Artifacts{}, nil, err
	}
	room := int64(s.o.Config().JobStorage.ArtifactsMaxTotal) - used
	if room <= 0 {
		return Artifacts{}, nil, errTotal
	}
	if err := os.MkdirAll(s.dir(j.ID), 0o700); err != nil {
		return Artifacts{}, nil, err
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var late, canceled atomic.Bool
	t := s.clock.AfterFunc(max(deadline.Sub(s.clock.Now()), 0), func() {
		late.Store(true)
		cancel()
	})
	defer t.Stop()
	go func() {
		select {
		case <-r.cancel:
			canceled.Store(true)
			cancel()
		case <-cctx.Done():
		}
	}()
	stderr := &capBuffer{max: maxStderr}
	sess, err := s.open(cctx, j, TarLine(s.o.Executable, j), true, stderr)
	switch {
	case err == nil:
	case late.Load():
		return Artifacts{}, nil, errLate
	case canceled.Load():
		return Artifacts{}, nil, errEarly
	default:
		return Artifacts{}, nil, unreached(err)
	}
	defer func() { _ = sess.Close() }()
	_ = sess.CloseInput()

	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- the id is a job's.
	if err != nil {
		return Artifacts{}, nil, err
	}
	defer func() { _ = f.Close() }()
	sum := sha256.New()
	out := &counter{w: io.MultiWriter(f, sum), room: room, low: low}
	zw := gzip.NewWriter(out)
	// The tar is read for its file names on its way into the bundle;
	// nothing is unpacked.
	from := &ending{r: sess}
	src := io.TeeReader(&limited{r: from, left: int64(s.o.Config().JobStorage.ArtifactsMaxSize)}, zw)
	files, n, rerr := list(src)
	if refused := sess.Refusal(); refused != nil {
		return Artifacts{}, nil, unreached(refused)
	}
	if rerr == nil {
		rerr = zw.Close()
	}
	if rerr == nil {
		rerr = f.Sync()
	}
	status, exited := sess.Exit()
	switch {
	case errors.Is(rerr, errTooLarge):
		return Artifacts{}, nil, errTooLarge
	case errors.Is(rerr, errTotal):
		return Artifacts{}, nil, errTotal
	case errors.Is(rerr, errDiskLow):
		return Artifacts{}, nil, errDiskLow
	case late.Load():
		return Artifacts{}, nil, errLate
	case !exited || status != 0 || rerr != nil:
		err := errEarly
		if msg := serverText(strings.SplitN(stderr.String(), "\n", 2)[0]); msg != "" {
			err = errors.New(msg)
		}
		if from.ended && !exited && !canceled.Load() {
			// The session was lost, not the artifacts. A read that stopped
			// by itself, as when its bundle can't be written, finds the
			// session without a status too, but not ended.
			return Artifacts{}, nil, &sessionError{msg: err.Error(), err: err}
		}
		return Artifacts{}, nil, err
	}
	a := Artifacts{State: ArtifactsCollected, Bytes: out.n, Files: n}
	b, err := s.archive()
	if errors.Is(err, archive.ErrNoBackend) {
		return a, files, nil
	}
	if err == nil {
		day := s.clock.Now().UTC().Format("2006/01/02")
		a.ref, err = b.Put(ctx, path.Join(Dir, day, j.ID+".tar.gz"), file, out.n, hex.EncodeToString(sum.Sum(nil)))
	}
	if err != nil {
		// The bundle stays on the disk, where it is served from.
		s.log.Warn("runs: archiving a job's artifacts; keeping them on the disk", "job", j.ID, "error", err.Error())
		a.ref = ""
		return a, files, nil
	}
	_ = os.Remove(file)
	return a, files, nil
}

// fileName is a tar's name of a file, cut to MaxFilePath bytes and safe
// to show on one line: a file on the server can have any name.
func fileName(name string) string {
	if len(name) > MaxFilePath {
		name = name[:MaxFilePath]
	}
	name = strings.ToValidUTF8(strings.TrimPrefix(path.Clean(name), "./"), "?")
	name = strings.NewReplacer("\n", "?", "\t", "?").Replace(name)
	if name = vms.Printable(name, MaxFilePath); name == "" {
		return "?"
	}
	return name
}

// list reads a tar to its end and returns its first regular files and
// how many it has in all. At most MaxFiles are listed, each path cut to
// MaxFilePath bytes and the paths together to MaxFilePaths: a tar names
// files of any length, and the list is stored and shown.
func list(r io.Reader) ([]File, int, error) {
	tr := tar.NewReader(r)
	var files []File
	n, bytes := 0, 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if n++; len(files) >= MaxFiles {
			continue
		}
		name := fileName(h.Name)
		if bytes += len(name); bytes > MaxFilePaths {
			continue
		}
		files = append(files, File{Path: name, Size: h.Size})
	}
	// What follows the tar's end marker, its padding, is part of it.
	_, err := io.Copy(io.Discard, r)
	return files, n, err
}
