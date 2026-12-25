// Package homefiles keeps users' home files and uploaded archives in the
// database (PRD §7.9.2.1), which seed their new homes after the
// template's home files: files with a path, mode and text, and tar or
// zip archives of at most 50MB each and 200MB per user. Every change is
// audited, without the files' text or the archives' contents.
package homefiles

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/store"
)

// Errors the service returns.
var (
	ErrNotFound = errors.New("homefiles: not found")
	// ErrPathTaken means the user has a home file with the path.
	ErrPathTaken = errors.New("homefiles: the user has a home file with that path")
	// ErrTooManyFiles means a change would give the user more than
	// homeseed.MaxFiles files or homeseed.MaxFilesBytes of text.
	ErrTooManyFiles = fmt.Errorf("homefiles: a user may have at most %d home files of %d KiB in all",
		homeseed.MaxFiles, homeseed.MaxFilesBytes>>10)
	// ErrArchiveTooLarge means an upload is over homeseed.MaxArchiveBytes.
	ErrArchiveTooLarge = fmt.Errorf("homefiles: an archive may be at most %d MB", homeseed.MaxArchiveBytes>>20)
	// ErrArchivesFull means an upload would take the user's archives
	// over homeseed.MaxArchivesBytes, or homeseed.MaxArchives of them.
	ErrArchivesFull = fmt.Errorf("homefiles: a user's archives may hold at most %d MB, in at most %d archives",
		homeseed.MaxArchivesBytes>>20, homeseed.MaxArchives)
	// ErrUploadBusy means the user has an upload in flight already, or
	// the server as many as it takes at once.
	ErrUploadBusy = errors.New("homefiles: an archive upload is already in progress; try again once it is done")
)

// MaxUploads is the most archive uploads the server takes at once.
const MaxUploads = 4

// InputError is a value the caller sent that isn't valid.
type InputError struct {
	Field string
	Msg   string
}

func (e *InputError) Error() string { return "homefiles: the " + e.Field + " " + e.Msg }

// File is one of a user's home files.
type File struct {
	ID      string
	UserID  string
	Path    string
	Mode    fs.FileMode
	Content string
	// Secret names the user's secret ref whose value the file holds
	// instead of Content (§7.19).
	Secret    string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Seed is the file as homeseed takes it.
func (f File) Seed() homeseed.File {
	return homeseed.File{Path: f.Path, Mode: homeseed.FormatMode(f.Mode), Content: f.Content, Secret: f.Secret}
}

// Archive is one of a user's uploaded archives, without its data.
type Archive struct {
	ID         string
	UserID     string
	Name       string
	Format     string
	Size       int64
	SHA256     string
	UploadedAt time.Time
}

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Recorder *audit.Recorder
	// Clock is the system clock by default.
	Clock clock.Clock
	// TempDir holds uploads while they are checked; the system's by
	// default.
	TempDir string
	// ArchiveLimit and TotalLimit are an archive's largest size and a
	// user's archives' total, homeseed.MaxArchiveBytes and
	// homeseed.MaxArchivesBytes by default; tests make them smaller.
	ArchiveLimit, TotalLimit int64
}

// Service keeps users' home files and archives.
type Service struct {
	st           *store.Store
	rec          *audit.Recorder
	clock        clock.Clock
	tempDir      string
	archiveLimit int64
	totalLimit   int64
	uploads      *uploads
}

// New returns a Service.
func New(o Options) *Service {
	s := &Service{st: o.Store, rec: o.Recorder, clock: o.Clock, tempDir: o.TempDir, archiveLimit: o.ArchiveLimit,
		totalLimit: o.TotalLimit, uploads: &uploads{users: map[string]bool{}, limit: MaxUploads}}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.archiveLimit <= 0 {
		s.archiveLimit = homeseed.MaxArchiveBytes
	}
	if s.totalLimit <= 0 {
		s.totalLimit = homeseed.MaxArchivesBytes
	}
	return s
}

func newID() string { return rand.Text() }

type querier interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}

const fileColumns = `id, user_id, path, mode, content, coalesce(secret_ref, ''), created_at, updated_at`

func scanFile(sc interface{ Scan(...any) error }) (File, error) {
	var f File
	var mode int64
	err := sc.Scan(&f.ID, &f.UserID, &f.Path, &mode, &f.Content, &f.Secret, &f.CreatedAt, &f.UpdatedAt)
	f.Mode = fs.FileMode(mode).Perm() // #nosec G115 -- a permission mode.
	return f, err
}

// Files lists the user's home files by path.
func (s *Service) Files(ctx context.Context, userID string) ([]File, error) {
	return listFiles(ctx, s.st.ReadDB(), userID)
}

func listFiles(ctx context.Context, q querier, userID string) ([]File, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+fileColumns+` FROM home_files WHERE user_id = ? ORDER BY path`, userID)
	if err != nil {
		return nil, fmt.Errorf("homefiles: listing: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []File
	for rows.Next() {
		f, err := scanFile(rows)
		if err != nil {
			return nil, fmt.Errorf("homefiles: listing: %w", err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// SeedFiles lists the user's home files as homeseed takes them, by
// path.
func (s *Service) SeedFiles(ctx context.Context, userID string) ([]homeseed.File, error) {
	files, err := s.Files(ctx, userID)
	out := make([]homeseed.File, len(files))
	for i, f := range files {
		out[i] = f.Seed()
	}
	return out, err
}

// File returns one of the user's home files.
func (s *Service) File(ctx context.Context, userID, id string) (File, error) {
	f, err := scanFile(s.st.ReadDB().QueryRowContext(ctx, `SELECT `+fileColumns+` FROM home_files WHERE id = ? AND user_id = ?`,
		id, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return File{}, ErrNotFound
	}
	return f, err
}

// check validates a home file, as an *InputError.
func check(f homeseed.File) (fs.FileMode, error) {
	if p := homeseed.CheckFile(f); len(p) > 0 {
		return 0, &InputError{Field: p[0].Field, Msg: p[0].Msg}
	}
	mode, _ := homeseed.ParseMode(f.Mode)
	return mode, nil
}

// checkTotals refuses the user's files once they'd be more than the
// limits.
func checkTotals(ctx context.Context, tx *sql.Tx, userID string) error {
	var n, size int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), coalesce(SUM(length(CAST(content AS BLOB))), 0) FROM home_files
		WHERE user_id = ?`, userID).Scan(&n, &size); err != nil {
		return err
	}
	if n > homeseed.MaxFiles || size > homeseed.MaxFilesBytes {
		return ErrTooManyFiles
	}
	return nil
}

// checkSecretTx refuses a file whose secret isn't one of the user's
// secret refs (internal/secretstores keeps them).
func checkSecretTx(ctx context.Context, tx *sql.Tx, userID, name string) error {
	if name == "" {
		return nil
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM secret_refs WHERE owner_kind = 'user' AND owner_id = ? AND name = ?`,
		userID, name).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return &InputError{Field: "secret", Msg: "must name one of your secret refs"}
	}
	return nil
}

// nullable is s, or NULL when it is empty.
func nullable(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func fileTarget(f File) audit.Target { return audit.Target{Type: "home_file", ID: f.ID, Name: f.Path} }

func fileDetails(f File) map[string]any {
	d := map[string]any{"user_id": f.UserID, "path": f.Path, "mode": homeseed.FormatMode(f.Mode), "size": len(f.Content)}
	if f.Secret != "" {
		// The ref's name; "secret" as a key would be dropped.
		d["ref"] = f.Secret
	}
	return d
}

// CreateFile adds a home file for the user.
func (s *Service) CreateFile(ctx context.Context, userID string, in homeseed.File) (File, error) {
	mode, err := check(in)
	if err != nil {
		return File{}, err
	}
	now := s.clock.Now().UTC()
	f := File{ID: newID(), UserID: userID, Path: in.Path, Mode: mode, Content: in.Content, Secret: in.Secret, CreatedAt: now, UpdatedAt: now}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := checkSecretTx(ctx, tx, userID, f.Secret); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO home_files (id, user_id, path, mode, content, secret_ref, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, f.ID, userID, f.Path, int64(f.Mode), f.Content, nullable(f.Secret), now, now)
		if isUnique(err) {
			return ErrPathTaken
		}
		if err != nil {
			return err
		}
		if err := checkTotals(ctx, tx, userID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "home_file.create", Target: fileTarget(f), Details: fileDetails(f)})
	})
	return f, wrap(err, "creating a home file")
}

// Change is a change to a home file; nil fields stay.
type Change struct {
	Path    *string
	Mode    *string
	Content *string
	// Secret names a secret ref; setting it empties the text, and
	// setting text empties it.
	Secret *string
}

// UpdateFile changes one of the user's home files.
func (s *Service) UpdateFile(ctx context.Context, userID, id string, c Change) (File, error) {
	var f File
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		cur, err := scanFile(tx.QueryRowContext(ctx, `SELECT `+fileColumns+` FROM home_files WHERE id = ? AND user_id = ?`, id, userID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		in := cur.Seed()
		if c.Path != nil {
			in.Path = *c.Path
		}
		if c.Mode != nil {
			in.Mode = *c.Mode
		}
		if c.Content != nil {
			in.Content = *c.Content
			if *c.Content != "" && c.Secret == nil {
				in.Secret = ""
			}
		}
		if c.Secret != nil {
			in.Secret = *c.Secret
			if *c.Secret != "" && c.Content == nil {
				in.Content = ""
			}
		}
		mode, err := check(in)
		if err != nil {
			return err
		}
		if err := checkSecretTx(ctx, tx, userID, in.Secret); err != nil {
			return err
		}
		f = cur
		f.Path, f.Mode, f.Content, f.Secret, f.UpdatedAt = in.Path, mode, in.Content, in.Secret, s.clock.Now().UTC()
		_, err = tx.ExecContext(ctx, `UPDATE home_files SET path = ?, mode = ?, content = ?, secret_ref = ?, updated_at = ? WHERE id = ?`,
			f.Path, int64(f.Mode), f.Content, nullable(f.Secret), f.UpdatedAt, id)
		if isUnique(err) {
			return ErrPathTaken
		}
		if err != nil {
			return err
		}
		if err := checkTotals(ctx, tx, userID); err != nil {
			return err
		}
		d := fileDetails(f)
		if cur.Path != f.Path {
			d["old_path"] = cur.Path
		}
		d["content_changed"] = cur.Content != f.Content
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "home_file.update", Target: fileTarget(f), Details: d})
	})
	return f, wrap(err, "changing a home file")
}

// DeleteFile removes one of the user's home files.
func (s *Service) DeleteFile(ctx context.Context, userID, id string) error {
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		f, err := scanFile(tx.QueryRowContext(ctx, `SELECT `+fileColumns+` FROM home_files WHERE id = ? AND user_id = ?`, id, userID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM home_files WHERE id = ?`, id); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "home_file.delete", Target: fileTarget(f), Details: fileDetails(f)})
	})
	return wrap(err, "deleting a home file")
}

const archiveColumns = `id, user_id, name, format, size_bytes, sha256, uploaded_at`

func scanArchive(sc interface{ Scan(...any) error }) (Archive, error) {
	var a Archive
	err := sc.Scan(&a.ID, &a.UserID, &a.Name, &a.Format, &a.Size, &a.SHA256, &a.UploadedAt)
	return a, err
}

// Archives lists the user's archives, oldest first, the order they
// unpack in.
func (s *Service) Archives(ctx context.Context, userID string) ([]Archive, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT `+archiveColumns+` FROM home_archives WHERE user_id = ?
		ORDER BY uploaded_at, rowid`, userID)
	if err != nil {
		return nil, fmt.Errorf("homefiles: listing archives: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Archive
	for rows.Next() {
		a, err := scanArchive(rows)
		if err != nil {
			return nil, fmt.Errorf("homefiles: listing archives: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AddArchive stores an archive the user uploaded, read from r: a tar,
// gzip'd tar or zip that homeseed.Check reads within its limits, of at
// most the archive limit, that keeps the user's archives within their
// count and total. The user's count and total are checked before the
// upload is read, and again as it is stored. The upload is spooled to a
// temporary file and stored in pieces, so it is never held in memory
// whole. A user uploads one archive at a time, and the server a few at
// once (ErrUploadBusy).
func (s *Service) AddArchive(ctx context.Context, userID, name string, r io.Reader) (Archive, error) {
	if err := homeseed.CheckArchiveName(name); err != nil {
		return Archive{}, &InputError{Field: "name", Msg: err.Error()}
	}
	release, err := s.uploads.take(userID)
	if err != nil {
		return Archive{}, err
	}
	defer release()
	if err := s.archivesRoom(ctx, s.st.ReadDB(), userID, 1); err != nil {
		return Archive{}, wrap(err, "checking the user's archives")
	}
	f, err := os.CreateTemp(s.tempDir, "tidepool-upload-*")
	if err != nil {
		return Archive{}, fmt.Errorf("homefiles: spooling the archive: %w", err)
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(r, s.archiveLimit+1))
	if err != nil {
		return Archive{}, fmt.Errorf("homefiles: reading the archive: %w", err)
	}
	if size > s.archiveLimit {
		return Archive{}, ErrArchiveTooLarge
	}
	sum, err := homeseed.Check(f, size)
	if err != nil {
		return Archive{}, &InputError{Field: "archive", Msg: err.Error()}
	}
	a := Archive{ID: newID(), UserID: userID, Name: name, Format: sum.Format, Size: size,
		SHA256: hex.EncodeToString(hash.Sum(nil)), UploadedAt: s.clock.Now().UTC()}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.archivesRoom(ctx, tx, userID, a.Size); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO home_archives (id, user_id, name, format, size_bytes, sha256, uploaded_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, a.ID, userID, a.Name, a.Format, a.Size, a.SHA256, a.UploadedAt); err != nil {
			return err
		}
		if err := storeChunks(ctx, tx, a.ID, io.NewSectionReader(f, 0, size)); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "home_archive.create", Target: archiveTarget(a),
			Details: map[string]any{"user_id": userID, "format": a.Format, "size": a.Size, "sha256": a.SHA256,
				"entries": sum.Entries, "skipped": sum.Skipped}})
	})
	return a, wrap(err, "storing an archive")
}

// archivesRoom is ErrArchivesFull unless the user has room for another
// archive of size bytes.
func (s *Service) archivesRoom(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}, userID string, size int64) error {
	var n int
	var total int64
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*), coalesce(SUM(size_bytes), 0) FROM home_archives WHERE user_id = ?`,
		userID).Scan(&n, &total); err != nil {
		return err
	}
	if n >= homeseed.MaxArchives || total+size > s.totalLimit {
		return ErrArchivesFull
	}
	return nil
}

// chunkSize is the most bytes one stored piece of an archive holds.
const chunkSize = 1 << 20

// storeChunks stores r's bytes as the archive's pieces.
func storeChunks(ctx context.Context, tx *sql.Tx, id string, r io.Reader) error {
	buf := make([]byte, chunkSize)
	for seq := 0; ; seq++ {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO home_archive_chunks (archive_id, seq, data) VALUES (?, ?, ?)`,
				id, seq, buf[:n]); err != nil {
				return err
			}
		}
		switch {
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return nil
		case err != nil:
			return err
		}
	}
}

// uploads holds the archive uploads in flight: at most one per user,
// and limit in all.
type uploads struct {
	mu    sync.Mutex
	users map[string]bool
	limit int
}

// take claims an upload slot for the user, or ErrUploadBusy.
func (u *uploads) take(userID string) (func(), error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.users[userID] || len(u.users) >= u.limit {
		return nil, ErrUploadBusy
	}
	u.users[userID] = true
	return func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		delete(u.users, userID)
	}, nil
}

func archiveTarget(a Archive) audit.Target {
	return audit.Target{Type: "home_archive", ID: a.ID, Name: a.Name}
}

// DeleteArchive removes one of the user's archives.
func (s *Service) DeleteArchive(ctx context.Context, userID, id string) error {
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		a, err := scanArchive(tx.QueryRowContext(ctx, `SELECT `+archiveColumns+` FROM home_archives WHERE id = ? AND user_id = ?`,
			id, userID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM home_archives WHERE id = ?`, id); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "home_archive.delete", Target: archiveTarget(a),
			Details: map[string]any{"user_id": userID, "size": a.Size, "sha256": a.SHA256}})
	})
	return wrap(err, "deleting an archive")
}

// Deleted counts what DeleteUserTx deleted.
type Deleted struct {
	Files, Archives int
}

// DeleteUserTx deletes all the user's home files and archives in tx, at
// offboarding (§7.26.2), and says how many; the caller audits them.
func DeleteUserTx(ctx context.Context, tx *sql.Tx, userID string) (Deleted, error) {
	var d Deleted
	res, err := tx.ExecContext(ctx, `DELETE FROM home_files WHERE user_id = ?`, userID)
	if err != nil {
		return d, wrap(err, "deleting a user's files")
	}
	n, _ := res.RowsAffected()
	d.Files = int(n)
	// The chunks go with their archives (ON DELETE CASCADE).
	if res, err = tx.ExecContext(ctx, `DELETE FROM home_archives WHERE user_id = ?`, userID); err != nil {
		return d, wrap(err, "deleting a user's archives")
	}
	n, _ = res.RowsAffected()
	d.Archives = int(n)
	return d, nil
}

// Archive returns one of the user's archives, without its bytes.
func (s *Service) Archive(ctx context.Context, userID, id string) (Archive, error) {
	a, err := scanArchive(s.st.ReadDB().QueryRowContext(ctx, `SELECT `+archiveColumns+` FROM home_archives WHERE id = ? AND user_id = ?`,
		id, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return Archive{}, ErrNotFound
	}
	if err != nil {
		return Archive{}, fmt.Errorf("homefiles: reading an archive: %w", err)
	}
	return a, nil
}

// CopyArchive writes the archive's bytes to w a piece at a time, each
// read on its own, so no connection is held while w is slow; it
// answers how many bytes it wrote. An archive deleted part way ends it
// short with ErrNotFound.
func (s *Service) CopyArchive(ctx context.Context, id string, w io.Writer) (int64, error) {
	var total int64
	for seq := 0; ; seq++ {
		var data []byte
		err := s.st.ReadDB().QueryRowContext(ctx, `SELECT data FROM home_archive_chunks WHERE archive_id = ? AND seq = ?`,
			id, seq).Scan(&data)
		if errors.Is(err, sql.ErrNoRows) {
			if seq == 0 {
				return 0, ErrNotFound
			}
			return total, nil
		}
		if err != nil {
			return total, fmt.Errorf("homefiles: reading an archive: %w", err)
		}
		n, err := w.Write(data)
		total += int64(n)
		if err != nil {
			return total, err
		}
	}
}

// wrap adds what failed to an error that isn't one of the package's.
func wrap(err error, what string) error {
	var ie *InputError
	switch {
	case err == nil, errors.As(err, &ie), errors.Is(err, ErrNotFound), errors.Is(err, ErrPathTaken),
		errors.Is(err, ErrTooManyFiles), errors.Is(err, ErrArchivesFull), errors.Is(err, ErrArchiveTooLarge),
		errors.Is(err, ErrUploadBusy):
		return err
	}
	return fmt.Errorf("homefiles: %s: %w", what, err)
}

// isUnique reports whether err is a unique constraint's failure.
func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}
