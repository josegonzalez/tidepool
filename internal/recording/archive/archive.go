// Package archive is the archive backend recordings go to (PRD §7.16,
// §7.25.1 `archive`): S3-compatible object storage through
// internal/objstore with storage.object_storage, or an operator's script.
// Put stores a recording under a name that mirrors the local layout
// (§10.2), such as recordings/2026/12/24/<id>.cast, and returns the ref
// it is kept by: the backend's name and the object's whole key, as
// s3:<prefix>/recordings/2026/12/24/<id>.cast or
// script:recordings/2026/12/24/<id>.cast. Open and Delete take that ref,
// so a later change of the prefix doesn't lose an object, and a ref of
// another backend than the one configured is refused with
// ErrOtherBackend rather than looked for in the wrong place.
//
// The script backend runs the script once per call, with no shell
// between, as one of
//
//	<path> put <ref> <file>     store the file's content under ref
//	<path> get <ref> <file>     write ref's content to file
//	<path> delete <ref>         delete ref; one that is gone is success
//
// Exit 0 is success and anything else a failure, whose stderr (its last
// providers.MaxStderr bytes) is kept with the error. The script's whole
// environment is PATH (script.DefaultPath), LANG=C.UTF-8, HOME and TMPDIR
// set to a working directory of its own under <data_dir>/archive-runs
// (mode 0700, removed after the call), and TIDEPOOL_ARCHIVE_MODE,
// TIDEPOOL_ARCHIVE_REF, TIDEPOOL_ARCHIVE_FILE, TIDEPOOL_ARCHIVE_SIZE and
// TIDEPOOL_ARCHIVE_SHA256 (the last two for put). Nothing else of the
// control server's environment, where its secrets are, is passed on; the
// script reads its own credentials. The file a get writes is in the
// call's working directory, and the caller checks its size and SHA-256.
package archive

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/providers/script"
)

// Backend names (archive.backend).
const (
	BackendS3     = "s3"
	BackendScript = "script"
	BackendNone   = "none"
)

// Script modes.
const (
	ModePut    = "put"
	ModeGet    = "get"
	ModeDelete = "delete"
)

// RunDir is the folder under the data directory the script's calls get
// their working directories in.
const RunDir = "archive-runs"

// ErrNoBackend means recordings aren't archived: archive.backend is
// none, or s3 without storage.object_storage.
var ErrNoBackend = errors.New("archive: no archive backend is configured")

// ErrOtherBackend means a ref names another backend than the one
// configured.
var ErrOtherBackend = errors.New("archive: the recording was archived with another backend than the one configured")

// ErrTooLarge means an object is larger than the backend takes, or than
// the caller expects.
var ErrTooLarge = errors.New("archive: the object is too large")

// MaxPut is the largest object the S3 backend stores: one PUT, which S3
// caps at 5 GiB.
const MaxPut = 5 << 30

// Backend stores, reads and deletes archived objects.
type Backend interface {
	// Name is the backend's name, BackendS3 or BackendScript.
	Name() string
	// Put stores the size bytes of the file at file, whose SHA-256 is
	// sum (hex), under the name rel, and returns the ref it is kept by.
	Put(ctx context.Context, rel, file string, size int64, sum string) (string, error)
	// Open returns the content of the object ref names, which the
	// caller closes. A positive limit is the most bytes the caller
	// wants: past it the read fails with ErrTooLarge.
	Open(ctx context.Context, ref string, limit int64) (io.ReadCloser, error)
	// Delete deletes the object ref names; one that is gone is no error.
	Delete(ctx context.Context, ref string) error
}

// MakeRef returns the ref of the object key in the backend named name.
func MakeRef(name, key string) string { return name + ":" + key }

// ParseRef splits a ref into its backend's name and its key.
func ParseRef(ref string) (name, key string, err error) {
	name, key, ok := strings.Cut(ref, ":")
	if !ok || (name != BackendS3 && name != BackendScript) {
		return "", "", fmt.Errorf("archive: %q isn't an archive ref", ref)
	}
	if err := CheckRef(key); err != nil {
		return "", "", err
	}
	return name, key, nil
}

// keyOf returns the key of ref, a ref of the backend named name.
func keyOf(name, ref string) (string, error) {
	n, key, err := ParseRef(ref)
	if err != nil {
		return "", err
	}
	if n != name {
		return "", fmt.Errorf("%w: it is in %s, and archive.backend is %s", ErrOtherBackend, n, name)
	}
	return key, nil
}

// Options configures For.
type Options struct {
	// Config returns the configuration in force. Required.
	Config func() *config.Config
	// HTTP is the S3 backend's client; http.DefaultClient when nil.
	HTTP  *http.Client
	Clock clock.Clock
	// KillDelay is how long a script has after SIGTERM before SIGKILL;
	// script.DefaultKillDelay when zero.
	KillDelay time.Duration
}

// For returns the backend the configuration names now, ErrNoBackend when
// there is none.
func For(o Options) (Backend, error) {
	cfg := o.Config()
	clk := o.Clock
	if clk == nil {
		clk = clock.New()
	}
	switch cfg.Archive.Backend {
	case BackendS3:
		ob := cfg.Storage.ObjectStorage
		c, err := objstore.New(objstore.Config{Endpoint: ob.Endpoint, Bucket: ob.Bucket, Region: ob.Region,
			AccessKeyID: ob.AccessKeyID.Reveal(), SecretAccessKey: ob.SecretAccessKey.Reveal()}, clk.Now, o.HTTP)
		if errors.Is(err, objstore.ErrNotConfigured) {
			return nil, ErrNoBackend
		}
		if err != nil {
			return nil, err
		}
		return &S3{Client: c, Prefix: ob.Prefix}, nil
	case BackendScript:
		return &Script{Path: cfg.Archive.Script.Path, RunDir: filepath.Join(cfg.Storage.DataDir, RunDir),
			KillDelay: o.KillDelay, Clock: clk}, nil
	}
	return nil, ErrNoBackend
}

// CheckRef refuses a name or key that isn't a clean relative path.
func CheckRef(ref string) error {
	if ref == "" || path.IsAbs(ref) || path.Clean(ref) != ref || ref == "." || strings.HasPrefix(ref, "../") ||
		strings.ContainsAny(ref, "\\\x00") {
		return fmt.Errorf("archive: %q isn't an archive ref", ref)
	}
	return nil
}

// S3 is the S3-compatible backend.
type S3 struct {
	Client *objstore.Client
	// Prefix is storage.object_storage.prefix, kept before each ref.
	Prefix string
}

// Name returns BackendS3.
func (s *S3) Name() string { return BackendS3 }

// Put stores the file under rel, below the prefix, streaming it with its
// size and SHA-256 signed. A file larger than MaxPut is refused.
func (s *S3) Put(ctx context.Context, rel, file string, size int64, sum string) (string, error) {
	if err := CheckRef(rel); err != nil {
		return "", err
	}
	if size > MaxPut {
		return "", fmt.Errorf("%w: %d bytes, and the S3 backend stores at most %d in one upload", ErrTooLarge, size, int64(MaxPut))
	}
	key := rel
	if p := strings.Trim(s.Prefix, "/"); p != "" {
		key = p + "/" + rel
	}
	f, err := os.OpenFile(filepath.Clean(file), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	if err := s.Client.PutReader(ctx, key, io.LimitReader(f, size), size, sum); err != nil {
		return "", err
	}
	return MakeRef(BackendS3, key), nil
}

// Open returns the content of the object ref names.
func (s *S3) Open(ctx context.Context, ref string, limit int64) (io.ReadCloser, error) {
	key, err := keyOf(BackendS3, ref)
	if err != nil {
		return nil, err
	}
	rc, err := s.Client.Open(ctx, key)
	if err != nil || limit <= 0 {
		return rc, err
	}
	return &limited{ReadCloser: rc, left: limit}, nil
}

// Delete deletes the object ref names.
func (s *S3) Delete(ctx context.Context, ref string) error {
	key, err := keyOf(BackendS3, ref)
	if err != nil {
		return err
	}
	return s.Client.Delete(ctx, key)
}

// limited fails a read past its limit with ErrTooLarge.
type limited struct {
	io.ReadCloser
	left int64
}

func (l *limited) Read(p []byte) (int, error) {
	n, err := l.ReadCloser.Read(p)
	l.left -= int64(n)
	if l.left < 0 {
		return n, ErrTooLarge
	}
	return n, err
}

// Script is the script backend.
type Script struct {
	// Path is the executable (archive.script.path).
	Path string
	// RunDir is where the calls' working directories are made.
	RunDir    string
	KillDelay time.Duration
	Clock     clock.Clock
}

// ScriptError is a script call that failed.
type ScriptError struct {
	Mode string
	// Code is its exit status, -1 when it was killed.
	Code   int
	Stderr string
}

func (e *ScriptError) Error() string {
	msg := fmt.Sprintf("archive: the archive script's %s exited %d", e.Mode, e.Code)
	if s := strings.TrimSpace(e.Stderr); s != "" {
		msg += ": " + s
	}
	return msg
}

// run calls the script in its own working directory dir.
func (s *Script) run(ctx context.Context, dir, mode, ref, file string, extra ...string) error {
	if err := CheckRef(ref); err != nil {
		return err
	}
	args := []string{mode, ref}
	if file != "" {
		args = append(args, file)
	}
	env := []string{"PATH=" + script.DefaultPath, "LANG=C.UTF-8", "HOME=" + dir, "TMPDIR=" + dir,
		"TIDEPOOL_ARCHIVE_MODE=" + mode, "TIDEPOOL_ARCHIVE_REF=" + ref, "TIDEPOOL_ARCHIVE_FILE=" + file}
	env = append(env, extra...)
	res, err := script.Exec(ctx, script.Command{Path: s.Path, Args: args, Dir: dir, Env: env, MaxStdout: 4 << 10,
		KillDelay: s.KillDelay, Clock: s.Clock})
	if err != nil {
		return fmt.Errorf("archive: starting the archive script: %w", err)
	}
	if res.Code != 0 {
		return &ScriptError{Mode: mode, Code: res.Code, Stderr: res.Stderr}
	}
	return nil
}

// call runs fn with a fresh working directory, removed afterwards.
func (s *Script) call(fn func(dir string) error) error {
	dir, err := script.MakeRunDir(s.RunDir)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	return fn(dir)
}

// Name returns BackendScript.
func (s *Script) Name() string { return BackendScript }

// Put runs "<path> put <rel> <file>".
func (s *Script) Put(ctx context.Context, rel, file string, size int64, sum string) (string, error) {
	err := s.call(func(dir string) error {
		return s.run(ctx, dir, ModePut, rel, file, "TIDEPOOL_ARCHIVE_SIZE="+strconv.FormatInt(size, 10),
			"TIDEPOOL_ARCHIVE_SHA256="+sum)
	})
	if err != nil {
		return "", err
	}
	return MakeRef(BackendScript, rel), nil
}

// WatchEvery is how often a script's get is checked against its limit
// while it runs.
const WatchEvery = 250 * time.Millisecond

// Open runs "<path> get <key> <file>" with a file in the call's working
// directory, and returns that file, whose Close removes the directory. A
// get whose file grows past a positive limit is stopped, and fails with
// ErrTooLarge.
func (s *Script) Open(ctx context.Context, ref string, limit int64) (io.ReadCloser, error) {
	key, err := keyOf(BackendScript, ref)
	if err != nil {
		return nil, err
	}
	dir, err := script.MakeRunDir(s.RunDir)
	if err != nil {
		return nil, err
	}
	file := filepath.Join(dir, "object")
	runCtx, cancel := context.WithCancel(ctx)
	var over atomic.Bool
	stop := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		if limit <= 0 {
			return
		}
		t := s.clock().NewTicker(WatchEvery)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C():
				if fi, err := os.Stat(file); err == nil && fi.Size() > limit {
					over.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	err = s.run(runCtx, dir, ModeGet, key, file)
	close(stop)
	<-watched
	cancel()
	if fi, serr := os.Stat(file); over.Load() || (limit > 0 && serr == nil && fi.Size() > limit) {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("%w: the archive script's get wrote more than the recording's %d bytes", ErrTooLarge, limit)
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- in the call's own directory.
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("archive: the archive script's get wrote no file: %w", err)
	}
	return &tempFile{File: f, dir: dir}, nil
}

// Delete runs "<path> delete <key>".
func (s *Script) Delete(ctx context.Context, ref string) error {
	key, err := keyOf(BackendScript, ref)
	if err != nil {
		return err
	}
	return s.call(func(dir string) error { return s.run(ctx, dir, ModeDelete, key, "") })
}

func (s *Script) clock() clock.Clock {
	if s.Clock == nil {
		return clock.New()
	}
	return s.Clock
}

// tempFile is a file whose Close removes its directory.
type tempFile struct {
	*os.File
	dir string
}

func (t *tempFile) Close() error {
	err := t.File.Close()
	_ = os.RemoveAll(t.dir)
	return err
}
