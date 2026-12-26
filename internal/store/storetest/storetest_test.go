package storetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/store"
)

func TestNew(t *testing.T) {
	t.Parallel()
	var path string
	t.Run("open", func(t *testing.T) {
		s := New(t, store.WithClock(clock.New()))
		path = s.Path()
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("database file: %v", err)
		}
		if _, err := s.SchemaVersion(context.Background()); err != nil {
			t.Errorf("SchemaVersion: %v", err)
		}
		if other := New(t); other.Path() == path {
			t.Error("two calls share a database file")
		}
	})
	// The subtest's cleanup closed the store and removed its directory.
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("database file after the test: %v, want it removed", err)
	}
}

// fakeTB records failures instead of failing the real test.
type fakeTB struct {
	testing.TB
	dir    string
	fatal  string
	errors []string
}

func (f *fakeTB) Helper()         {}
func (f *fakeTB) TempDir() string { return f.dir }
func (f *fakeTB) Errorf(format string, args ...any) {
	f.errors = append(f.errors, fmt.Sprintf(format, args...))
}
func (f *fakeTB) Fatalf(format string, args ...any) {
	f.fatal = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// run calls fn with tb in its own goroutine, as Fatalf ends it.
func run(tb *fakeTB, fn func(testing.TB)) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(tb)
	}()
	<-done
}

func TestSeed(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "seeded.db")
	Seed(t, path)
	// The store opens it with the server's settings and finds every
	// migration applied.
	s, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := New(t).SchemaVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.SchemaVersion(context.Background()); err != nil || got != want || got == 0 {
		t.Errorf("SchemaVersion = %d, %v, want %d", got, err, want)
	}
	if err := s.Close(); err != nil {
		t.Error(err)
	}
	tb := &fakeTB{TB: t}
	run(tb, func(tb testing.TB) { Seed(tb, filepath.Join(t.TempDir(), "missing", "x.db")) })
	if !strings.Contains(tb.fatal, "storetest: copying the template database") {
		t.Errorf("Fatalf message = %q", tb.fatal)
	}
}

func TestNewCopyFails(t *testing.T) {
	t.Parallel()
	tb := &fakeTB{TB: t, dir: filepath.Join(t.TempDir(), "missing")}
	run(tb, func(tb testing.TB) { New(tb) })
	if !strings.Contains(tb.fatal, "storetest: copying the template database") {
		t.Errorf("Fatalf message = %q", tb.fatal)
	}
}

func TestNewOpenFails(t *testing.T) {
	t.Parallel()
	// The store refuses a path with '#'.
	dir := filepath.Join(t.TempDir(), "a#b")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tb := &fakeTB{TB: t, dir: dir}
	run(tb, func(tb testing.TB) { New(tb) })
	if !strings.Contains(tb.fatal, "storetest: opening database") {
		t.Errorf("Fatalf message = %q", tb.fatal)
	}
}

func TestNewTemplateFails(t *testing.T) {
	t.Parallel()
	tb := &fakeTB{TB: t, dir: t.TempDir()}
	run(tb, func(tb testing.TB) {
		open(tb, func() ([]byte, error) { return nil, errors.New("disk on fire") })
	})
	if !strings.Contains(tb.fatal, "storetest: migrating the template database: disk on fire") {
		t.Errorf("Fatalf message = %q", tb.fatal)
	}
}

func TestTemplate(t *testing.T) {
	t.Parallel()
	data, err := template()
	if err != nil {
		t.Fatal(err)
	}
	// The schema is in the file itself, not left in a write-ahead log.
	if !bytes.Contains(data, []byte("schema_migrations")) {
		t.Error("the template file has no schema")
	}
	// Each call copies the file, so tests don't share a database.
	a, b := New(t), New(t)
	if _, err := a.DB().Exec(`CREATE TABLE only_in_a (x INTEGER)`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := b.ReadDB().QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'only_in_a'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the second database sees the first's table: %d %v", n, err)
	}
}

func TestNewTemplateErrors(t *testing.T) {
	t.Parallel()
	if _, err := newTemplate(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing parent folder made a template")
	}
	parent := filepath.Join(t.TempDir(), "a#b")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := newTemplate(parent); err == nil {
		t.Error("a path the store refuses made a template")
	}
}

type closer struct{ err error }

func (c closer) Close() error { return c.err }

func TestCloseStore(t *testing.T) {
	t.Parallel()
	tb := &fakeTB{TB: t}
	closeStore(tb, closer{})
	if len(tb.errors) != 0 {
		t.Errorf("errors after a clean close = %v", tb.errors)
	}
	closeStore(tb, closer{errors.New("disk on fire")})
	if len(tb.errors) != 1 || !strings.Contains(tb.errors[0], "storetest: closing database: disk on fire") {
		t.Errorf("errors after a failed close = %v", tb.errors)
	}
}

// TestSharedTemplate: the binaries of a run make one template between
// them, and one that can't be read or written is an error.
func TestSharedTemplate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	first, err := sharedTemplate(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := sharedTemplate(dir)
	if err != nil || !bytes.Equal(first, second) {
		t.Errorf("the second template differs: %v", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Errorf("the folder has %v, %v", files, err)
	}
	if _, err := sharedTemplate(filepath.Join(dir, "missing")); err == nil {
		t.Error("made a template in a missing folder")
	}
	if own, err := sharedTemplate(""); err != nil || len(own) == 0 {
		t.Errorf("without a folder: %d bytes, %v", len(own), err)
	}
}
