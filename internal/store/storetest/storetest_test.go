package storetest

import (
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

func TestNewOpenFails(t *testing.T) {
	t.Parallel()
	tb := &fakeTB{TB: t, dir: filepath.Join(t.TempDir(), "missing")}
	run(tb, func(tb testing.TB) { New(tb) })
	if !strings.Contains(tb.fatal, "storetest: opening database") {
		t.Errorf("Fatalf message = %q", tb.fatal)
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
