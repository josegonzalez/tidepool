// Package storetest gives tests a fresh, fully migrated database.
package storetest

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/internal/storeseam"
)

// template is a migrated database file's bytes, made once per test
// binary: copying it is much faster than applying every migration to a
// new file, most of all under the race detector.
var template = sync.OnceValues(func() ([]byte, error) { return newTemplate(os.TempDir()) })

// New opens a new database in a temporary directory of the test, with
// every migration applied, and closes it when the test ends. Each call
// gets its own file, so parallel tests don't share state. The file is a
// copy of a database migrated once per test binary, so a clock given
// with store.WithClock doesn't stamp the applied migrations. The file is
// temporary, so it opens with synchronous(OFF) (storeseam.WithoutSync):
// commits aren't synced to disk.
func New(tb testing.TB, opts ...store.Option) *store.Store {
	tb.Helper()
	return open(tb, template, opts...)
}

// open is New with the template it copies.
func open(tb testing.TB, template func() ([]byte, error), opts ...store.Option) *store.Store {
	tb.Helper()
	path := filepath.Join(tb.TempDir(), "tidepool.db")
	seed(tb, template, path)
	s, err := store.Open(context.Background(), path, append([]store.Option{withoutSync()}, opts...)...)
	if err != nil {
		tb.Fatalf("storetest: opening database: %v", err)
	}
	tb.Cleanup(func() { closeStore(tb, s) })
	return s
}

// Seed writes a database with every migration applied to path, for a
// test that opens the file itself, such as one that starts the server
// on a data directory or closes the store: store.Open then finds
// nothing to migrate. The file is a copy of the database New copies.
// The folder must exist, and a file already at path is replaced.
func Seed(tb testing.TB, path string) {
	tb.Helper()
	seed(tb, template, path)
}

// seed is Seed with the template it copies.
func seed(tb testing.TB, template func() ([]byte, error), path string) {
	tb.Helper()
	data, err := template()
	if err != nil {
		tb.Fatalf("storetest: migrating the template database: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		tb.Fatalf("storetest: copying the template database: %v", err)
	}
}

// newTemplate migrates a database in a new folder under parent and
// returns its file's bytes. Closing the store checkpoints its write-ahead
// log into the file, so the file alone holds the schema.
func newTemplate(parent string) ([]byte, error) {
	dir, err := os.MkdirTemp(parent, "storetest-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "tidepool.db")
	s, err := store.Open(context.Background(), path, withoutSync())
	if err != nil {
		return nil, err
	}
	cerr := s.Close()
	data, rerr := os.ReadFile(path) // #nosec G304 -- the file this function just made in its own temporary folder.
	return data, errors.Join(cerr, rerr)
}

// closeStore closes c, failing tb when that fails.
func closeStore(tb testing.TB, c io.Closer) {
	if err := c.Close(); err != nil {
		tb.Errorf("storetest: closing database: %v", err)
	}
}

// withoutSync is the store.Option package store hands storetest through
// storeseam, which no package outside internal/store can import.
func withoutSync() store.Option { return storeseam.WithoutSync().(store.Option) }
