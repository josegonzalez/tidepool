// Package storetest gives tests a fresh, fully migrated database.
package storetest

import (
	"context"
	"io"
	"path/filepath"
	"testing"

	"github.com/josegonzalez/tidepool/internal/store"
)

// New opens a new database in a temporary directory of the test, with
// every migration applied, and closes it when the test ends. Each call
// gets its own file, so parallel tests don't share state.
func New(tb testing.TB, opts ...store.Option) *store.Store {
	tb.Helper()
	s, err := store.Open(context.Background(), filepath.Join(tb.TempDir(), "tidepool.db"), opts...)
	if err != nil {
		tb.Fatalf("storetest: opening database: %v", err)
	}
	tb.Cleanup(func() { closeStore(tb, s) })
	return s
}

// closeStore closes c, failing tb when that fails.
func closeStore(tb testing.TB, c io.Closer) {
	if err := c.Close(); err != nil {
		tb.Errorf("storetest: closing database: %v", err)
	}
}
