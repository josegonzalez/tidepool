package recording

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// OrphanGrace is how old a recording file no row names must be before
// the sweep removes it.
const OrphanGrace = 10 * time.Minute

// sweep removes the recording files no row names (no recording's
// local_path is theirs) that are older than OrphanGrace: those a crash
// left between making a file and recording it, and local copies whose
// row let go of them but whose removal failed or never ran. It runs at
// start (Recover) and with each retention sweep. Errors are logged; they
// never stop the server.
func (s *Service) sweep(ctx context.Context) {
	cutoff := s.clk.Now().Add(-OrphanGrace)
	// The walk and the removals stay inside the recordings folder, even
	// through a symbolic link swapped in meanwhile.
	root, err := os.OpenRoot(filepath.Join(s.o.DataDir(), Dir))
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err == nil {
		defer func() { _ = root.Close() }()
		err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
			return s.sweepOne(ctx, root, cutoff, path, d, err)
		})
	}
	if err != nil {
		s.log.Error("recording: sweeping recording files no session names", slog.String("error", err.Error()))
	}
}

// sweepOne removes path, under root, when it is a recording file no row
// names that is older than cutoff.
func (s *Service) sweepOne(ctx context.Context, root *os.Root, cutoff time.Time, path string, d fs.DirEntry, err error) error {
	if err != nil {
		return err
	}
	part := strings.HasSuffix(path, ".cast"+partSuffix)
	if !d.Type().IsRegular() || (filepath.Ext(path) != ".cast" && !part) {
		return nil
	}
	info, err := d.Info()
	if err != nil || !info.ModTime().Before(cutoff) {
		return nil
	}
	if part {
		// A copy a rehydrate left half fetched (rehydrate.go), unless
		// that rehydrate is still under way.
		if live, err := s.fetching(ctx, strings.TrimSuffix(filepath.Base(path), ".cast"+partSuffix)); err != nil || live {
			return err
		}
		if err := root.Remove(path); err != nil {
			return err
		}
		s.log.Warn("recording: removed a recording copy left half fetched", slog.String("path", filepath.Join(Dir, path)))
		return nil
	}
	var n int
	if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT count(*) FROM recordings WHERE local_path = ?`,
		filepath.Join(Dir, filepath.FromSlash(path))).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if err := root.Remove(path); err != nil {
		return err
	}
	s.log.Warn("recording: removed a recording file no session names", slog.String("path", filepath.Join(Dir, path)))
	return nil
}

// fetching reports whether the recording's rehydrate is under way: its
// fetch runs here, or its job waits or runs.
func (s *Service) fetching(ctx context.Context, id string) (bool, error) {
	if e := s.rehydrates.get(id); e != nil && e.running.Load() {
		return true, nil
	}
	var n int
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT count(*) FROM jobs WHERE kind = ? AND dedupe_key = ?
		AND state IN ('pending', 'running')`, KindRehydrate, id).Scan(&n)
	return n > 0, err
}
