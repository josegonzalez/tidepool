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
// Recover removes it.
const OrphanGrace = 10 * time.Minute

// sweep removes the recording files no row names that are older than
// OrphanGrace. Errors are logged; they never stop the server.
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
	if !d.Type().IsRegular() || filepath.Ext(path) != ".cast" {
		return nil
	}
	info, err := d.Info()
	if err != nil || !info.ModTime().Before(cutoff) {
		return nil
	}
	var n int
	id := strings.TrimSuffix(d.Name(), ".cast")
	if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT count(*) FROM recordings WHERE id = ?`, id).Scan(&n); err != nil {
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
