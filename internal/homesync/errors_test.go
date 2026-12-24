package homesync_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homesync"
)

// pushed pushes a home of a file and a directory, returning the store.
func pushed(t *testing.T) *store {
	t.Helper()
	s := newStore(t)
	src := t.TempDir()
	write(t, src, "dir/a.txt", "alpha", 0o644)
	if err := os.Symlink("dir/a.txt", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRestoreErrors(t *testing.T) {
	t.Parallel()
	s := pushed(t)
	// A failing GET of the manifest.
	s.fake.Fail = func(r *http.Request) int {
		if strings.HasSuffix(r.URL.Path, homesync.ManifestKey) {
			return http.StatusInternalServerError
		}
		return 0
	}
	if _, err := run(t, s, homesync.OpRestore, t.TempDir(), nil, 0); err == nil {
		t.Error("a failing manifest restored")
	}
	// A missing blob.
	s.fake.Fail = func(r *http.Request) int {
		if strings.Contains(r.URL.Path, "/blobs/") {
			return http.StatusNotFound
		}
		return 0
	}
	if _, err := run(t, s, homesync.OpRestore, t.TempDir(), nil, 0); err == nil || !strings.Contains(err.Error(), "dir/a.txt") {
		t.Errorf("missing blob = %v", err)
	}
	s.fake.Fail = nil
	// A home that is a file can't be made.
	f := filepath.Join(t.TempDir(), "file")
	write(t, filepath.Dir(f), "file", "x", 0o644)
	if _, err := run(t, s, homesync.OpRestore, f, nil, 0); err == nil {
		t.Error("a file restored as a home")
	}
	// A directory in the way of a file's parent can't be replaced when
	// it can't be written.
	home := t.TempDir()
	write(t, home, "dir", "a file where the directory goes", 0o644)
	if err := os.Chmod(home, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0o700) })
	if _, err := run(t, s, homesync.OpRestore, home, nil, 0); err == nil {
		t.Error("a read-only home restored")
	}
	// A state file that can't be read is ignored.
	ok := t.TempDir()
	write(t, ok, homesync.StateFile, "not json", 0o600)
	if res, err := run(t, s, homesync.OpRestore, ok, nil, 0); err != nil || res.Files != 1 {
		t.Errorf("restore = %+v, %v", res, err)
	}
	if read(t, ok, "dir/a.txt") != "alpha" {
		t.Error("not restored")
	}
	// The broker's error stops a fetch.
	calls := 0
	s.before = func(ops []homesync.Op) error {
		calls++
		if calls > 1 {
			return errors.New("no more URLs")
		}
		return nil
	}
	if _, err := run(t, s, homesync.OpRestore, t.TempDir(), nil, 0); err == nil || !strings.Contains(err.Error(), "no more URLs") {
		t.Errorf("broker = %v", err)
	}
}

func TestRestoreNewReadOnly(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	home := t.TempDir()
	if err := os.Chmod(home, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0o700) })
	// A new home whose state can't be saved fails.
	if _, err := run(t, s, homesync.OpRestore, home, nil, 0); err == nil || !strings.Contains(err.Error(), "sync state") {
		t.Errorf("restore = %v", err)
	}
}

func TestPushErrors(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	src := t.TempDir()
	write(t, src, "ok.txt", "fine", 0o644)
	write(t, src, "locked/secret", "x", 0o644)
	if err := os.Chmod(filepath.Join(src, "locked"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(src, "locked"), 0o700) })
	// A directory that can't be read is left out with a warning.
	res, err := run(t, s, homesync.OpPush, src, nil, 0)
	if err != nil || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "locked") {
		t.Fatalf("push = %+v, %v", res, err)
	}
	_ = os.Chmod(filepath.Join(src, "locked"), 0o700)
	// A failing listing of the blobs stops the push.
	s.fake.Fail = func(r *http.Request) int {
		if r.URL.Query().Has("list-type") {
			return http.StatusInternalServerError
		}
		return 0
	}
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err == nil {
		t.Error("a failing listing pushed")
	}
	// A failing manifest PUT stops it too.
	write(t, src, "new.txt", "new", 0o644)
	s.fake.Fail = func(r *http.Request) int {
		if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, homesync.ManifestKey) {
			return http.StatusInternalServerError
		}
		return 0
	}
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err == nil {
		t.Error("a failing manifest PUT pushed")
	}
	// A failing GC delete is only a missed cleanup.
	s.fake.Fail = func(r *http.Request) int {
		if r.Method == http.MethodDelete {
			return http.StatusInternalServerError
		}
		return 0
	}
	_ = os.Remove(filepath.Join(src, "new.txt"))
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err != nil {
		t.Errorf("push with a failing delete = %v", err)
	}
	// The home's state can't be saved in a read-only home.
	s.fake.Fail = nil
	if err := os.Chmod(src, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(src, 0o700) })
	write(t, filepath.Join(src, "locked"), "more", "y", 0o644)
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err == nil || !strings.Contains(err.Error(), "sync state") {
		t.Errorf("read-only push = %v", err)
	}
}

func TestWorkerErrors(t *testing.T) {
	t.Parallel()
	// A job that isn't JSON.
	var out strings.Builder
	if code := homesync.Serve(context.Background(), strings.NewReader("nope\n"), &out, nil); code != 1 || !strings.Contains(out.String(), "reading the job") {
		t.Errorf("code = %d, out = %s", code, out.String())
	}
	// A worker that answers nonsense.
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte("not json\n"))
		_ = pw.Close()
	}()
	if _, err := homesync.Drive(context.Background(), homesync.Job{Op: homesync.OpPush}, io.Discard, pr, nil); err == nil {
		t.Error("a nonsense worker succeeded")
	}
	// A worker that ends without a result.
	pr2, pw2 := io.Pipe()
	_ = pw2.Close()
	if _, err := homesync.Drive(context.Background(), homesync.Job{Op: homesync.OpPush}, io.Discard, pr2, nil); err == nil {
		t.Error("a silent worker succeeded")
	}
}
