package homesync_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homesync"
)

func TestPushEdges(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	s.fake.PageSize = 1
	src := t.TempDir()
	write(t, src, "empty", "", 0o644)
	write(t, src, "a", "alpha", 0o644)
	write(t, src, "b", "beta", 0o644)
	write(t, src, "unreadable", "secret", 0o000)
	if err := syscall.Mkfifo(filepath.Join(src, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := run(t, s, homesync.OpPush, src, nil, 0)
	if err != nil || res.Files != 3 || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "unreadable") {
		t.Fatalf("push = %+v, %v", res, err)
	}
	// Listing the blobs pages through them, and an empty file restores.
	write(t, src, "c", "gamma", 0o644)
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if res, err := run(t, s, homesync.OpRestore, dst, []string{"b"}, 0); err != nil || res.Files != 3 {
		t.Fatalf("restore = %+v, %v", res, err)
	}
	if read(t, dst, "empty") != "" || exists(dst, "b") {
		t.Error("the restore didn't honour the excludes")
	}
}

func TestPushFilesThatChange(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	src := t.TempDir()
	write(t, src, "gone", "will go", 0o644)
	write(t, src, "shrinks", "a long file", 0o644)
	write(t, src, "stays", "as it is", 0o644)
	// The files change between hashing and sending.
	s.before = func(ops []homesync.Op) error {
		for _, op := range ops {
			if op.Op == "PUT" && strings.HasPrefix(op.Key, homesync.BlobsPrefix) {
				_ = os.Remove(filepath.Join(src, "gone"))
				_ = os.WriteFile(filepath.Join(src, "shrinks"), []byte("a"), 0o644)
			}
		}
		return nil
	}
	// Only the file that didn't change is pushed.
	res, err := run(t, s, homesync.OpPush, src, nil, 0)
	if err != nil || res.Files != 1 || res.Transferred != 1 || len(res.Warnings) != 2 {
		t.Fatalf("push = %+v, %v", res, err)
	}
}

func TestPushBrokerFailures(t *testing.T) {
	t.Parallel()
	src := t.TempDir()
	write(t, src, "a", "alpha", 0o644)
	write(t, src, "b", "beta", 0o644)
	for name, fail := range map[string]func(ops []homesync.Op) error{
		"manifest PUT": func(ops []homesync.Op) error {
			if ops[0].Op == "PUT" && ops[0].Key == homesync.ManifestKey {
				return errors.New("refused")
			}
			return nil
		},
		"blob PUT": func(ops []homesync.Op) error {
			if ops[0].Op == "PUT" && ops[0].Key != homesync.ManifestKey {
				return errors.New("refused")
			}
			return nil
		},
	} {
		s := newStore(t)
		s.before = fail
		if _, err := run(t, s, homesync.OpPush, src, nil, 0); err == nil {
			t.Errorf("%s: pushed", name)
		}
	}
	// A broker that answers too few URLs for a batch.
	s := newStore(t)
	short := homesync.BrokerFunc(func(ctx context.Context, ops []homesync.Op) ([]homesync.Signed, error) {
		out, err := s.Presign(ctx, ops)
		if len(out) > 1 {
			out = out[1:]
		}
		return out, err
	})
	e := s.engine(homesync.Job{Op: homesync.OpPush, Root: src}, short)
	if _, err := e.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "wrong number") {
		t.Errorf("short broker = %v", err)
	}
	// A URL that isn't one.
	bad := &homesync.Engine{Job: homesync.Job{Op: homesync.OpRestore, Root: t.TempDir()},
		Broker: homesync.BrokerFunc(func(context.Context, []homesync.Op) ([]homesync.Signed, error) {
			return []homesync.Signed{{Method: "GET", URL: "http://[::1"}}, nil
		})}
	if _, err := bad.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "isn't valid") {
		t.Errorf("bad URL = %v", err)
	}
	// Deletes the broker refuses are left for the next push.
	s2 := newStore(t)
	if _, err := run(t, s2, homesync.OpPush, src, nil, 0); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(src, "b"))
	if _, err := run(t, s2, homesync.OpPush, src, nil, 0); err != nil {
		t.Fatal(err)
	}
	s2.before = func(ops []homesync.Op) error {
		if ops[0].Op == "DELETE" {
			return errors.New("refused")
		}
		return nil
	}
	write(t, src, "c", "gamma", 0o644)
	if _, err := run(t, s2, homesync.OpPush, src, nil, 0); err != nil {
		t.Errorf("push with refused deletes = %v", err)
	}
}

func TestRestoreFilesystemErrors(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	src := t.TempDir()
	write(t, src, "ro/file", "inside", 0o644)
	if err := os.Chmod(filepath.Join(src, "ro"), 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(src, "ro"), 0o755) })
	if err := os.Symlink("ro/file", filepath.Join(src, "zlink")); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err != nil {
		t.Fatal(err)
	}
	// A read-only directory takes its file, and gets its mode last.
	dst := t.TempDir()
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dst, "ro"), 0o755) })
	if _, err := run(t, s, homesync.OpRestore, dst, []string{"zlink"}, 0); err != nil {
		t.Fatalf("read-only directory = %v", err)
	}
	if fi, err := os.Stat(filepath.Join(dst, "ro")); err != nil || fi.Mode().Perm() != 0o555 || read(t, dst, "ro/file") != "inside" {
		t.Errorf("ro = %v, %v", fi, err)
	}
	// A restore that drops a read-only directory removes what was in it.
	_ = os.Chmod(filepath.Join(src, "ro"), 0o755)
	_ = os.RemoveAll(filepath.Join(src, "ro"))
	_ = os.Remove(filepath.Join(src, "zlink"))
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err != nil {
		t.Fatal(err)
	}
	if res, err := run(t, s, homesync.OpRestore, dst, nil, 0); err != nil || res.Deleted != 2 || exists(dst, "ro") {
		t.Errorf("dropping a read-only directory = %+v, %v", res, err)
	}
	write(t, src, "ro/file", "inside", 0o644)
	if err := os.Symlink("ro/file", filepath.Join(src, "zlink")); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err != nil {
		t.Fatal(err)
	}
	// A read-only home can't take its link.
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "ro"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0o700); _ = os.Chmod(filepath.Join(home, "ro"), 0o755) })
	if _, err := run(t, s, homesync.OpRestore, home, nil, 0); err == nil || !strings.Contains(err.Error(), "zlink") {
		t.Errorf("read-only home = %v", err)
	}
	// A state file that is a directory can't be replaced.
	odd := t.TempDir()
	write(t, odd, homesync.StateFile+"/inside", "x", 0o644)
	if _, err := run(t, s, homesync.OpRestore, odd, []string{"ro/"}, 0); err == nil || !strings.Contains(err.Error(), "sync state") {
		t.Errorf("state directory = %v", err)
	}
}
