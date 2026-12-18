package tofu

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

func TestLockFile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := storetest.New(t)
	now := time.Unix(0, 0)
	write := func(dir, name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Nothing kept: nothing placed, and init's lock file is kept.
	dir := t.TempDir()
	write(dir, "main.tf", "")
	l, err := placeLock(ctx, st, "p", dir, "")
	if err != nil || l.shipped || l.kept != nil {
		t.Fatalf("placeLock = %+v, %v", l, err)
	}
	if err := l.keep(ctx, st, now); err != nil {
		t.Fatal(err)
	}
	if k, _ := loadLock(ctx, st, lockKey("p", "")); k != nil {
		t.Errorf("kept without a lock file: %+v", k)
	}
	write(dir, LockFile, "lock-1")
	if err := l.keep(ctx, st, now); err != nil {
		t.Fatal(err)
	}

	// The same module gets it; the backend file doesn't change it.
	dir2 := t.TempDir()
	write(dir2, "main.tf", "")
	write(dir2, BackendFile, "x")
	l2, err := placeLock(ctx, st, "p", dir2, "")
	if err != nil || l2.kept == nil {
		t.Fatalf("placeLock = %+v, %v", l2, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir2, LockFile)); err != nil || string(b) != "lock-1" {
		t.Errorf("placed = %q, %v", b, err)
	}
	// An unchanged lock file isn't written again; another provider has none.
	if err := l2.keep(ctx, st, now); err != nil {
		t.Fatal(err)
	}
	if k, _ := loadLock(ctx, st, lockKey("q", "")); k != nil {
		t.Errorf("q = %+v", k)
	}

	// A changed module doesn't.
	dir3 := t.TempDir()
	write(dir3, "main.tf", "# changed")
	if l3, err := placeLock(ctx, st, "p", dir3, ""); err != nil || l3.kept != nil {
		t.Errorf("changed: %+v, %v", l3, err)
	}

	// A module that ships one keeps its own, and nothing is kept.
	dir4 := t.TempDir()
	write(dir4, LockFile, "shipped")
	l4, err := placeLock(ctx, st, "s", dir4, "")
	if err != nil || !l4.shipped {
		t.Fatalf("shipped: %+v, %v", l4, err)
	}
	if err := l4.keep(ctx, st, now); err != nil {
		t.Fatal(err)
	}
	if k, _ := loadLock(ctx, st, lockKey("s", "")); k != nil {
		t.Errorf("kept a shipped lock file: %+v", k)
	}

	// One that can't be read is made again.
	if _, err := st.DB().Exec(`UPDATE provider_state SET state = 'nope' WHERE kind = ?`, StateKindLock); err != nil {
		t.Fatal(err)
	}
	if k, err := loadLock(ctx, st, lockKey("p", "")); k != nil || err != nil {
		t.Errorf("unreadable = %+v, %v", k, err)
	}
	// It is keyed by the provider's state prefix, so deleting the
	// provider's state takes it.
	var n int
	if err := st.DB().QueryRow(`SELECT count(*) FROM provider_state WHERE resource_key = ? AND kind = ?`,
		providers.StatePrefix("p"), StateKindLock).Scan(&n); err != nil || n != 1 {
		t.Errorf("rows = %d, %v", n, err)
	}
}

func TestLockFileErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := storetest.New(t)
	if _, err := placeLock(ctx, st, "p", filepath.Join(t.TempDir(), "missing"), ""); err == nil {
		t.Error("missing module: no error")
	}
	dir := t.TempDir()
	// A lock file that is a folder can't be read or written.
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "x.tf"), nil, 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := placeLock(ctx, st, "p", dir, ""); err == nil && os.Geteuid() != 0 {
		t.Error("unreadable module: no error")
	}
	l := &lockFile{dir: dir}
	if err := os.Mkdir(filepath.Join(dir, LockFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := l.keep(ctx, st, time.Unix(0, 0)); err == nil {
		t.Error("lock folder: no error")
	}
	closed := storetest.New(t)
	_ = closed.Close()
	if _, err := loadLock(ctx, closed, "p"); err == nil {
		t.Error("loadLock: no error")
	}
	if err := saveLock(ctx, closed, "p", keptLock{}, time.Unix(0, 0)); err == nil {
		t.Error("saveLock: no error")
	}
	// A kept lock file that can't be placed.
	dir2 := t.TempDir()
	if err := saveLock(ctx, st, lockKey("p", ""), keptLock{Module: mustFingerprint(t, dir2), Lock: "x"}, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir2, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir2, 0o700) })
	if _, err := placeLock(ctx, st, "p", dir2, ""); err == nil && os.Geteuid() != 0 {
		t.Error("read-only module copy: no error")
	}
	if _, err := placeLock(ctx, closed, "p", t.TempDir(), ""); err == nil {
		t.Error("closed store: no error")
	}
}

func mustFingerprint(t *testing.T, dir string) string {
	t.Helper()
	fp, err := moduleFingerprint(dir)
	if err != nil {
		t.Fatal(err)
	}
	return fp
}
