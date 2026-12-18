package keys

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyncDirMissing(t *testing.T) {
	t.Parallel()
	if err := syncDir(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("syncDir of a missing directory succeeded")
	}
}

// TestCreateSyncFails changes syncDir, so it doesn't run in parallel.
func TestCreateSyncFails(t *testing.T) {
	old := syncDir
	t.Cleanup(func() { syncDir = old })
	syncDir = func(string) error { return errors.New("disk gone") }
	dir := t.TempDir()
	err := Dir(dir).Create("a.key", []byte("k"))
	if err == nil || !strings.Contains(err.Error(), "disk gone") {
		t.Fatalf("Create = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.key")); !os.IsNotExist(err) {
		t.Errorf("the key file was left behind: %v", err)
	}
}
