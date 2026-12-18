package keys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestOtherOwner changes euid, so it doesn't run in parallel.
func TestOtherOwner(t *testing.T) {
	dir := t.TempDir()
	if err := Dir(dir).Create("a.key", []byte("k")); err != nil {
		t.Fatal(err)
	}
	old := euid
	t.Cleanup(func() { euid = old })
	euid = func() int { return old() + 1 }
	if err := CheckDir(dir); err == nil || !strings.Contains(err.Error(), "owned by user") {
		t.Errorf("CheckDir of another user's directory = %v", err)
	}
	if _, err := ReadFile(filepath.Join(dir, "a.key")); err == nil || !strings.Contains(err.Error(), "owned by user") {
		t.Errorf("ReadFile of another user's file = %v", err)
	}
}

type noSys struct{ os.FileInfo }

func (noSys) Sys() any { return nil }

func TestOwnerUnknown(t *testing.T) {
	t.Parallel()
	fi, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := owner(noSys{fi}); ok {
		t.Error("owner reported a user without Stat_t")
	}
}
