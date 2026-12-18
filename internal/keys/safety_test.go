package keys_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/keys"
)

func TestDirRefusesUnsafePlaces(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d := keys.Dir(dir)
	if err := d.Create("a.key", []byte("k")); err != nil {
		t.Fatal(err)
	}
	// A symbolic link to a key is refused, even to a good one.
	if err := os.Symlink(filepath.Join(dir, "a.key"), filepath.Join(dir, "link.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Load("link.key"); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("Load(symlink) = %v", err)
	}
	// A directory others can write to is refused, for Load and Create.
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Load("a.key"); err == nil || !strings.Contains(err.Error(), "make it 0700") {
		t.Errorf("Load in a group-writable directory = %v", err)
	}
	if err := d.Create("b.key", []byte("k")); err == nil || !strings.Contains(err.Error(), "make it 0700") {
		t.Errorf("Create in a group-writable directory = %v", err)
	}
	// A keys "directory" that is a file.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := keys.CheckDir(file); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("CheckDir(file) = %v", err)
	}
	if _, err := keys.ReadFile(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadFile(missing) = %v", err)
	}
}
