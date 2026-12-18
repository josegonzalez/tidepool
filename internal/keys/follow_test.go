package keys_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/josegonzalez/tidepool/internal/keys"
)

// TestReadFileFollow follows a chain of symbolic links, as a mounted
// secret has, to a key file it then checks.
func TestReadFileFollow(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "data", "key")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("data", "key"), filepath.Join(dir, "step")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("step", filepath.Join(dir, "key")); err != nil {
		t.Fatal(err)
	}
	b, err := keys.ReadFileFollow(filepath.Join(dir, "key"))
	if err != nil || string(b) != "k" {
		t.Errorf("ReadFileFollow = %q, %v", b, err)
	}
	if _, err := keys.ReadFile(filepath.Join(dir, "key")); err == nil {
		t.Error("ReadFile followed a symbolic link")
	}
	if _, err := keys.ReadFileFollow(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadFileFollow(missing) = %v", err)
	}
}
