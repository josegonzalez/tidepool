package keys_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/josegonzalez/tidepool/internal/keys"
)

func TestDirRemove(t *testing.T) {
	t.Parallel()
	d := keys.DirIn(t.TempDir())
	if err := d.Create("a.key", []byte("k")); err != nil {
		t.Fatal(err)
	}
	if err := d.Remove("a.key"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Load("a.key"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Load after Remove = %v", err)
	}
	// A key already gone is no error.
	if err := d.Remove("a.key"); err != nil {
		t.Errorf("Remove of a missing key = %v", err)
	}
	if err := d.Remove("../a.key"); err == nil {
		t.Error("Remove took a path")
	}
	if err := keys.Dir(filepath.Join(t.TempDir(), "missing")).Remove("a.key"); err == nil {
		t.Error("Remove in a missing directory succeeded")
	}
	// A key that can't be removed, as a non-empty directory of that
	// name, is an error.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "b.key", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := keys.Dir(dir).Remove("b.key"); err == nil {
		t.Error("Remove of a non-empty directory succeeded")
	}
}
