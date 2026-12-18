package providers_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// TestLoadKeyChecksItsDirectory refuses a key in a directory others can
// write to, or a symbolic link, unless the operator placed it outside
// <data_dir>/keys.
func TestLoadKeyChecksItsDirectory(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "keys")
	path := filepath.Join(dir, providers.EnvKeyFile)
	if _, err := providers.LoadEnvKey(path, false); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := providers.LoadEnvKey(path, false); err == nil || !strings.Contains(err.Error(), "make it 0700") {
		t.Errorf("LoadEnvKey in a group-writable directory = %v", err)
	}
	shared := providers.KeyFile{Path: path, Name: "state key", SharedDir: true}
	if _, err := providers.LoadKey(shared, false, false); err != nil {
		t.Errorf("LoadKey of a file outside the keys directory = %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	inKeys := providers.KeyFile{Path: link, Name: "env key"}
	if _, err := providers.LoadKey(inKeys, false, false); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("LoadKey of a symbolic link in the keys directory = %v", err)
	}
	shared.Path = link
	if _, err := providers.LoadKey(shared, false, false); err != nil {
		t.Errorf("LoadKey of an operator's symbolic link = %v", err)
	}
	// The file a link leads to is still checked.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := providers.LoadKey(shared, false, false); err == nil || !strings.Contains(err.Error(), "make it 0600") {
		t.Errorf("LoadKey of a link to an open file = %v", err)
	}
	shared.Path = filepath.Join(dir, "missing.key")
	if key, err := providers.LoadKey(shared, false, false); key != nil || err != nil {
		t.Errorf("LoadKey of a missing operator file = %v, %v", key, err)
	}
}
