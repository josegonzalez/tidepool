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

func spec(gen func() ([]byte, error)) keys.Spec {
	return keys.Spec{Name: "test.key", Label: "test key", Missing: "things were issued with it", Generate: gen}
}

func fixed(b string) func() ([]byte, error) { return func() ([]byte, error) { return []byte(b), nil } }

func TestEnsureCreatesOnceWithMode0600(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	d := keys.DirIn(data)
	got, created, err := keys.Ensure(d, spec(fixed("one")), false)
	if err != nil || !created || string(got) != "one" {
		t.Fatalf("Ensure = %q, %v, %v", got, created, err)
	}
	fi, err := os.Stat(filepath.Join(data, "keys", "test.key"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode().Perm())
	}
	di, err := os.Stat(filepath.Join(data, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v", di.Mode().Perm())
	}
	// A second call reads the key, even when it is "in use".
	got, created, err = keys.Ensure(d, spec(fixed("two")), true)
	if err != nil || created || string(got) != "one" {
		t.Fatalf("second Ensure = %q, %v, %v", got, created, err)
	}
}

func TestEnsureRefusesMissingKeyInUse(t *testing.T) {
	t.Parallel()
	d := keys.DirIn(t.TempDir())
	_, _, err := keys.Ensure(d, spec(fixed("x")), true)
	if err == nil || !strings.Contains(err.Error(), "test.key is missing, and things were issued with it") {
		t.Fatalf("Ensure = %v", err)
	}
}

func TestEnsureRefusesOpenModes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "test.key")
	if err := os.WriteFile(path, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	_, _, err := keys.Ensure(keys.Dir(dir), spec(fixed("x")), false)
	if err == nil || !strings.Contains(err.Error(), "make it 0600") {
		t.Fatalf("Ensure = %v", err)
	}
}

func TestEnsureGenerateFails(t *testing.T) {
	t.Parallel()
	_, _, err := keys.Ensure(keys.DirIn(t.TempDir()), spec(func() ([]byte, error) { return nil, errors.New("no entropy") }), false)
	if err == nil || !strings.Contains(err.Error(), "making the test key: no entropy") {
		t.Fatalf("Ensure = %v", err)
	}
}

func TestDirLoadErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d := keys.Dir(dir)
	if _, err := d.Load("missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Load(missing) = %v", err)
	}
	for _, name := range []string{"", ".", "..", "a/b", `a\b`} {
		if _, err := d.Load(name); err == nil {
			t.Errorf("Load(%q) succeeded", name)
		}
		if err := d.Create(name, nil); err == nil {
			t.Errorf("Create(%q) succeeded", name)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Load("sub"); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("Load(dir) = %v", err)
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, make([]byte, 1<<20+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Load("big"); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Errorf("Load(big) = %v", err)
	}
	// Ensure reports a read error that isn't "missing".
	if _, _, err := keys.Ensure(d, keys.Spec{Name: "sub", Label: "sub key", Generate: fixed("x")}, false); err == nil ||
		!strings.Contains(err.Error(), "reading the sub key") {
		t.Errorf("Ensure(dir) = %v", err)
	}
}

func TestDirCreateErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d := keys.Dir(dir)
	if err := d.Create("a.key", []byte("1")); err != nil {
		t.Fatal(err)
	}
	if err := d.Create("a.key", []byte("2")); !errors.Is(err, fs.ErrExist) {
		t.Errorf("Create twice = %v", err)
	}
	// A directory that can't be made.
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := keys.Dir(filepath.Join(file, "keys")).Create("a.key", nil); err == nil {
		t.Error("Create under a file succeeded")
	}
	_, _, err := keys.Ensure(keys.Dir(filepath.Join(file, "keys")), spec(fixed("x")), false)
	if err == nil || !strings.Contains(err.Error(), "test key") {
		t.Errorf("Ensure under a file = %v", err)
	}
}

// racing is a Source whose first Create finds the key already made by
// another process.
type racing struct {
	keys.Dir
	made bool
}

func (r *racing) Create(name string, data []byte) error {
	if !r.made {
		r.made = true
		if err := r.Dir.Create(name, []byte("theirs")); err != nil {
			return err
		}
	}
	return r.Dir.Create(name, data)
}

func TestEnsureLosesARace(t *testing.T) {
	t.Parallel()
	r := &racing{Dir: keys.Dir(t.TempDir())}
	got, created, err := keys.Ensure(r, spec(fixed("mine")), false)
	if err != nil || created || string(got) != "theirs" {
		t.Fatalf("Ensure = %q, %v, %v", got, created, err)
	}
}

// vanishing is a Source whose key is gone again after Create reports it
// exists.
type vanishing struct{ keys.Dir }

func (vanishing) Create(string, []byte) error { return fs.ErrExist }

func TestEnsureRaceThenMissing(t *testing.T) {
	t.Parallel()
	_, _, err := keys.Ensure(vanishing{keys.Dir(t.TempDir())}, spec(fixed("x")), false)
	if err == nil || !strings.Contains(err.Error(), "reading the test key") {
		t.Fatalf("Ensure = %v", err)
	}
}
