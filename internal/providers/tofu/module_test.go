package tofu

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

func TestCopyModule(t *testing.T) {
	t.Parallel()
	src := t.TempDir()
	for _, p := range []string{"main.tf", "sub/x.tf", "sub/plugin", ".terraform/providers/big", "terraform.tfstate", "terraform.tfstate.backup", ".terraform.lock.hcl", ".git/HEAD"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(src, p)), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(src, p), p)
	}
	if err := os.Chmod(filepath.Join(src, "sub/plugin"), 0o755); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "copy")
	if err := copyModule(src, dst, true); err != nil {
		t.Fatal(err)
	}
	// A program stays runnable, by its owner only.
	for p, want := range map[string]os.FileMode{"sub/plugin": 0o700, "main.tf": 0o600} {
		if fi, err := os.Stat(filepath.Join(dst, p)); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: mode = %v, %v; want %v", p, fi.Mode(), err, want)
		}
	}
	var got []string
	_ = filepath.WalkDir(dst, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(dst, p)
			got = append(got, rel)
		}
		return nil
	})
	slices.Sort(got)
	if want := []string{".terraform.lock.hcl", "main.tf", "sub/plugin", "sub/x.tf"}; !slices.Equal(got, want) {
		t.Errorf("copied %v, want %v", got, want)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "sub/x.tf")); string(b) != "sub/x.tf" {
		t.Errorf("content = %q", b)
	}
	if err := addBackend(dst); err != nil {
		t.Fatal(err)
	}
	if err := addBackend(dst); err == nil || !strings.Contains(err.Error(), BackendFile) {
		t.Errorf("added twice: %v", err)
	}
	if err := addBackend(filepath.Join(dst, "missing")); err == nil {
		t.Error("added to a missing folder")
	}
}

func TestCopyModuleRefusals(t *testing.T) {
	t.Parallel()
	refuse := func(name string, src, want string) {
		t.Helper()
		err := copyModule(src, filepath.Join(t.TempDir(), "copy"), true)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", name, err, want)
		}
	}
	fifo := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(fifo, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	refuse("fifo", fifo, "neither a file nor a folder")

	many := t.TempDir()
	for i := range providers.MaxModuleEntries {
		writeFile(t, filepath.Join(many, strconv.Itoa(i)), "")
	}
	refuse("too many", many, "files")

	big := t.TempDir()
	f, err := os.Create(filepath.Join(big, "big"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(providers.MaxModuleBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	refuse("too big", big, "MiB")

	refuse("missing", filepath.Join(t.TempDir(), "missing"), "no such file")

	unreadable := t.TempDir()
	writeFile(t, filepath.Join(unreadable, "x.tf"), "")
	if err := os.Chmod(filepath.Join(unreadable, "x.tf"), 0); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		refuse("unreadable", unreadable, "permission denied")
	}
}

// A declared module may be mounted from a ConfigMap or a Secret: the
// folder and its files are links, which are followed; a database
// provider's module can't hold one.
func TestCopyModuleLinks(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	data := filepath.Join(base, "..2026_12_17")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(data, "main.tf"), "main")
	if err := os.Symlink(data, filepath.Join(base, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..data", "main.tf"), filepath.Join(base, "main.tf")); err != nil {
		t.Fatal(err)
	}
	mounted := filepath.Join(t.TempDir(), "mounted")
	if err := os.Symlink(base, mounted); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "copy")
	if err := copyModule(mounted, dst, false); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "main.tf")); err != nil || string(b) != "main" {
		t.Errorf("main.tf = %q, %v", b, err)
	}
	if fi, err := os.Lstat(filepath.Join(dst, "main.tf")); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the copy holds a link: %v", err)
	}
	if err := copyModule(base, filepath.Join(t.TempDir(), "copy"), true); err == nil || !strings.Contains(err.Error(), "can't have links") {
		t.Errorf("strict: %v", err)
	}

	// A broken link, a loop of links and a missing folder fail.
	broken := t.TempDir()
	if err := os.Symlink(filepath.Join(broken, "gone"), filepath.Join(broken, "x.tf")); err != nil {
		t.Fatal(err)
	}
	if err := copyModule(broken, filepath.Join(t.TempDir(), "copy"), false); err == nil || !strings.Contains(err.Error(), "can't be followed") {
		t.Errorf("broken: %v", err)
	}
	loop := t.TempDir()
	if err := os.Symlink(".", filepath.Join(loop, "self")); err != nil {
		t.Fatal(err)
	}
	if err := copyModule(loop, filepath.Join(t.TempDir(), "copy"), false); err == nil {
		t.Errorf("loop: %v", err)
	}
	if err := copyModule(filepath.Join(t.TempDir(), "missing"), filepath.Join(t.TempDir(), "copy"), false); err == nil {
		t.Error("a missing folder was copied")
	}
}
