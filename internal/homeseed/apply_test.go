package homeseed

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func openHome(t *testing.T) (string, *os.Root) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return dir, root
}

func seed(t *testing.T, build func(s *Stream)) []byte {
	t.Helper()
	var buf bytes.Buffer
	s := NewStream(&buf)
	build(s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestApplyWritesAndOverwrites(t *testing.T) {
	t.Parallel()
	dir, root := openHome(t)
	if err := os.WriteFile(filepath.Join(dir, ".bashrc"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	data := seed(t, func(s *Stream) {
		_ = s.File(".bashrc", 0o600, []byte("new"))
		_ = s.File(".config/git/config", 0o4755, []byte("[user]"))
		_ = s.File(".config/git/config", 0o644, []byte("[user2]"))
		_ = s.add("bin", true, 0o500, 0, nil)
	})
	res, err := Apply(root, bytes.NewReader(data), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(dir, ".bashrc")); got != "new" {
		t.Errorf(".bashrc = %q", got)
	}
	if got := readFile(t, filepath.Join(dir, ".config/git/config")); got != "[user2]" {
		t.Errorf("config = %q, want the later entry", got)
	}
	fi, _ := os.Stat(filepath.Join(dir, ".bashrc"))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf(".bashrc mode = %o", fi.Mode())
	}
	fi, _ = os.Stat(filepath.Join(dir, "bin"))
	if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Errorf("bin = %v, want a directory the owner can fill", fi.Mode())
	}
	if res.WrittenCount != 3 || res.OverwrittenCount != 1 || !slices.Equal(res.Overwritten, []string{".bashrc"}) {
		t.Errorf("result = %+v", res)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, ".config/git"))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tmpPrefix) {
			t.Errorf("a temporary file was left: %s", e.Name())
		}
	}
}

func TestApplyStripsSetuid(t *testing.T) {
	t.Parallel()
	dir, root := openHome(t)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "suid", Typeflag: tar.TypeReg, Mode: 0o6755, Size: 1})
	_, _ = tw.Write([]byte("x"))
	_ = tw.WriteHeader(&tar.Header{Name: "dev", Typeflag: tar.TypeChar})
	_ = tw.WriteHeader(&tar.Header{Name: "../out", Typeflag: tar.TypeReg})
	_ = tw.Close()
	res, err := Apply(root, &buf, Options{})
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(dir, "suid"))
	if err != nil || fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || fi.Mode().Perm() != 0o755 {
		t.Errorf("suid = %v, %v", fi, err)
	}
	if res.SkippedCount != 2 {
		t.Errorf("skipped = %+v", res.Skipped)
	}
}

func TestApplyNeverFollowsLinks(t *testing.T) {
	t.Parallel()
	dir, root := openHome(t)
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustLink := func(target, name string) {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	mustLink(victim, "file-link")
	mustLink(outside, "dir-link")
	if err := os.MkdirAll(filepath.Join(dir, "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustLink("inner", "rel-link")
	if err := os.Mkdir(filepath.Join(dir, "adir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "afile"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// A hard link to a file outside, where the filesystem allows it, is
	// replaced rather than written through.
	hard := os.Link(victim, filepath.Join(dir, "hard")) == nil
	data := seed(t, func(s *Stream) {
		_ = s.File("file-link", 0o644, []byte("x"))
		_ = s.File("dir-link/victim", 0o644, []byte("x"))
		_ = s.File("rel-link/x", 0o644, []byte("x"))
		_ = s.File("adir", 0o644, []byte("x"))
		_ = s.File("afile/x", 0o644, []byte("x"))
		_ = s.add("dir-link/sub", true, 0o755, 0, nil)
		_ = s.File("hard", 0o644, []byte("new"))
	})
	res, err := Apply(root, bytes.NewReader(data), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, victim); got != "keep" {
		t.Fatalf("the file outside the home changed: %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "inner/x")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a link inside the home was followed")
	}
	if res.SkippedCount != 6 {
		t.Errorf("skipped = %+v", res.Skipped)
	}
	if hard {
		if got := readFile(t, filepath.Join(dir, "hard")); got != "new" {
			t.Errorf("hard = %q", got)
		}
	}
}

func TestApplyDryRun(t *testing.T) {
	t.Parallel()
	dir, root := openHome(t)
	_ = os.WriteFile(filepath.Join(dir, "exists"), []byte("old"), 0o644)
	data := seed(t, func(s *Stream) {
		_ = s.File("exists", 0o644, []byte("x"))
		_ = s.File("exists", 0o644, []byte("y"))
		_ = s.File("new/dir/file", 0o644, []byte("x"))
		_ = s.File("new/dir/file/under", 0o644, []byte("x"))
		_ = s.add("made", true, 0o755, 0, nil)
		_ = s.File("made/f", 0o644, []byte("x"))
	})
	res, err := Apply(root, bytes.NewReader(data), Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.OverwrittenCount != 1 || res.WrittenCount != 4 || res.SkippedCount != 1 {
		t.Errorf("result = %+v", res)
	}
	if got := readFile(t, filepath.Join(dir, "exists")); got != "old" {
		t.Errorf("a dry run wrote: %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "new")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a dry run made a directory")
	}
}

func TestApplyBadStream(t *testing.T) {
	t.Parallel()
	_, root := openHome(t)
	if _, err := Apply(root, strings.NewReader(strings.Repeat("x", 1024)), Options{}); err == nil {
		t.Error("a broken stream applied")
	}
	data := seed(t, func(s *Stream) { _ = s.File("a", 0o644, bytes.Repeat([]byte("x"), 2048)) })
	if _, err := Apply(root, bytes.NewReader(data[:1024]), Options{}); err == nil {
		t.Error("a truncated stream applied")
	}
}

func TestStreamArchiveAndLimits(t *testing.T) {
	t.Parallel()
	dir, root := openHome(t)
	arch := makeZip(t, sampleEntries...)
	var skipped []Skip
	data := seed(t, func(s *Stream) {
		var err error
		if skipped, err = s.Archive(bytes.NewReader(arch), int64(len(arch))); err != nil {
			t.Fatal(err)
		}
	})
	if len(skipped) != 4 {
		t.Errorf("skipped = %+v", skipped)
	}
	if _, err := Apply(root, bytes.NewReader(data), Options{}); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(dir, ".config/a")); got != "hello" {
		t.Errorf(".config/a = %q", got)
	}
	s := NewStream(&bytes.Buffer{})
	if err := s.File("../x", 0o644, nil); err == nil {
		t.Error("a bad path was added")
	}
	s.budget.Entries = MaxSeedEntries
	if err := s.File("x", 0o644, nil); !errors.Is(err, ErrTooBig) {
		t.Errorf("File = %v, want ErrTooBig", err)
	}
	if err := (&Stream{tw: tar.NewWriter(&bytes.Buffer{})}).add("x", false, 0, 3, strings.NewReader("ab")); err == nil {
		t.Error("a short entry was added")
	}
	if _, err := s.Archive(bytes.NewReader([]byte("nope")), 4); err == nil {
		t.Error("a non-archive was added")
	}
}

func TestResultCaps(t *testing.T) {
	t.Parallel()
	var a, b Result
	for i := range MaxListed + 10 {
		a.Wrote(fmt.Sprint(i), true)
		b.Skip(fmt.Sprint(i), "r")
	}
	if len(a.Written) != MaxListed || a.WrittenCount != MaxListed+10 || len(a.Overwritten) != MaxListed {
		t.Errorf("caps = %d %d %d", len(a.Written), a.WrittenCount, len(a.Overwritten))
	}
	a.Merge(b)
	if len(a.Skipped) != MaxListed || a.SkippedCount != MaxListed+10 || len(a.Written) != MaxListed {
		t.Errorf("merge = %d %d", len(a.Skipped), a.SkippedCount)
	}
}

func TestApplyDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	data := seed(t, func(s *Stream) { _ = s.File(".bashrc", 0o600, []byte("x")) })
	res, err := ApplyDir(dir, bytes.NewReader(data), Options{})
	if err != nil || res.WrittenCount != 1 || readFile(t, filepath.Join(dir, ".bashrc")) != "x" {
		t.Fatalf("apply = %+v, %v", res, err)
	}
	// The home must be a directory, not a link to one, and exist.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, ".bashrc")
	for _, home := range []string{link, file, filepath.Join(dir, "missing")} {
		if _, err := ApplyDir(home, bytes.NewReader(data), Options{DryRun: true}); err == nil {
			t.Errorf("%s: applied", home)
		}
	}
	// One the process does not own is refused.
	if os.Geteuid() != 0 {
		if _, err := ApplyDir("/", bytes.NewReader(data), Options{DryRun: true}); err == nil || !strings.Contains(err.Error(), "belongs to uid") {
			t.Errorf("root dir = %v", err)
		}
	}
}
