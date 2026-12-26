package homeseed

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSkipReasons(t *testing.T) {
	t.Parallel()
	for want, got := range map[string]string{
		"reading it: x": skipReason(kindFile, errors.New("x")),
		"it is a symbolic link, which isn't followed": skipReason(kindLink, nil),
		"it is a directory":                           skipReason(kindDir, nil),
		"it isn't a regular file":                     skipReason(kindOther, nil),
		"":                                            skipReason(kindMissing, nil),
	} {
		if got != want {
			t.Errorf("skipReason = %q, want %q", got, want)
		}
	}
}

// TestApplyLeavesOtherKinds: a FIFO in the home is neither written over
// nor walked through, and a path below a file can't be read.
func TestApplyLeavesOtherKinds(t *testing.T) {
	t.Parallel()
	dir, root := openHome(t)
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Skip("no FIFOs here:", err)
	}
	data := seed(t, func(s *Stream) {
		_ = s.File("pipe", 0o644, []byte("x"))
		_ = s.File("pipe/below", 0o644, []byte("x"))
	})
	res, err := Apply(root, bytes.NewReader(data), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.SkippedCount != 2 || res.Skipped[0].Reason != "it isn't a regular file" || !strings.Contains(res.Skipped[1].Reason, "isn't a directory") {
		t.Errorf("result = %+v", res)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	a := applier{root: root, planned: map[string]bool{}}
	if k, err := a.kindOf("file/below"); err == nil || k != kindOther {
		t.Errorf("below a file = %v, %v", k, err)
	}
	if why := a.dir("file/below", 0o755); !strings.Contains(why, "isn't a directory") {
		t.Errorf("dir = %q", why)
	}
}

// TestApplyReadOnlyHome: a home the process can't write into skips
// every file. Root writes anywhere, so it doesn't apply then.
func TestApplyReadOnlyHome(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root writes into read-only directories")
	}
	dir, root := openHome(t)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	data := seed(t, func(s *Stream) {
		_ = s.File("a", 0o644, []byte("x"))
		_ = s.File("sub/b", 0o644, []byte("x"))
	})
	res, err := Apply(root, bytes.NewReader(data), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.SkippedCount != 2 || !strings.HasPrefix(res.Skipped[0].Reason, "writing: ") ||
		!strings.HasPrefix(res.Skipped[1].Reason, "making sub: ") {
		t.Errorf("result = %+v", res)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestStreamFailures(t *testing.T) {
	t.Parallel()
	if err := NewStream(failWriter{}).File("a", 0o644, []byte("x")); err == nil {
		t.Error("a failing writer took a file")
	}
	// An archive whose entries can't be added stops.
	var arch bytes.Buffer
	tw := tar.NewWriter(&arch)
	_ = tw.WriteHeader(&tar.Header{Name: "a", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1})
	_, _ = tw.Write([]byte("x"))
	_ = tw.Close()
	if _, err := NewStream(failWriter{}).Archive(bytes.NewReader(arch.Bytes()), int64(arch.Len())); err == nil {
		t.Error("a failing writer took an archive")
	}
}

func TestEntryPathDots(t *testing.T) {
	t.Parallel()
	if p, why := entryPath("././a/"); p != "a" || why != "" {
		t.Errorf("entryPath = %q, %q", p, why)
	}
}

// TestApplyRemovesOldLeftovers: a write removes from the folders it writes
// into the files that writes that were killed left there, and nothing
// else: not one that may still be written, nor what isn't such a file.
func TestApplyRemovesOldLeftovers(t *testing.T) {
	t.Parallel()
	dir, root := openHome(t)
	old := time.Now().Add(-time.Hour)
	make := func(p string, at time.Time) string {
		t.Helper()
		full := filepath.Join(dir, p)
		if err := errors.Join(os.MkdirAll(filepath.Dir(full), 0o700), os.WriteFile(full, []byte("s"), 0o600), os.Chtimes(full, at, at)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	gone := []string{make(tmpName(), old), make(".config/"+tmpName(), old)}
	kept := []string{make(tmpName(), time.Now()), make(tmpPrefix+"notes", old), make("other/"+tmpName(), old), "link"}
	link := tmpName()
	kept[3] = link
	if err := os.Symlink("nowhere", filepath.Join(dir, link)); err != nil {
		t.Fatal(err)
	}
	data := seed(t, func(s *Stream) {
		_ = s.File("a", 0o600, []byte("x"))
		_ = s.File("b", 0o600, []byte("x"))
		_ = s.File(".config/c", 0o600, []byte("x"))
	})
	if res, err := Apply(root, bytes.NewReader(data), Options{DryRun: true}); err != nil || res.WrittenCount != 3 {
		t.Fatalf("dry run = %+v, %v", res, err)
	}
	for _, p := range gone {
		if _, err := os.Lstat(filepath.Join(dir, p)); err != nil {
			t.Errorf("a dry run: %v", err)
		}
	}
	if res, err := Apply(root, bytes.NewReader(data), Options{}); err != nil || res.WrittenCount != 3 {
		t.Fatalf("apply = %+v, %v", res, err)
	}
	for _, p := range gone {
		if _, err := os.Lstat(filepath.Join(dir, p)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there: %v", p, err)
		}
	}
	for _, p := range kept {
		if _, err := os.Lstat(filepath.Join(dir, p)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	// A folder that can't be listed, or a file that can't be looked at, is
	// left as it is.
	f, err := root.Open("a")
	if err != nil {
		t.Fatal(err)
	}
	a := applier{root: root}
	a.clean("missing", f)
	_ = f.Close()
	a.clean(".", f)
}
