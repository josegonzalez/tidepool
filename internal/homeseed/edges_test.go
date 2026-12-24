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
