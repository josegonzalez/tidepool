package homeseed

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// manyZip is a zip of n empty stored entries.
func manyZip(t *testing.T, n int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := range n {
		if _, err := zw.CreateRaw(&zip.FileHeader{Name: fmt.Sprintf("%x", i), Method: zip.Store}); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestZipDirectoryLimits: a zip whose central directory holds more
// records than an archive may unpack is refused before archive/zip
// reads it, whatever its end record's count says.
func TestZipDirectoryLimits(t *testing.T) {
	t.Parallel()
	if err := checkZipDirectory(bytes.NewReader(manyZip(t, 3)), int64(len(manyZip(t, 3)))); err != nil {
		t.Errorf("a small zip = %v", err)
	}
	big := manyZip(t, MaxEntries+1)
	if _, err := Check(bytes.NewReader(big), int64(len(big))); !errors.Is(err, ErrTooBig) {
		t.Errorf("too many records = %v", err)
	}
	// The end record's count says 1, but the records go on.
	end := bytes.LastIndex(big, []byte("PK\x05\x06"))
	lie := bytes.Clone(big)
	binary.LittleEndian.PutUint16(lie[end+8:], 1)
	binary.LittleEndian.PutUint16(lie[end+10:], 1)
	if err := checkZipDirectory(bytes.NewReader(lie), int64(len(lie))); !errors.Is(err, ErrTooBig) {
		t.Errorf("a lying count = %v", err)
	}
	// A directory larger than the archive before it.
	huge := bytes.Clone(big)
	binary.LittleEndian.PutUint32(huge[end+12:], uint32(len(big)))
	binary.LittleEndian.PutUint16(huge[end+10:], 1)
	if err := checkZipDirectory(bytes.NewReader(huge), int64(len(huge))); !errors.Is(err, ErrTooBig) {
		t.Errorf("an oversized directory = %v", err)
	}
	// Past 65535 records the writer uses zip64.
	z64 := manyZip(t, 0x10000)
	if err := checkZipDirectory(bytes.NewReader(z64), int64(len(z64))); !errors.Is(err, ErrTooBig) {
		t.Errorf("zip64 = %v", err)
	}
	// A broken zip64 locator.
	bad := bytes.Clone(z64)
	loc := bytes.LastIndex(bad, []byte("PK\x06\x07"))
	binary.LittleEndian.PutUint64(bad[loc+8:], uint64(len(bad)))
	if err := checkZipDirectory(bytes.NewReader(bad), int64(len(bad))); err == nil {
		t.Error("a bad zip64 record passed")
	}
	if err := checkZipDirectory(bytes.NewReader([]byte("PK\x03\x04 no end")), 15); err == nil {
		t.Error("a zip without an end record passed")
	}
}

// TestGzipInflationLimit: a small gzip'd tar whose entries claim far
// more than it holds stops early.
func TestGzipInflationLimit(t *testing.T) {
	t.Parallel()
	data := gzipped(t, makeTar(t, tarEntry{name: "zeros", typ: tar.TypeReg, mode: 0o644, body: strings.Repeat("\x00", 8<<20)}))
	if _, err := Check(bytes.NewReader(data), int64(len(data))); !errors.Is(err, ErrTooBig) {
		t.Errorf("Check = %v, want ErrTooBig", err)
	}
	l := &inflateLimit{r: strings.NewReader("abcdef"), left: 4}
	p := make([]byte, 10)
	if n, _ := l.Read(p); n != 4 {
		t.Errorf("read %d", n)
	}
	if _, err := l.Read(p); !errors.Is(err, ErrTooBig) {
		t.Errorf("past the limit = %v", err)
	}
}

// TestTarModeZero: a tar file entry without a mode gets DefaultMode, as
// a zip's does.
func TestTarModeZero(t *testing.T) {
	t.Parallel()
	entries, _, err := walkAll(t, makeTar(t, tarEntry{name: "a", typ: tar.TypeReg, body: "x"}))
	if err != nil || len(entries) != 1 || entries[0].Mode != DefaultMode {
		t.Errorf("entries = %+v, %v", entries, err)
	}
}

// TestSeedBudget: each archive has its own budget, and the seed a
// larger one, so archives within their limits never fail a seed.
func TestSeedBudget(t *testing.T) {
	t.Parallel()
	s := NewStream(&bytes.Buffer{})
	s.budget.Entries = 2 * MaxEntries
	arch := makeTar(t, tarEntry{name: "a", typ: tar.TypeReg, mode: 0o644, body: "x"})
	if _, err := s.Archive(bytes.NewReader(arch), int64(len(arch))); err != nil {
		t.Errorf("an archive past one archive's entries = %v", err)
	}
	b := &Budget{EntryLimit: 1, ByteLimit: 2}
	if err := b.take(1); err != nil {
		t.Fatal(err)
	}
	if err := b.take(0); !errors.Is(err, ErrTooBig) {
		t.Errorf("past the entry limit = %v", err)
	}
	if err := (&Budget{ByteLimit: 2}).take(3); !errors.Is(err, ErrTooBig) {
		t.Errorf("past the byte limit = %v", err)
	}
}

// TestApplyAllow: a confirmed apply overwrites only what its preview
// showed, and the digest sums up every overwrite.
func TestApplyAllow(t *testing.T) {
	t.Parallel()
	dir, root := openHome(t)
	for _, p := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(dir, p), []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data := seed(t, func(s *Stream) {
		_ = s.File("a", 0o644, []byte("new"))
		_ = s.File("b", 0o644, []byte("new"))
		_ = s.File("c", 0o644, []byte("new"))
	})
	var heard []string
	preview, err := Apply(root, bytes.NewReader(data), Options{DryRun: true, Overwrote: func(p string) { heard = append(heard, p) }})
	if err != nil || preview.OverwriteDigest != OverwriteDigestOf([]string{"b", "a"}) || len(heard) != 2 {
		t.Fatalf("preview = %+v, %v (%v)", preview, err, heard)
	}
	res, err := Apply(root, bytes.NewReader(data), Options{Allow: map[string]bool{"a": true}})
	if err != nil || res.WrittenCount != 2 || res.SkippedCount != 1 || res.Skipped[0].Path != "b" ||
		!strings.Contains(res.Skipped[0].Reason, "preview") {
		t.Errorf("confirmed = %+v, %v", res, err)
	}
	if got := readFile(t, filepath.Join(dir, "b")); got != "old" {
		t.Errorf("b = %q", got)
	}
	var r Result
	r.Merge(Result{OverwriteDigest: "d"})
	if r.OverwriteDigest != "d" {
		t.Errorf("merged digest = %q", r.OverwriteDigest)
	}
}

// TestZipDirectoryElsewhere: a zip whose end record puts its directory
// somewhere other than just before it, as one claiming an empty
// directory at the real one's offset, is refused, since archive/zip
// would read every record from that offset.
func TestZipDirectoryElsewhere(t *testing.T) {
	t.Parallel()
	const n = MaxEntries + 1
	data := manyZip(t, n)
	dir := bytes.Index(data, []byte("PK\x01\x02"))
	end := bytes.LastIndex(data, []byte("PK\x05\x06"))
	if bytes.LastIndex(data, []byte("PK\x06\x07")) >= 0 {
		t.Fatal("the test zip needs no zip64 records")
	}
	rec := data[end:]
	binary.LittleEndian.PutUint16(rec[8:], 1)
	binary.LittleEndian.PutUint16(rec[10:], 1)
	binary.LittleEndian.PutUint32(rec[12:], 0)
	binary.LittleEndian.PutUint32(rec[16:], uint32(dir))
	if _, err := Check(bytes.NewReader(data), int64(len(data))); err == nil ||
		!strings.Contains(err.Error(), "isn't where its end record says") {
		t.Errorf("Check = %v", err)
	}
}

// TestCheckReadsEveryFile: a zip entry whose data was damaged after it
// was written fails Check, as it would fail unpacking.
func TestCheckReadsEveryFile(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.CreateHeader(&zip.FileHeader{Name: "a", Method: zip.Store})
	_, _ = w.Write([]byte("hello world"))
	_ = zw.Close()
	data := buf.Bytes()
	at := bytes.Index(data, []byte("hello world"))
	data[at] = 'j'
	if _, err := Check(bytes.NewReader(data), int64(len(data))); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("Check = %v", err)
	}
}

// TestZipInflationLimit: a zip whose entries decompress to more than
// MaxInflation times its size stops early.
func TestZipInflationLimit(t *testing.T) {
	t.Parallel()
	data := makeZip(t, tarEntry{name: "zeros", typ: tar.TypeReg, mode: 0o644, body: strings.Repeat("\x00", 8<<20)})
	if _, err := Check(bytes.NewReader(data), int64(len(data))); !errors.Is(err, ErrTooBig) {
		t.Errorf("Check = %v, want ErrTooBig", err)
	}
}

// failAt fails every read.
type failAt struct{}

func (failAt) ReadAt([]byte, int64) (int, error) { return 0, errors.New("disk gone") }

// TestZipDirectoryEdges: the end record's oddities.
func TestZipDirectoryEdges(t *testing.T) {
	t.Parallel()
	if err := checkZipDirectory(failAt{}, 100); err == nil || !strings.Contains(err.Error(), "disk gone") {
		t.Errorf("a failing reader = %v", err)
	}
	// A zip64 end record too near the start for a locator.
	end := make([]byte, zipEndLen)
	binary.LittleEndian.PutUint32(end, zipEndSig)
	binary.LittleEndian.PutUint16(end[10:], 0xffff)
	if err := checkZipDirectory(bytes.NewReader(end), int64(len(end))); err == nil || !strings.Contains(err.Error(), "locator") {
		t.Errorf("no room for a locator = %v", err)
	}
	// A locator pointing at something that isn't a zip64 record.
	z64 := manyZip(t, 0x10000)
	bad := bytes.Clone(z64)
	loc := bytes.LastIndex(bad, []byte("PK\x06\x07"))
	binary.LittleEndian.PutUint64(bad[loc+8:], 0)
	if err := checkZipDirectory(bytes.NewReader(bad), int64(len(bad))); err == nil || !strings.Contains(err.Error(), "zip64 record") {
		t.Errorf("a locator to nothing = %v", err)
	}
	// A record whose names run past the archive ends the count.
	small := manyZip(t, 2)
	dir := bytes.Index(small, []byte("PK\x01\x02"))
	binary.LittleEndian.PutUint16(small[dir+28:], 0xffff)
	if err := checkZipDirectory(bytes.NewReader(small), int64(len(small))); err != nil {
		t.Errorf("a long name = %v", err)
	}
	if got := (Preview{Overwritten: []string{"a"}}).Allow(); !got["a"] || len(got) != 1 {
		t.Errorf("Allow = %v", got)
	}
}

// closer is a reader that records its close.
type closer struct {
	io.Reader
	closed int
	err    error
}

func (c *closer) Close() error {
	c.closed++
	return c.err
}

// TestEntryReadersClose: a zip entry's reader is closed through the
// limit that wraps it, and a close's error is kept only when nothing
// failed before it.
func TestEntryReadersClose(t *testing.T) {
	t.Parallel()
	c := &closer{Reader: strings.NewReader("x")}
	r := (&inflateLimit{left: 10}).share(c)
	if err := closeReader(r, nil); err != nil || c.closed != 1 {
		t.Errorf("close = %v, closed %d", err, c.closed)
	}
	c.err = errors.New("close failed")
	if err := closeReader(r, nil); !errors.Is(err, c.err) {
		t.Errorf("close error = %v", err)
	}
	first := errors.New("read failed")
	if err := closeReader(r, first); !errors.Is(err, first) || c.closed != 3 {
		t.Errorf("kept error = %v, closed %d", err, c.closed)
	}
	if err := closeReader(strings.NewReader("x"), nil); err != nil {
		t.Errorf("plain reader = %v", err)
	}
	// Walk hands out zip entry readers that can be closed.
	data := manyZip(t, 1)
	err := Walk(bytes.NewReader(data), int64(len(data)), &Budget{}, func(e Entry) error {
		if e.Open == nil {
			return nil
		}
		rd, err := e.Open()
		if err != nil {
			return err
		}
		if _, ok := rd.(io.Closer); !ok {
			t.Errorf("zip entry reader %T can't be closed", rd)
		}
		return closeReader(rd, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
}
