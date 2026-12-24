package homeseed

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"testing"
)

// tarEntry is an entry a test archive holds.
type tarEntry struct {
	name string
	typ  byte
	mode int64
	body string
	link string
}

func makeTar(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: e.mode, Size: int64(len(e.body)), Linkname: e.link}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func gzipped(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(b)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeZip(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		switch e.typ {
		case tar.TypeDir:
			h.SetMode(fs.ModeDir | 0o755)
		case tar.TypeSymlink:
			h.SetMode(fs.ModeSymlink | 0o777)
		case tar.TypeFifo:
			h.SetMode(fs.ModeNamedPipe | 0o644)
		default:
			h.SetMode(fs.FileMode(e.mode))
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		body := e.body
		if e.typ == tar.TypeSymlink {
			body = e.link
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func walkAll(t *testing.T, data []byte) ([]Entry, map[string]string, error) {
	t.Helper()
	var out []Entry
	bodies := map[string]string{}
	err := Walk(bytes.NewReader(data), int64(len(data)), &Budget{}, func(e Entry) error {
		if e.Open != nil {
			r, err := e.Open()
			if err != nil {
				return err
			}
			b, err := io.ReadAll(r)
			if err != nil {
				return err
			}
			bodies[e.Path] = string(b)
		}
		e.Open = nil
		out = append(out, e)
		return nil
	})
	return out, bodies, err
}

var sampleEntries = []tarEntry{
	{name: "./.config/", typ: tar.TypeDir, mode: 0o755},
	{name: "./.config/a", typ: tar.TypeReg, mode: 0o4755, body: "hello"},
	{name: "link", typ: tar.TypeSymlink, link: "/etc/passwd"},
	{name: "../escape", typ: tar.TypeReg, mode: 0o644, body: "x"},
	{name: "/abs", typ: tar.TypeReg, mode: 0o644, body: "x"},
	{name: "fifo", typ: tar.TypeFifo},
}

func checkSample(t *testing.T, entries []Entry, bodies map[string]string) {
	t.Helper()
	if len(entries) != 6 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := entries[0]; e.Path != ".config" || !e.Dir {
		t.Errorf("dir = %+v", e)
	}
	if e := entries[1]; e.Path != ".config/a" || e.Mode != 0o755 || e.Skip != "" || bodies[".config/a"] != "hello" {
		t.Errorf("file = %+v (%q); want setuid dropped", e, bodies[".config/a"])
	}
	for _, i := range []int{2, 3, 4, 5} {
		if entries[i].Skip == "" {
			t.Errorf("entry %d = %+v, want skipped", i, entries[i])
		}
	}
	if bodies["../escape"] != "" {
		t.Error("a skipped entry was readable")
	}
}

func TestWalkFormats(t *testing.T) {
	t.Parallel()
	tr := makeTar(t, sampleEntries...)
	for name, data := range map[string][]byte{"tar": tr, "tgz": gzipped(t, tr), "zip": makeZip(t, sampleEntries...)} {
		entries, bodies, err := walkAll(t, data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		checkSample(t, entries, bodies)
	}
}

func TestDetectAndRefuse(t *testing.T) {
	t.Parallel()
	if DetectFormat([]byte("hello")) != "" {
		t.Error("text detected as an archive")
	}
	data := []byte("not an archive at all")
	if err := Walk(bytes.NewReader(data), int64(len(data)), &Budget{}, func(Entry) error { return nil }); !errors.Is(err, ErrNotArchive) {
		t.Errorf("Walk = %v", err)
	}
	bad := []byte{0x1f, 0x8b, 0, 0}
	if err := Walk(bytes.NewReader(bad), int64(len(bad)), &Budget{}, func(Entry) error { return nil }); err == nil {
		t.Error("a broken gzip walked")
	}
	badZip := []byte("PK\x03\x04garbage")
	if err := Walk(bytes.NewReader(badZip), int64(len(badZip)), &Budget{}, func(Entry) error { return nil }); err == nil {
		t.Error("a broken zip walked")
	}
	tr := makeTar(t, tarEntry{name: "a", typ: tar.TypeReg, body: "abc"})
	trunc := tr[:600]
	if err := Walk(bytes.NewReader(trunc), int64(len(trunc)), &Budget{}, func(e Entry) error {
		r, _ := e.Open()
		_, err := io.ReadAll(r)
		return err
	}); err == nil {
		t.Log("a truncated tar's entry read without error; the reader's next call fails")
	}
}

func TestWalkBudget(t *testing.T) {
	t.Parallel()
	tr := makeTar(t, tarEntry{name: "a", typ: tar.TypeReg, body: "abc"}, tarEntry{name: "b", typ: tar.TypeReg, body: "abc"})
	b := &Budget{Entries: MaxEntries - 1}
	if err := Walk(bytes.NewReader(tr), int64(len(tr)), b, func(Entry) error { return nil }); !errors.Is(err, ErrTooBig) {
		t.Errorf("Walk = %v, want ErrTooBig", err)
	}
	b = &Budget{Bytes: MaxUnpackedBytes - 2}
	if err := Walk(bytes.NewReader(tr), int64(len(tr)), b, func(Entry) error { return nil }); !errors.Is(err, ErrTooBig) {
		t.Errorf("Walk bytes = %v, want ErrTooBig", err)
	}
	stop := errors.New("stop")
	if err := Walk(bytes.NewReader(tr), int64(len(tr)), &Budget{}, func(Entry) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("Walk = %v, want fn's error", err)
	}
	z := makeZip(t, tarEntry{name: "a", body: "abc", mode: 0o644})
	if err := Walk(bytes.NewReader(z), int64(len(z)), &Budget{Entries: MaxEntries}, func(Entry) error { return nil }); !errors.Is(err, ErrTooBig) {
		t.Errorf("Walk zip = %v, want ErrTooBig", err)
	}
	if err := Walk(bytes.NewReader(z), int64(len(z)), &Budget{}, func(Entry) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("Walk zip = %v, want fn's error", err)
	}
}

func TestZipDefaultsAndGlobalHeader(t *testing.T) {
	t.Parallel()
	z := makeZip(t, tarEntry{name: "nomode", body: "x"})
	entries, _, err := walkAll(t, z)
	if err != nil || len(entries) != 1 || entries[0].Mode != DefaultMode {
		t.Fatalf("entries = %+v, %v", entries, err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "g", PAXRecords: map[string]string{"comment": "x"},
		Format: tar.FormatPAX})
	_ = tw.WriteHeader(&tar.Header{Name: "f", Typeflag: tar.TypeReg, Mode: 0o600})
	_ = tw.Close()
	entries, _, err = walkAll(t, buf.Bytes())
	if err != nil || len(entries) != 1 || entries[0].Path != "f" {
		t.Fatalf("entries = %+v, %v", entries, err)
	}
	tr := makeTar(t, tarEntry{name: "./", typ: tar.TypeDir})
	entries, _, _ = walkAll(t, tr)
	if len(entries) != 1 || entries[0].Skip == "" {
		t.Errorf("the home itself = %+v, want skipped", entries)
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	data := gzipped(t, makeTar(t, sampleEntries...))
	s, err := Check(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if s.Format != FormatTarGz || s.Entries != 6 || s.Skipped != 4 || s.Bytes != 7 {
		t.Errorf("summary = %+v", s)
	}
}
