package homeseed

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
)

// Archive formats.
const (
	FormatTar   = "tar"
	FormatTarGz = "tar.gz"
	FormatZip   = "zip"
)

// ErrNotArchive means an upload is neither a tar, a gzip'd tar nor a
// zip.
var ErrNotArchive = errors.New("must be a tar, gzip'd tar or zip archive")

// ErrTooBig means an archive, or a seed, unpacks to more than
// MaxEntries entries or MaxUnpackedBytes bytes.
var ErrTooBig = fmt.Errorf("unpacks to more than %d entries or %d GiB", MaxEntries, MaxUnpackedBytes>>30)

// DetectFormat names the archive format of data's start: zip by its
// signature, gzip by its magic, and tar by its ustar or GNU header; ""
// for anything else.
func DetectFormat(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte("PK\x03\x04")), bytes.HasPrefix(head, []byte("PK\x05\x06")):
		return FormatZip
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		return FormatTarGz
	case len(head) >= 262 && bytes.Equal(head[257:262], []byte("ustar")):
		return FormatTar
	}
	return ""
}

// Entry is one entry of an archive: a directory or a regular file, its
// path cleaned of a leading "./", and its mode's permission bits. Skip
// says why an entry isn't written (a link, a device, a path that would
// leave the home), with Path as the archive names it.
type Entry struct {
	Path string
	Dir  bool
	Mode fs.FileMode
	Size int64
	Skip string
	// Open reads a file's content, at most Size bytes; it's valid only
	// during the walk's call for the entry.
	Open func() (io.Reader, error)
}

// Budget counts what a walk unpacks against MaxEntries and
// MaxUnpackedBytes, or against EntryLimit and ByteLimit when they are
// set, as for a whole seed.
type Budget struct {
	Entries    int
	Bytes      int64
	EntryLimit int
	ByteLimit  int64
}

// take counts an entry of n bytes, ErrTooBig when it goes over.
func (b *Budget) take(n int64) error {
	entries, bytes := b.EntryLimit, b.ByteLimit
	if entries == 0 {
		entries = MaxEntries
	}
	if bytes == 0 {
		bytes = MaxUnpackedBytes
	}
	b.Entries++
	b.Bytes += max(n, 0)
	if b.Entries > entries || b.Bytes > bytes || n < 0 {
		return ErrTooBig
	}
	return nil
}

// seedBudget is a whole seed's budget.
func seedBudget() Budget { return Budget{EntryLimit: MaxSeedEntries, ByteLimit: MaxSeedBytes} }

// entryPath cleans an archive entry's name to a home file's path, or
// says why it can't be one: a leading "./" or trailing "/" is dropped,
// and absolute paths and ".." are refused.
func entryPath(name string) (string, string) {
	p := strings.TrimSuffix(strings.TrimPrefix(name, "./"), "/")
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	if p == "" || p == "." {
		return "", "the home itself"
	}
	if err := CheckPath(p); err != nil {
		return "", "the path " + err.Error()
	}
	return p, ""
}

// Walk calls fn for each entry of the archive in r, of size bytes, in
// order, counting them against b. It fails on an archive it can't read,
// one over the budget, and fn's error.
func Walk(r io.ReaderAt, size int64, b *Budget, fn func(Entry) error) error {
	head := make([]byte, 512)
	n, _ := r.ReadAt(head, 0)
	switch DetectFormat(head[:n]) {
	case FormatZip:
		if err := checkZipDirectory(r, size); err != nil {
			return err
		}
		return walkZip(r, size, b, fn)
	case FormatTarGz:
		zr, err := gzip.NewReader(io.NewSectionReader(r, 0, size))
		if err != nil {
			return fmt.Errorf("reading the gzip'd archive: %w", err)
		}
		return walkTar(&inflateLimit{r: zr, left: size*MaxInflation + 1<<20}, b, fn)
	case FormatTar:
		return walkTar(io.NewSectionReader(r, 0, size), b, fn)
	}
	return ErrNotArchive
}

func walkTar(r io.Reader, b *Budget, fn func(Entry) error) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading the tar archive: %w", err)
		}
		e := Entry{Mode: fs.FileMode(h.Mode).Perm(), Size: h.Size} // #nosec G115 -- only the permission bits are kept.
		switch h.Typeflag {
		case tar.TypeReg, 0: // '0', and '\x00' of old archives
			e.Open = func() (io.Reader, error) { return io.LimitReader(tr, h.Size), nil }
			if e.Mode == 0 {
				e.Mode = DefaultMode
			}
		case tar.TypeDir:
			e.Dir, e.Size = true, 0
		case tar.TypeXGlobalHeader:
			continue
		case tar.TypeSymlink, tar.TypeLink:
			e.Skip, e.Size = "links aren't unpacked", 0
		default:
			e.Skip, e.Size = "only files and directories are unpacked", 0
		}
		if err := visit(h.Name, e, b, fn); err != nil {
			return err
		}
	}
}

func walkZip(r io.ReaderAt, size int64, b *Budget, fn func(Entry) error) error {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return fmt.Errorf("reading the zip archive: %w", err)
	}
	// What the entries decompress to is held to the same ratio as a
	// gzip'd tar's.
	inflated := &inflateLimit{left: size*MaxInflation + 1<<20}
	for _, f := range zr.File {
		m := f.Mode()
		e := Entry{Mode: m.Perm(), Size: int64(f.UncompressedSize64)} // #nosec G115 -- checked against the budget.
		if f.UncompressedSize64 > MaxUnpackedBytes {
			return ErrTooBig
		}
		switch {
		case m.IsDir():
			e.Dir, e.Size = true, 0
		case m&fs.ModeSymlink != 0:
			e.Skip, e.Size = "links aren't unpacked", 0
		case !m.IsRegular():
			e.Skip, e.Size = "only files and directories are unpacked", 0
		default:
			e.Open = func() (io.Reader, error) {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				// archive/zip checks the size and checksum as it reads, so
				// a header that lies about its size fails rather than
				// unpacking more.
				return inflated.share(rc), nil
			}
		}
		if e.Mode == 0 && !e.Dir && e.Skip == "" {
			e.Mode = DefaultMode
		}
		if err := visit(f.Name, e, b, fn); err != nil {
			return err
		}
	}
	return nil
}

// inflateLimit fails a gzip'd archive that decompresses to more than
// left bytes.
type inflateLimit struct {
	r    io.Reader
	left int64
}

// share is a reader of r that counts against l's limit.
func (l *inflateLimit) share(r io.Reader) io.Reader { return &sharedLimit{l: l, r: r} }

type sharedLimit struct {
	l *inflateLimit
	r io.Reader
}

func (s *sharedLimit) Read(p []byte) (int, error) {
	s.l.r = s.r
	return s.l.Read(p)
}

// Close closes the entry's reader.
func (s *sharedLimit) Close() error { return closeReader(s.r, nil) }

// closeReader closes r when it can be closed, as a zip entry's reader,
// and returns err, or the close's error when err is nil.
func closeReader(r io.Reader, err error) error {
	if c, ok := r.(io.Closer); ok {
		if cerr := c.Close(); err == nil {
			err = cerr
		}
	}
	return err
}

func (l *inflateLimit) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, ErrTooBig
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

// Zip directory records, as archive/zip reads them.
const (
	zipEndSig      = 0x06054b50
	zip64EndSig    = 0x06064b50
	zip64LocSig    = 0x07064b50
	zipDirSig      = 0x02014b50
	zipEndLen      = 22
	zip64LocLen    = 20
	zipDirLen      = 46
	zipMaxComment  = 0xffff
	zipDirScanBuf  = 64 << 10
	zipMaxDirBytes = MaxEntries * (zipDirLen + MaxPathBytes + 512)
)

// checkZipDirectory refuses a zip whose central directory holds more
// than MaxEntries records, or is larger than such records could be,
// before archive/zip reads it all into memory: it finds the end of
// central directory record (and the zip64 one), and counts the records
// from where archive/zip starts reading them, with a small buffer.
func checkZipDirectory(r io.ReaderAt, size int64) error {
	tail := min(size, zipEndLen+zipMaxComment)
	buf := make([]byte, tail)
	if _, err := r.ReadAt(buf, size-tail); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("reading the zip archive: %w", err)
	}
	end := -1
	for i := len(buf) - zipEndLen; i >= 0; i-- {
		if binary.LittleEndian.Uint32(buf[i:]) == zipEndSig {
			end = i
			break
		}
	}
	if end < 0 {
		return errors.New("reading the zip archive: no end of central directory")
	}
	endOffset := size - tail + int64(end)
	rec := buf[end:]
	records, dirSize := uint64(binary.LittleEndian.Uint16(rec[10:])), uint64(binary.LittleEndian.Uint32(rec[12:]))
	dirOffset := uint64(binary.LittleEndian.Uint32(rec[16:]))
	if records == 0xffff || dirSize == 0xffffffff || dirOffset == 0xffffffff {
		// zip64: the locator just before points at the zip64 record.
		if endOffset < zip64LocLen {
			return errors.New("reading the zip archive: a bad zip64 locator")
		}
		loc := make([]byte, zip64LocLen)
		if _, err := r.ReadAt(loc, endOffset-zip64LocLen); err == nil && binary.LittleEndian.Uint32(loc) == zip64LocSig {
			off := binary.LittleEndian.Uint64(loc[8:])
			z := make([]byte, 56)
			if off > uint64(size) || off+56 > uint64(size) { // #nosec G115 -- size is positive.
				return errors.New("reading the zip archive: a bad zip64 record")
			}
			if _, err := r.ReadAt(z, int64(off)); err != nil || binary.LittleEndian.Uint32(z) != zip64EndSig { // #nosec G115 -- checked above.
				return errors.New("reading the zip archive: a bad zip64 record")
			}
			records, dirSize, dirOffset = binary.LittleEndian.Uint64(z[32:]), binary.LittleEndian.Uint64(z[40:]),
				binary.LittleEndian.Uint64(z[48:])
			endOffset = int64(off) // #nosec G115 -- checked above.
		}
	}
	if records > MaxEntries || dirSize > zipMaxDirBytes || dirSize > uint64(endOffset) { // #nosec G115 -- endOffset is positive.
		return ErrTooBig
	}
	// archive/zip reads the directory from where the end record says it
	// is, or from its offset alone, so a zip where the two differ, as
	// one with data before it, is refused rather than counted in one
	// place and read in another.
	if dirOffset != uint64(endOffset)-dirSize { // #nosec G115 -- endOffset is positive.
		return errors.New("reading the zip archive: its central directory isn't where its end record says")
	}
	// archive/zip reads records from the directory's start until one
	// doesn't parse, whatever the count says, so count those.
	br := bufio.NewReaderSize(io.NewSectionReader(r, endOffset-int64(dirSize), size-(endOffset-int64(dirSize))), zipDirScanBuf) // #nosec G115 -- dirSize <= endOffset.
	head := make([]byte, zipDirLen)
	for n := 0; ; n++ {
		if _, err := io.ReadFull(br, head); err != nil || binary.LittleEndian.Uint32(head) != zipDirSig {
			return nil
		}
		if n >= MaxEntries {
			return ErrTooBig
		}
		skip := int64(binary.LittleEndian.Uint16(head[28:])) + int64(binary.LittleEndian.Uint16(head[30:])) +
			int64(binary.LittleEndian.Uint16(head[32:]))
		if _, err := br.Discard(int(skip)); err != nil {
			return nil
		}
	}
}

// visit cleans an entry's path, counts it and hands it to fn.
func visit(name string, e Entry, b *Budget, fn func(Entry) error) error {
	if err := b.take(e.Size); err != nil {
		return err
	}
	p, why := entryPath(name)
	e.Path = p
	if why != "" {
		e.Path = name
		if e.Skip == "" {
			e.Skip = why
		}
	}
	if e.Skip != "" {
		e.Open = nil
	}
	return fn(e)
}

// Summary is what checking an archive found.
type Summary struct {
	Format  string
	Entries int
	Bytes   int64
	Skipped int
}

// Check reads the archive in r, of size bytes, as Walk does without
// writing it, reading every file to its end, and sums it up; it refuses
// one it can't read or that's over the limits.
func Check(r io.ReaderAt, size int64) (Summary, error) {
	head := make([]byte, 512)
	n, _ := r.ReadAt(head, 0)
	s := Summary{Format: DetectFormat(head[:n])}
	b := &Budget{}
	err := Walk(r, size, b, func(e Entry) error {
		if e.Skip != "" {
			s.Skipped++
		}
		if e.Open == nil {
			return nil
		}
		// Every file is read to its end, so damaged data, or a zip
		// entry whose checksum or size is wrong, fails here rather than
		// part way through writing a home.
		rd, err := e.Open()
		if err == nil {
			_, err = io.Copy(io.Discard, rd)
			err = closeReader(rd, err)
		}
		if err != nil {
			return fmt.Errorf("reading %s: %w", e.Path, err)
		}
		return nil
	})
	s.Entries, s.Bytes = b.Entries, b.Bytes
	return s, err
}
