package homeseed

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"
)

// MaxListed is the most paths each list of a Result names; the counts
// go on.
const MaxListed = 500

// Skip is a path a seed didn't write, and why.
type Skip struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Result is what applying a seed did, or, for a dry run, would do:
// the files written, those of them that replaced a file the home
// already had, and what was skipped. Each list names at most MaxListed
// paths; the counts are whole. OverwriteDigest sums up every path
// overwritten (OverwriteDigestOf), so a confirmed apply can hold to
// what its preview showed.
type Result struct {
	Written          []string `json:"written"`
	WrittenCount     int      `json:"written_count"`
	Overwritten      []string `json:"overwritten"`
	OverwrittenCount int      `json:"overwritten_count"`
	Skipped          []Skip   `json:"skipped"`
	SkippedCount     int      `json:"skipped_count"`
	OverwriteDigest  string   `json:"overwrite_digest"`
}

// OverwriteDigestOf is the hex SHA-256 of the paths, sorted, each
// ending in a newline.
func OverwriteDigestOf(paths []string) string {
	sorted := slices.Clone(paths)
	slices.Sort(sorted)
	h := sha256.New()
	for _, p := range sorted {
		_, _ = io.WriteString(h, p+"\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Preview is what a confirmed apply holds to: the digest of every
// overwrite its preview showed, and the paths it listed.
type Preview struct {
	OverwriteDigest string   `json:"overwrite_digest"`
	Overwritten     []string `json:"overwritten"`
}

// Allow is the set of the preview's paths.
func (p Preview) Allow() map[string]bool {
	out := make(map[string]bool, len(p.Overwritten))
	for _, o := range p.Overwritten {
		out[o] = true
	}
	return out
}

// Options says how Apply writes a seed.
type Options struct {
	// DryRun writes nothing, and says what would be written.
	DryRun bool
	// Allow, when set, holds the paths the apply may overwrite: an
	// existing file not in it is skipped, as one that appeared since a
	// preview that didn't show it.
	Allow map[string]bool
	// Overwrote, when set, hears every path overwritten, or that a dry
	// run would overwrite.
	Overwrote func(p string)
}

// Wrote notes a file written, and whether it replaced one.
func (r *Result) Wrote(p string, replaced bool) {
	r.WrittenCount++
	if len(r.Written) < MaxListed {
		r.Written = append(r.Written, p)
	}
	if replaced {
		r.OverwrittenCount++
		if len(r.Overwritten) < MaxListed {
			r.Overwritten = append(r.Overwritten, p)
		}
	}
}

// Skip notes a path skipped.
func (r *Result) Skip(p, reason string) {
	r.SkippedCount++
	if len(r.Skipped) < MaxListed {
		r.Skipped = append(r.Skipped, Skip{Path: p, Reason: reason})
	}
}

// Merge adds o's lists and counts to r's; r keeps its digest unless it
// has none.
func (r *Result) Merge(o Result) {
	if r.OverwriteDigest == "" {
		r.OverwriteDigest = o.OverwriteDigest
	}
	r.Written = appendMax(r.Written, o.Written)
	r.Overwritten = appendMax(r.Overwritten, o.Overwritten)
	r.Skipped = appendMax(r.Skipped, o.Skipped)
	r.WrittenCount += o.WrittenCount
	r.OverwrittenCount += o.OverwrittenCount
	r.SkippedCount += o.SkippedCount
}

func appendMax[T any](a, b []T) []T {
	return append(a, b[:min(len(b), max(MaxListed-len(a), 0))]...)
}

// Stream writes a seed: a tar stream of directories and regular files
// whose paths CheckPath accepts, in order, a later entry for a path
// replacing an earlier one. Apply reads it. Each archive is held to its
// own limits, and the whole seed to MaxSeedEntries and MaxSeedBytes.
type Stream struct {
	tw     *tar.Writer
	budget Budget
	// Added, when set, hears the path of every file added.
	Added func(p string)
}

// NewStream starts a seed on w.
func NewStream(w io.Writer) *Stream { return &Stream{tw: tar.NewWriter(w), budget: seedBudget()} }

// File adds a file with the content and mode's permission bits.
func (s *Stream) File(p string, mode fs.FileMode, content []byte) error {
	return s.add(p, false, mode, int64(len(content)), bytes.NewReader(content))
}

func (s *Stream) add(p string, dir bool, mode fs.FileMode, size int64, r io.Reader) error {
	if err := CheckPath(p); err != nil {
		return fmt.Errorf("the path %q %w", p, err)
	}
	if err := s.budget.take(size); err != nil {
		return err
	}
	h := &tar.Header{Name: p, Mode: int64(mode.Perm()), Typeflag: tar.TypeReg, Size: size, Format: tar.FormatPAX}
	if dir {
		h.Typeflag, h.Size = tar.TypeDir, 0
	}
	if err := s.tw.WriteHeader(h); err != nil {
		return err
	}
	if dir {
		return nil
	}
	if s.Added != nil {
		s.Added(p)
	}
	n, err := io.Copy(s.tw, io.LimitReader(r, size+1))
	if err == nil && n != size {
		err = fmt.Errorf("the entry %q held %d bytes, not %d", p, n, size)
	}
	return err
}

// Archive adds the entries of an archive, of size bytes, and returns
// the ones it skipped (links, devices, paths outside the home).
func (s *Stream) Archive(r io.ReaderAt, size int64) ([]Skip, error) {
	var skipped []Skip
	b := &Budget{}
	err := Walk(r, size, b, func(e Entry) error {
		if e.Skip != "" {
			skipped = append(skipped, Skip{Path: e.Path, Reason: e.Skip})
			return nil
		}
		if e.Dir {
			return s.add(e.Path, true, e.Mode, 0, nil)
		}
		er, err := e.Open()
		if err != nil {
			return fmt.Errorf("reading %q: %w", e.Path, err)
		}
		return closeReader(er, s.add(e.Path, false, e.Mode, e.Size, er))
	})
	return skipped, err
}

// Close ends the seed.
func (s *Stream) Close() error { return s.tw.Close() }

// tmpPrefix starts the name of the file a write makes beside its path.
const tmpPrefix = ".tidepool-seed-"

// tmpStale is how much older than one just written the file of another
// write is when that write is over, as one that was killed. It is longer
// than a write may take (the agent's limit is 10 minutes), and a file
// that is being written is never old.
const tmpStale = 15 * time.Minute

// tmpName is the name of a new file for a write.
func tmpName() string { return tmpPrefix + rand.Text() }

// tmpLen is the length of a tmpName.
var tmpLen = len(tmpName())

// IsTemp reports whether name, without its folder, is that of a file a
// write makes beside its path, whose content isn't whole and may be a
// part of a secret.
func IsTemp(name string) bool { return len(name) == tmpLen && strings.HasPrefix(name, tmpPrefix) }

// Apply writes the seed read from r into root, the home, or, for a dry
// run, works out what it would write without changing anything. It
// never follows a link: a file or directory whose path, or a parent of
// it, is a link, or another kind of file, is skipped. A file is written
// to a new file beside its path and renamed over it, so a hard link to
// another file is replaced rather than written through, with the
// entry's permission bits and never setuid, setgid or sticky.
// Directories are made when missing (with the owner's rwx, so the seed
// can fill them) and existing ones keep their mode. os.Root keeps every
// write in the home whatever changes under it, and a path that changes
// kind between the check and the write is skipped. It fails on a stream
// it can't read, and past MaxSeedEntries entries or MaxSeedBytes bytes.
func Apply(root *os.Root, r io.Reader, o Options) (Result, error) {
	a := applier{root: root, dry: o.DryRun, allow: o.Allow, overwrote: o.Overwrote, planned: map[string]bool{}}
	err := a.run(r)
	a.res.OverwriteDigest = OverwriteDigestOf(a.overwritten)
	return a.res, err
}

// run writes the seed in r.
func (a *applier) run(r io.Reader) error {
	tr := tar.NewReader(r)
	b := ptr(seedBudget())
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading the seed: %w", err)
		}
		if err := b.take(h.Size); err != nil {
			return err
		}
		if err := CheckPath(h.Name); err != nil {
			a.res.Skip(h.Name, "the path "+err.Error())
			continue
		}
		mode := fs.FileMode(h.Mode).Perm() // #nosec G115 -- only the permission bits are kept.
		switch h.Typeflag {
		case tar.TypeDir:
			if why := a.dir(h.Name, mode|0o700); why != "" {
				a.res.Skip(h.Name, why)
			}
		case tar.TypeReg:
			if err := a.file(h.Name, mode, io.LimitReader(tr, h.Size)); err != nil {
				return err
			}
		default:
			a.res.Skip(h.Name, "only files and directories are written")
		}
	}
}

// ApplyDir is Apply into the home at dir, which must be a directory,
// not a link, that the process's effective user owns: the agent runs it
// as the home's owner.
func ApplyDir(dir string, r io.Reader, o Options) (Result, error) {
	root, err := openOwned(dir)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = root.Close() }()
	return Apply(root, r, o)
}

// openOwned opens the home at dir, a directory the process's effective
// user owns.
func openOwned(dir string) (*os.Root, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("the home: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("the home %s isn't a directory", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int64(st.Uid) != int64(os.Geteuid()) {
		return nil, fmt.Errorf("the home %s belongs to uid %d, not %d", dir, st.Uid, os.Geteuid())
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("the home: %w", err)
	}
	return root, nil
}

func ptr[T any](v T) *T { return &v }

type applier struct {
	root      *os.Root
	dry       bool
	allow     map[string]bool
	overwrote func(string)
	// overwritten is every path overwritten, for the digest.
	overwritten []string
	res         Result
	// planned holds what a dry run would have made, true for a
	// directory, so later entries see it.
	planned map[string]bool
	// written holds the files this run wrote, which a later entry for
	// the same path doesn't count as overwriting.
	written map[string]bool
	// cleaned holds the folders whose old files of other writes are gone.
	cleaned map[string]bool
}

// kind is what's at p: missing, a directory, a regular file, a link or
// something else, counting what a dry run planned.
type kind int

const (
	kindMissing kind = iota
	kindDir
	kindFile
	kindLink
	kindOther
)

func (a *applier) kindOf(p string) (kind, error) {
	fi, err := a.root.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		if dir, ok := a.planned[p]; ok {
			if dir {
				return kindDir, nil
			}
			return kindFile, nil
		}
		return kindMissing, nil
	}
	if err != nil {
		return kindOther, err
	}
	switch m := fi.Mode(); {
	case m&fs.ModeSymlink != 0:
		return kindLink, nil
	case m.IsDir():
		return kindDir, nil
	case m.IsRegular():
		return kindFile, nil
	}
	return kindOther, nil
}

// dir makes the directory p and its parents, each with mode, and
// returns why it can't: a part of it is a link or not a directory.
func (a *applier) dir(p string, mode fs.FileMode) string {
	cur := ""
	for part := range strings.SplitSeq(p, "/") {
		cur = path.Join(cur, part)
		k, err := a.kindOf(cur)
		switch {
		case err != nil:
			return "reading " + cur + ": " + err.Error()
		case k == kindDir:
			continue
		case k == kindLink:
			return cur + " is a symbolic link, which isn't followed"
		case k != kindMissing:
			return cur + " isn't a directory"
		}
		if a.dry {
			a.planned[cur] = true
			continue
		}
		m := fs.FileMode(0o755)
		if cur == p {
			m = mode
		}
		if err := a.root.Mkdir(cur, m); err != nil && !errors.Is(err, fs.ErrExist) {
			return "making " + cur + ": " + err.Error()
		}
		// Mkdir's mode passes through the umask; the seed's is exact.
		_ = a.root.Chmod(cur, m)
		if k, _ := a.kindOf(cur); k != kindDir {
			return cur + " changed while the seed was written"
		}
	}
	return ""
}

// file writes the file p with mode and r's content, or notes why not.
// Only an error reading the seed fails it.
func (a *applier) file(p string, mode fs.FileMode, r io.Reader) error {
	drain := func() error { _, err := io.Copy(io.Discard, r); return err }
	if parent := path.Dir(p); parent != "." {
		if why := a.dir(parent, 0o755); why != "" {
			a.res.Skip(p, why)
			return drain()
		}
	}
	k, err := a.kindOf(p)
	if why := skipReason(k, err); why != "" {
		a.res.Skip(p, why)
		return drain()
	}
	replaced := k == kindFile && !a.written[p]
	if replaced && a.allow != nil && !a.allow[p] {
		a.res.Skip(p, "it wasn't in the preview, so it isn't overwritten; preview again to see it")
		return drain()
	}
	if a.dry {
		a.planned[p] = false
		a.markWritten(p)
		a.res.Wrote(p, replaced)
		if replaced {
			a.noteOverwrite(p)
		}
		return drain()
	}
	tmp := path.Join(path.Dir(p), tmpName())
	f, err := a.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		a.res.Skip(p, "writing: "+err.Error())
		return drain()
	}
	_, copyErr := io.Copy(f, r)
	a.clean(path.Dir(p), f)
	werr := f.Chmod(mode.Perm())
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if copyErr != nil {
		_ = a.root.Remove(tmp)
		return fmt.Errorf("reading the seed: %w", copyErr)
	}
	// What's at the path is checked again just before the rename: one
	// that became a link, a directory or anything else is left alone.
	if k2, err := a.kindOf(p); werr == nil && (err != nil || (k2 != kindMissing && k2 != kindFile)) {
		werr = errors.New("it changed while the seed was written")
	}
	if werr == nil {
		werr = a.root.Rename(tmp, p)
	}
	if werr != nil {
		_ = a.root.Remove(tmp)
		a.res.Skip(p, werr.Error())
		return nil
	}
	a.markWritten(p)
	a.res.Wrote(p, replaced)
	if replaced {
		a.noteOverwrite(p)
	}
	return nil
}

// clean removes from the folder dir, once in a run, the files that writes
// that were killed left there: those that are tmpStale older than now, a
// file just written there.
func (a *applier) clean(dir string, now *os.File) {
	if a.cleaned[dir] {
		return
	}
	if a.cleaned == nil {
		a.cleaned = map[string]bool{}
	}
	a.cleaned[dir] = true
	at, err := now.Stat()
	if err != nil {
		return
	}
	// Not blocking: a pipe put in the folder's place never holds it up.
	d, err := a.root.OpenFile(dir, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return
	}
	defer func() { _ = d.Close() }()
	names, _ := d.Readdirnames(-1)
	for _, name := range names {
		if !IsTemp(name) {
			continue
		}
		p := path.Join(dir, name)
		if fi, err := a.root.Lstat(p); err == nil && fi.Mode().IsRegular() && at.ModTime().Sub(fi.ModTime()) >= tmpStale {
			_ = a.root.Remove(p)
		}
	}
}

// noteOverwrite records a path overwritten.
func (a *applier) noteOverwrite(p string) {
	a.overwritten = append(a.overwritten, p)
	if a.overwrote != nil {
		a.overwrote(p)
	}
}

func (a *applier) markWritten(p string) {
	if a.written == nil {
		a.written = map[string]bool{}
	}
	a.written[p] = true
}

// skipReason is why a file isn't written over what's at its path.
func skipReason(k kind, err error) string {
	switch {
	case err != nil:
		return "reading it: " + err.Error()
	case k == kindLink:
		return "it is a symbolic link, which isn't followed"
	case k == kindDir:
		return "it is a directory"
	case k == kindOther:
		return "it isn't a regular file"
	}
	return ""
}
