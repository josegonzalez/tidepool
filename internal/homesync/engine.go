package homesync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/objstore"
)

// Op is an operation the Engine asks a Broker to presign: Op is one of
// objstore's operations, Key is relative to the home's prefix, Size is a
// PUT's length and After a listing's continuation token.
type Op struct {
	Op    string `json:"op"`
	Key   string `json:"key"`
	Size  int64  `json:"size,omitempty"`
	After string `json:"after,omitempty"`
	// HomeBytes is, on a PUT, the total size of the home the push
	// stores, which home.size caps.
	HomeBytes int64 `json:"home_bytes,omitempty"`
}

// Finishes reports whether op stores the manifest or deletes a blob, as a
// push does last. One that arrives late can undo part of the next push,
// where a blob's PUT can't.
func (op Op) Finishes() bool {
	return op.Op == objstore.OpDelete || op.Op == objstore.OpPut && op.Key == ManifestKey
}

// Signed is a presigned request, and the headers it must carry.
type Signed struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
}

// PresignOp presigns op on the home at prefix with c, for ttl. A blob's
// PUT signs the blob's SHA-256, its name, so object storage refuses a
// body that isn't the blob.
func PresignOp(c *objstore.Client, prefix string, op Op, ttl time.Duration) (Signed, error) {
	if op.Op == objstore.OpPut && op.Key != ManifestKey {
		u, h, err := c.PresignPut(prefix+op.Key, op.Size, strings.TrimPrefix(op.Key, BlobsPrefix), ttl)
		return Signed{Method: http.MethodPut, URL: u, Headers: h}, err
	}
	m, u, err := c.Presign(op.Op, prefix+op.Key, op.After, op.Size, ttl)
	return Signed{Method: m, URL: u}, err
}

// Broker presigns operations on the home's prefix, one Signed per Op,
// in order.
type Broker interface {
	Presign(ctx context.Context, ops []Op) ([]Signed, error)
}

// BrokerFunc is a Broker made of a function.
type BrokerFunc func(ctx context.Context, ops []Op) ([]Signed, error)

// Presign implements Broker.
func (f BrokerFunc) Presign(ctx context.Context, ops []Op) ([]Signed, error) { return f(ctx, ops) }

// Job operations.
const (
	OpRestore = "restore"
	OpPush    = "push"
)

// Job is one restore or push of a home.
type Job struct {
	Op string `json:"op"`
	// Root is the home's directory.
	Root string `json:"root"`
	// Excludes are the patterns the home leaves out.
	Excludes []string `json:"excludes,omitempty"`
	// MaxBytes caps a push's blobs (the template's home.size); 0 for no
	// cap.
	MaxBytes int64 `json:"max_bytes,omitempty"`
	// VMID is the server, named in the manifests it pushes.
	VMID string `json:"vm_id,omitempty"`
	// Final is a push made before the server stops or is terminated,
	// the last chance to store its home: a file that can't be read
	// while it is sent fails the push, rather than being left out of it
	// with a warning, so the server keeps what wasn't pushed.
	Final bool `json:"final,omitempty"`
	// Progress has the worker say that it gets on, about every
	// progressEvery while it does. Drive sets it with OnProgress.
	Progress bool `json:"progress,omitempty"`
	// OnProgress, on the agent's side, is called each time the worker
	// gets on.
	OnProgress func() `json:"-"`
	// Now is the clock of the agent, time.Now when nil.
	Now func() time.Time `json:"-"`
}

// Result is what a restore or push did.
type Result struct {
	// New is a restore of a home that has no manifest: it was never
	// pushed, so nothing is under its prefix (§7.9.2.1).
	New bool `json:"new,omitempty"`
	// Files and Bytes are the home's files and their blobs' total size.
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
	// Transferred is how many blobs went over the network, and Deleted
	// how many local paths a restore removed or blobs a push dropped.
	Transferred int `json:"transferred"`
	Deleted     int `json:"deleted"`
	// Warnings are files a push left out, such as one too large to
	// store or one that changed while it was read.
	Warnings []string `json:"warnings,omitempty"`
}

// batch is how many operations one Presign asks for.
const batch = 100

// maxWarnings bounds a result's warnings.
const maxWarnings = 20

// Engine restores and pushes one home. Run it as the home's owner.
type Engine struct {
	Job    Job
	Broker Broker
	// HTTP makes the presigned requests; a client with no overall
	// timeout when nil.
	HTTP *http.Client
	Now  func() time.Time
	// Progress, when set, is called as a push gets on: for each piece of
	// a file it reads, each piece of a request or an answer of object
	// storage and each path it looks at. It can be called from several goroutines.
	Progress func()

	match Matcher
}

// Run runs the job.
func (e *Engine) Run(ctx context.Context) (Result, error) {
	if e.HTTP == nil {
		e.HTTP = &http.Client{}
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	if !filepath.IsAbs(e.Job.Root) {
		return Result{}, fmt.Errorf("homesync: the home %q isn't an absolute path", e.Job.Root)
	}
	e.match = NewMatcher(e.Job.Excludes)
	switch e.Job.Op {
	case OpRestore:
		return e.restore(ctx)
	case OpPush:
		return e.push(ctx)
	}
	return Result{}, fmt.Errorf("homesync: unknown operation %q", e.Job.Op)
}

// progress calls Progress.
func (e *Engine) progress() {
	if e.Progress != nil {
		e.Progress()
	}
}

// presignOne presigns a single operation.
func (e *Engine) presignOne(ctx context.Context, op Op) (Signed, error) {
	s, err := e.Broker.Presign(ctx, []Op{op})
	if err != nil {
		return Signed{}, err
	}
	if len(s) != 1 {
		return Signed{}, errors.New("homesync: the broker answered the wrong number of URLs")
	}
	return s[0], nil
}

// presignAll presigns ops in batches.
func (e *Engine) presignAll(ctx context.Context, ops []Op) ([]Signed, error) {
	out := make([]Signed, 0, len(ops))
	for i := 0; i < len(ops); i += batch {
		part := ops[i:min(i+batch, len(ops))]
		s, err := e.Broker.Presign(ctx, part)
		if err != nil {
			return nil, err
		}
		if len(s) != len(part) {
			return nil, errors.New("homesync: the broker answered the wrong number of URLs")
		}
		out = append(out, s...)
	}
	return out, nil
}

// do makes a presigned request, with body of length size when body
// isn't nil, and returns the answer when it is a success. What it sends,
// and what is read of the answer, is progress.
func (e *Engine) do(ctx context.Context, s Signed, body io.Reader, size int64) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, s.Method, s.URL, body)
	if err != nil {
		return nil, fmt.Errorf("homesync: a presigned URL isn't valid: %w", err)
	}
	if body != nil {
		req.ContentLength = size
		req.Body = e.moving(req.Body)
		if again := req.GetBody; again != nil {
			// What the client sends again on a new connection.
			req.GetBody = func() (io.ReadCloser, error) {
				b, err := again()
				return e.moving(b), err
			}
		}
		if size == 0 {
			req.Body = http.NoBody
		}
	}
	for k, v := range s.Headers {
		req.Header.Set(k, v)
	}
	resp, err := e.HTTP.Do(req)
	if err != nil {
		// The URL holds a signature: keep it out of the error.
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}
		return nil, fmt.Errorf("homesync: object storage: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		return nil, &objstore.StatusError{Op: strings.ToLower(s.Method), Status: resp.StatusCode}
	}
	e.progress()
	resp.Body = e.moving(resp.Body)
	return resp, nil
}

// moving is a request's or an answer's body whose reads are progress.
func (e *Engine) moving(b io.ReadCloser) io.ReadCloser {
	return struct {
		io.Reader
		io.Closer
	}{progressReader{r: b, on: e.progress}, b}
}

// remoteManifest reads the home's manifest, errNoManifest when it has
// none.
func (e *Engine) remoteManifest(ctx context.Context) (Manifest, error) {
	s, err := e.presignOne(ctx, Op{Op: objstore.OpGet, Key: ManifestKey})
	if err != nil {
		return Manifest{}, err
	}
	resp, err := e.do(ctx, s, nil, 0)
	if objstore.IsNotFound(err) {
		return Manifest{}, errNoManifest
	}
	if err != nil {
		return Manifest{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	return ReadManifest(resp.Body)
}

// localState reads the manifest the Engine last restored or pushed; an
// empty one when there is none or it can't be read.
func (e *Engine) localState() map[string]Entry {
	out := map[string]Entry{}
	b, err := os.ReadFile(filepath.Join(e.Job.Root, StateFile))
	if err != nil {
		return out
	}
	var m Manifest
	if json.Unmarshal(b, &m) != nil || m.Check() != nil {
		return out
	}
	for _, en := range m.Entries {
		out[en.Path] = en
	}
	return out
}

// saveState records m as the home's last synced manifest.
func (e *Engine) saveState(m Manifest) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := filepath.Join(e.Job.Root, StateFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("homesync: saving the sync state: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(e.Job.Root, StateFile)); err != nil {
		return fmt.Errorf("homesync: saving the sync state: %w", err)
	}
	return nil
}

// abs is the local path of a home-relative path.
func (e *Engine) abs(rel string) string { return filepath.Join(e.Job.Root, filepath.FromSlash(rel)) }

// restore makes the home match its manifest: it writes each directory,
// link and file that differs, and removes the paths the last synced
// manifest had that the new one doesn't. Paths the home excludes are
// left alone, and so are local paths no manifest named.
func (e *Engine) restore(ctx context.Context) (Result, error) {
	var res Result
	m, err := e.remoteManifest(ctx)
	if errors.Is(err, errNoManifest) {
		res.New = true
		return res, e.saveState(Manifest{Version: ManifestVersion, PushedAt: e.Now().UTC()})
	}
	if err != nil {
		return res, err
	}
	m.Sort()
	if err := os.MkdirAll(e.Job.Root, 0o700); err != nil {
		return res, fmt.Errorf("homesync: making the home: %w", err)
	}
	old := e.localState()
	var fetch, dirs []Entry
	remote := map[string]bool{}
	for _, en := range m.Entries {
		remote[en.Path] = true
		if e.match.Excluded(en.Path, en.Type == TypeDir) || seedTemp(en.Path, en.Type == TypeDir) {
			continue
		}
		switch en.Type {
		case TypeDir:
			if err := e.restoreDir(en); err != nil {
				return res, err
			}
			dirs = append(dirs, en)
		case TypeSymlink:
			if err := e.restoreLink(en); err != nil {
				return res, err
			}
		case TypeFile:
			res.Files++
			if !e.sameFile(en) {
				fetch = append(fetch, en)
			}
		}
	}
	res.Bytes = m.Bytes()
	if err := e.fetch(ctx, fetch); err != nil {
		return res, err
	}
	res.Transferred = len(fetch)
	res.Deleted = e.removeGone(old, remote)
	// Directory modes go on last, deepest first, so a read-only one (as
	// Go's module cache makes) is filled first.
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chmod(e.abs(dirs[i].Path), fs.FileMode(dirs[i].Mode&0o777)); err != nil {
			return res, fmt.Errorf("homesync: restoring %s: %w", dirs[i].Path, err)
		}
	}
	return res, e.saveState(m)
}

// sameFile reports whether the local file is already the entry's: a
// regular file of its size and time.
func (e *Engine) sameFile(en Entry) bool {
	fi, err := os.Lstat(e.abs(en.Path))
	return err == nil && fi.Mode().IsRegular() && fi.Size() == en.Size && fi.ModTime().UnixNano() == en.MTime &&
		uint32(fi.Mode().Perm()) == en.Mode&0o777
}

// clear removes what is at p unless it is of the kind keep says.
func clearPath(p string, keep func(fs.FileInfo) bool) error {
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if keep(fi) {
		return nil
	}
	return os.RemoveAll(p)
}

func (e *Engine) restoreDir(en Entry) error {
	p := e.abs(en.Path)
	if err := clearPath(p, func(fi fs.FileInfo) bool { return fi.IsDir() }); err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	if err := os.MkdirAll(p, 0o700); err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	// Writable by its owner until restore sets its mode last.
	if err := os.Chmod(p, fs.FileMode(en.Mode&0o777|0o700)); err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	return nil
}

func (e *Engine) restoreLink(en Entry) error {
	p := e.abs(en.Path)
	if t, err := os.Readlink(p); err == nil && t == en.Target {
		return nil
	}
	if err := clearPath(p, func(fs.FileInfo) bool { return false }); err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	if err := os.Symlink(en.Target, p); err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	return nil
}

// fetch downloads the entries' blobs into place.
func (e *Engine) fetch(ctx context.Context, list []Entry) error {
	ops := make([]Op, len(list))
	for i, en := range list {
		ops[i] = Op{Op: objstore.OpGet, Key: BlobKey(en.Hash)}
	}
	for i := 0; i < len(list); i += batch {
		part := list[i:min(i+batch, len(list))]
		// Presigned just before use, so the URLs don't expire meanwhile.
		signed, err := e.presignAll(ctx, ops[i:i+len(part)])
		if err != nil {
			return err
		}
		for j, en := range part {
			if err := e.fetchOne(ctx, en, signed[j]); err != nil {
				return err
			}
		}
	}
	return nil
}

// fetchOne downloads one file's blob next to it, checks its size and
// hash, and moves it into place with the entry's mode and time.
func (e *Engine) fetchOne(ctx context.Context, en Entry, s Signed) error {
	p := e.abs(en.Path)
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	resp, err := e.do(ctx, s, nil, 0)
	if err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	tmp, err := os.CreateTemp(dir, ".tidepool-sync-*")
	if err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, en.Size+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	if n != en.Size || hex.EncodeToString(h.Sum(nil)) != en.Hash {
		return fmt.Errorf("homesync: restoring %s: its blob doesn't match the manifest", en.Path)
	}
	if err := os.Chmod(tmp.Name(), fs.FileMode(en.Mode&0o777)); err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	t := time.Unix(0, en.MTime)
	if err := os.Chtimes(tmp.Name(), t, t); err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	if err := clearPath(p, func(fi fs.FileInfo) bool { return !fi.IsDir() }); err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return fmt.Errorf("homesync: restoring %s: %w", en.Path, err)
	}
	return nil
}

// removeGone removes the paths old had that remote doesn't and the
// home doesn't exclude, deepest first, a directory only when empty, and
// reports how many it removed.
func (e *Engine) removeGone(old map[string]Entry, remote map[string]bool) int {
	var gone []Entry
	for p, en := range old {
		if !remote[p] && !e.match.Excluded(p, en.Type == TypeDir) {
			gone = append(gone, en)
		}
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i].Path > gone[j].Path })
	n := 0
	for _, en := range gone {
		if removeIn(e.abs(en.Path)) == nil {
			n++
		}
	}
	return n
}

// removeIn removes p, making its directory writable by its owner for
// the while when it isn't.
func removeIn(p string) error {
	err := os.Remove(p)
	if !errors.Is(err, fs.ErrPermission) {
		return err
	}
	dir := filepath.Dir(p)
	fi, serr := os.Stat(dir)
	if serr != nil || fi.Mode().Perm()&0o300 == 0o300 {
		return err
	}
	if err := os.Chmod(dir, fi.Mode().Perm()|0o300); err != nil {
		return err
	}
	err = os.Remove(p)
	if cerr := os.Chmod(dir, fi.Mode().Perm()); err == nil {
		err = cerr
	}
	return err
}

// scan walks the home, leaving out excluded paths and what isn't a
// directory, regular file or link, and returns its entries, reusing old
// hashes of files whose size, time and mode haven't changed. Files too
// large to store are left out with a warning.
func (e *Engine) scan(old map[string]Entry, warn func(string)) ([]Entry, error) {
	var out []Entry
	err := filepath.WalkDir(e.Job.Root, func(p string, d fs.DirEntry, err error) error {
		e.progress()
		if err != nil {
			if p == e.Job.Root {
				return err
			}
			warn(fmt.Sprintf("%s couldn't be read: %v", rel(e.Job.Root, p), unwrapPath(err)))
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if p == e.Job.Root {
			return nil
		}
		r := rel(e.Job.Root, p)
		if e.match.Excluded(r, d.IsDir()) || strings.HasPrefix(path.Base(r), ".tidepool-sync-") || seedTemp(r, d.IsDir()) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		en := Entry{Path: r, Mode: uint32(fi.Mode().Perm()), MTime: fi.ModTime().UnixNano()}
		switch {
		case fi.IsDir():
			en.Type = TypeDir
		case fi.Mode()&fs.ModeSymlink != 0:
			t, err := os.Readlink(p)
			if err != nil || t == "" {
				return nil
			}
			en.Type, en.Target = TypeSymlink, t
		case fi.Mode().IsRegular():
			if fi.Size() > MaxObject {
				warn(fmt.Sprintf("%s is %s, over the %s a file can be", r, config.FormatSize(fi.Size()), config.FormatSize(MaxObject)))
				return nil
			}
			en.Type, en.Size = TypeFile, fi.Size()
			if o, ok := old[r]; ok && o.Type == TypeFile && o.Size == en.Size && o.MTime == en.MTime && o.Mode == en.Mode {
				en.Hash = o.Hash
			}
		default:
			return nil
		}
		out = append(out, en)
		return nil
	})
	return out, err
}

// seedTemp reports whether p is a file a write of the home seed or of the
// secrets that was killed left (homeseed.IsTemp): it may hold a part of a
// secret, so it is never stored, and one an older agent stored never
// restored.
func seedTemp(p string, dir bool) bool { return !dir && homeseed.IsTemp(path.Base(p)) }

// rel is p relative to root, slash-separated.
func rel(root, p string) string {
	r, err := filepath.Rel(root, p)
	if err != nil {
		return p
	}
	return filepath.ToSlash(r)
}

// unwrapPath drops the path from a *fs.PathError.
func unwrapPath(err error) error {
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		return pe.Err
	}
	return err
}

// hashFile returns a file's SHA-256 and size.
func (e *Engine) hashFile(p string) (string, int64, error) {
	f, err := os.Open(p) //nolint:gosec // G304: a file under the home the worker syncs, as its owner
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, progressReader{r: f, on: e.progress})
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// progressReader calls on for each read that returned something.
type progressReader struct {
	r  io.Reader
	on func()
}

func (p progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.on()
	}
	return n, err
}

// listBlobs lists the blobs under the home's prefix.
func (e *Engine) listBlobs(ctx context.Context) (map[string]bool, error) {
	out := map[string]bool{}
	after := ""
	for {
		s, err := e.presignOne(ctx, Op{Op: objstore.OpList, Key: BlobsPrefix, After: after})
		if err != nil {
			return nil, err
		}
		resp, err := e.do(ctx, s, nil, 0)
		if err != nil {
			return nil, err
		}
		page, err := objstore.ParseList(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		for _, o := range page.Contents {
			// Keys come back whole: the blob's hash is their last part.
			out[path.Base(o.Key)] = true
		}
		if !page.IsTruncated || page.NextContinuationToken == "" || page.NextContinuationToken == after {
			return out, nil
		}
		after = page.NextContinuationToken
	}
}

// push stores the home: it hashes what changed since the last sync,
// uploads the blobs object storage doesn't have, replaces the manifest,
// and then drops the blobs neither it nor the manifest before it names.
func (e *Engine) push(ctx context.Context) (Result, error) {
	var res Result
	warn := func(w string) {
		if len(res.Warnings) < maxWarnings {
			res.Warnings = append(res.Warnings, w)
		}
	}
	prev, err := e.remoteManifest(ctx)
	if err != nil && !errors.Is(err, errNoManifest) {
		return res, err
	}
	prevEntries := map[string]Entry{}
	for _, en := range prev.Entries {
		prevEntries[en.Path] = en
	}
	old := e.localState()
	entries, err := e.scan(old, warn)
	if err != nil {
		return res, fmt.Errorf("homesync: reading the home: %w", err)
	}
	for i := range entries {
		en := &entries[i]
		if en.Type != TypeFile || en.Hash != "" {
			continue
		}
		h, n, err := e.hashFile(e.abs(en.Path))
		if err != nil || n != en.Size {
			warn(fmt.Sprintf("%s changed or went while it was read; the next push takes it", en.Path))
			en.Type = ""
			continue
		}
		en.Hash = h
	}
	m := Manifest{Version: ManifestVersion, VMID: e.Job.VMID, PushedAt: e.Now().UTC()}
	for _, en := range entries {
		if en.Type != "" {
			m.Entries = append(m.Entries, en)
		}
	}
	m.Sort()
	if e.Job.MaxBytes > 0 && m.Bytes() > e.Job.MaxBytes {
		return res, fmt.Errorf("homesync: the home holds %s, over its %s size; add excludes or remove files",
			config.FormatSize(m.Bytes()), config.FormatSize(e.Job.MaxBytes))
	}
	have, err := e.listBlobs(ctx)
	if err != nil {
		return res, err
	}
	if err := e.upload(ctx, &m, have, prevEntries, warn, &res); err != nil {
		return res, err
	}
	body, err := json.Marshal(m)
	if err != nil {
		return res, err
	}
	s, err := e.presignOne(ctx, Op{Op: objstore.OpPut, Key: ManifestKey, Size: int64(len(body)), HomeBytes: m.Bytes()})
	if err != nil {
		return res, err
	}
	resp, err := e.do(ctx, s, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return res, fmt.Errorf("homesync: storing the manifest: %w", err)
	}
	_ = resp.Body.Close()
	if err := e.saveState(m); err != nil {
		return res, err
	}
	for _, en := range m.Entries {
		if en.Type == TypeFile {
			res.Files++
		}
	}
	res.Bytes = m.Bytes()
	res.Deleted = e.dropBlobs(ctx, have, m, prev)
	return res, nil
}

// upload stores the manifest's blobs that aren't in have. A file that
// changed or couldn't be read while it was sent is left out of m, or
// keeps its entry of the manifest before, with a warning; its blob is
// deleted.
func (e *Engine) upload(ctx context.Context, m *Manifest, have map[string]bool, prev map[string]Entry, warn func(string),
	res *Result) error {
	want := map[string]Entry{}
	for _, en := range m.Entries {
		if en.Type == TypeFile && !have[en.Hash] {
			if _, ok := want[en.Hash]; !ok {
				want[en.Hash] = en
			}
		}
	}
	list := make([]Entry, 0, len(want))
	for _, en := range want {
		list = append(list, en)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path })
	// The blobs left out, with why.
	bad := map[string]string{}
	for i := 0; i < len(list); i += batch {
		part := list[i:min(i+batch, len(list))]
		ops := make([]Op, len(part))
		for j, en := range part {
			ops[j] = Op{Op: objstore.OpPut, Key: BlobKey(en.Hash), Size: en.Size, HomeBytes: m.Bytes()}
		}
		signed, err := e.presignAll(ctx, ops)
		if err != nil {
			return err
		}
		for j, en := range part {
			why, err := e.uploadOne(ctx, en, ops[j:], signed[j:])
			if err != nil {
				return err
			}
			if why != "" {
				bad[en.Hash] = why
				continue
			}
			res.Transferred++
		}
	}
	if len(bad) == 0 {
		return nil
	}
	var dels []Op
	for h := range bad {
		dels = append(dels, Op{Op: objstore.OpDelete, Key: BlobKey(h)})
	}
	sort.Slice(dels, func(i, j int) bool { return dels[i].Key < dels[j].Key })
	if signed, err := e.presignAll(ctx, dels); err == nil {
		for _, s := range signed {
			if resp, err := e.do(ctx, s, nil, 0); err == nil {
				_ = resp.Body.Close()
			}
		}
	}
	kept := m.Entries[:0]
	for _, en := range m.Entries {
		if en.Type == TypeFile && bad[en.Hash] != "" {
			warn(fmt.Sprintf("%s %s; the next push takes it", en.Path, bad[en.Hash]))
			if p, ok := prev[en.Path]; ok && p.Type == TypeFile {
				kept = append(kept, p)
			}
			continue
		}
		kept = append(kept, en)
	}
	m.Entries = kept
	return nil
}

// errShortUpload is an upload object storage took without its whole body.
var errShortUpload = errors.New("object storage answered before the file was sent")

// uploadOne sends one file as its blob, with the first of signed, which
// are the URLs of ops: the file's and those of the batch after it. It
// returns why the file is left out of the push when what it read wasn't
// the blob (the file changed since it was hashed, went, or couldn't be
// read; a final push fails on a file it can't read instead, at once).
// Any other failure of the upload is an error, which fails the push,
// after at most two more tries: one with new URLs when object
// storage refuses the file's (403), as its URL may have expired while
// the files before it went, which signs the rest of the batch's again
// too, and one when the upload failed before any of the file was read,
// so nothing of it was sent.
func (e *Engine) uploadOne(ctx context.Context, en Entry, ops []Op, signed []Signed) (string, error) {
	var resigned, resent bool
	for {
		why, n, err := e.send(ctx, en, signed[0])
		if err == nil {
			return why, nil
		}
		se, refused := errors.AsType[*objstore.StatusError](err)
		switch {
		case ctx.Err() != nil || errors.Is(err, errUnreadable):
			return "", fmt.Errorf("homesync: pushing %s: %w", en.Path, err)
		case refused && se.Status == http.StatusForbidden && !resigned:
			resigned = true
			fresh, perr := e.presignAll(ctx, ops)
			if perr != nil {
				return "", perr
			}
			copy(signed, fresh)
		case n == 0 && !resent:
			resent = true
		default:
			return "", fmt.Errorf("homesync: pushing %s: %w", en.Path, err)
		}
	}
}

// whyChanged is why a file that changed since it was hashed is left out
// of a push.
const whyChanged = "changed while it was pushed"

// errUnreadable is a file a final push couldn't read while it sent it.
var errUnreadable = errors.New("the file couldn't be read")

// send makes one upload of a file as its blob. It returns why the file
// is left out of the push, if it is, and otherwise the upload's error,
// with how much of the file was read for it.
func (e *Engine) send(ctx context.Context, en Entry, s Signed) (string, int64, error) {
	f, err := os.Open(e.abs(en.Path))
	if err != nil {
		return whyChanged, 0, nil
	}
	defer func() { _ = f.Close() }()
	body := &hashingReader{r: io.LimitReader(f, en.Size), h: sha256.New()}
	resp, err := e.do(ctx, s, body, en.Size)
	if resp != nil {
		_ = resp.Body.Close()
	}
	// The transport can still be reading the body after the request
	// ends, when it failed or was answered early: stop it first.
	n, sum, ended, rerr := body.stop()
	if rerr != nil && e.Job.Final {
		// Nothing pushes the file later: the push fails, and the server
		// keeps its changes.
		return "", n, fmt.Errorf("%w (%w)", errUnreadable, unwrapPath(rerr))
	}
	if rerr != nil {
		// The file can't be read any more: the push goes on without it,
		// as without one that changed, and the next push takes it.
		return fmt.Sprintf("couldn't be read while it was pushed (%v)", unwrapPath(rerr)), n, nil
	}
	if (ended || n == en.Size) && (n != en.Size || sum != en.Hash) {
		// The file changed since it was hashed: short, so the request
		// couldn't be sent whole, or refused by its signed checksum.
		return whyChanged, n, nil
	}
	if err == nil && n != en.Size {
		err = errShortUpload
	}
	return "", n, err
}

// errReaderStopped is a read of a hashingReader after its stop.
var errReaderStopped = errors.New("homesync: the upload has ended")

// hashingReader hashes and counts what is read through it, until it is
// stopped. Its reader may be another goroutine than the one stopping it.
type hashingReader struct {
	mu      sync.Mutex
	r       io.Reader
	h       hash.Hash
	n       int64
	ended   bool
	stopped bool
	// err is the error, other than its end, that a read of r failed with.
	err error
}

func (r *hashingReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return 0, errReaderStopped
	}
	n, err := r.r.Read(p)
	r.h.Write(p[:n])
	r.n += int64(n)
	switch {
	case err == io.EOF:
		r.ended = true
	case err != nil && r.err == nil:
		r.err = err
	}
	return n, err
}

// stop ends the reading: later reads fail. It returns how much was
// read, its hash, whether the reader was read to its end, and the error
// a read failed with, if one did.
func (r *hashingReader) stop() (int64, string, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
	return r.n, hex.EncodeToString(r.h.Sum(nil)), r.ended, r.err
}

// dropBlobs deletes the blobs in have that neither m nor prev names, so
// a server still restoring prev finds its blobs, and reports how many it
// deleted. A failure leaves the rest for the next push.
func (e *Engine) dropBlobs(ctx context.Context, have map[string]bool, m, prev Manifest) int {
	keep := m.Hashes()
	for h := range prev.Hashes() {
		keep[h] = 0
	}
	var ops []Op
	for h := range have {
		if _, ok := keep[h]; !ok && hashRE.MatchString(h) {
			ops = append(ops, Op{Op: objstore.OpDelete, Key: BlobKey(h)})
		}
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].Key < ops[j].Key })
	n := 0
	for i := 0; i < len(ops); i += batch {
		signed, err := e.presignAll(ctx, ops[i:min(i+batch, len(ops))])
		if err != nil {
			return n
		}
		for _, s := range signed {
			resp, err := e.do(ctx, s, nil, 0)
			if err != nil {
				continue
			}
			_ = resp.Body.Close()
			n++
		}
	}
	return n
}
