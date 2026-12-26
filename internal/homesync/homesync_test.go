package homesync_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
)

const prefix = "tp/homes/u1/"

// store is a fake bucket and a broker presigning for prefix.
type store struct {
	fake   *objstoretest.Fake
	client *objstore.Client
	// http makes the store's presigned requests on connections of its
	// own (objstoretest.Fake.HTTP).
	http *http.Client
	// before, when set, runs before each batch is presigned.
	before func(ops []homesync.Op) error
	calls  int
}

func newStore(t *testing.T) *store {
	t.Helper()
	f := objstoretest.New(t, nil)
	c, err := objstore.New(f.Config(), nil, f.HTTP())
	if err != nil {
		t.Fatal(err)
	}
	return &store{fake: f, client: c, http: f.HTTP()}
}

// engine is an Engine that runs job with b, over the store's connections.
func (s *store) engine(job homesync.Job, b homesync.Broker) *homesync.Engine {
	return &homesync.Engine{Job: job, Broker: b, HTTP: s.http}
}

func (s *store) Presign(_ context.Context, ops []homesync.Op) ([]homesync.Signed, error) {
	s.calls++
	if s.before != nil {
		if err := s.before(ops); err != nil {
			return nil, err
		}
	}
	out := make([]homesync.Signed, len(ops))
	for i, op := range ops {
		if err := homesync.CheckOp(op); err != nil {
			return nil, err
		}
		signed, err := homesync.PresignOp(s.client, prefix, op, time.Minute)
		if err != nil {
			return nil, err
		}
		out[i] = signed
	}
	return out, nil
}

func run(t *testing.T, s *store, op, root string, excludes []string, maxBytes int64) (homesync.Result, error) {
	t.Helper()
	return s.engine(homesync.Job{Op: op, Root: root, Excludes: excludes, MaxBytes: maxBytes, VMID: "vm1"}, s).Run(context.Background())
}

func write(t *testing.T, root, rel, body string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	//exectest:never-run a file to sync.
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	//exectest:never-run a file to sync.
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("reading %s: %v", rel, err)
	}
	return string(b)
}

func exists(root, rel string) bool {
	_, err := os.Lstat(filepath.Join(root, rel))
	return err == nil
}

func TestMatcher(t *testing.T) {
	t.Parallel()
	m := homesync.NewMatcher([]string{"~/.cache", "node_modules", "*.log", "build/", "~/work/tmp", "/abs", "!neg"})
	for path, want := range map[string]bool{
		".cache":                  true,
		".cache/x/y":              true,
		"a/.cache":                false,
		"node_modules":            true,
		"src/app/node_modules/x":  true,
		"x.log":                   true,
		"logs/x.log":              true,
		"build":                   true, // as a directory, below
		"work/tmp/a":              true,
		"tmp":                     false,
		"src/main.go":             false,
		homesync.StateFile:        true,
		"abs":                     false,
		"neg":                     false,
		"src/build/out.o":         true,
		"work/tmp2":               false,
		"src/node_modules_backup": false,
	} {
		dir := path == "build"
		if got := m.Excluded(path, dir); got != want {
			t.Errorf("Excluded(%q) = %v, want %v", path, got, want)
		}
	}
	if m.Excluded("build", false) {
		t.Error("build/ matched a file")
	}
}

func TestExcludes(t *testing.T) {
	t.Parallel()
	var set config.TemplateSettings
	set.Home.Excludes = []string{"~/.cache", "node_modules"}
	got := homesync.Excludes(set, []string{"node_modules", "*.iso"})
	if !slices.Equal(got, []string{"~/.cache", "node_modules", "*.iso"}) {
		t.Errorf("Excludes = %v", got)
	}
}

func TestPrefixAndKeys(t *testing.T) {
	t.Parallel()
	if got := homesync.Prefix("/tidepool/", "u1"); got != "tidepool/homes/u1/" {
		t.Errorf("Prefix = %s", got)
	}
	if got := homesync.Prefix("", "u1"); got != "homes/u1/" {
		t.Errorf("Prefix empty = %s", got)
	}
	hash := strings.Repeat("a", 64)
	ok := []homesync.Op{
		{Op: objstore.OpGet, Key: homesync.ManifestKey},
		{Op: objstore.OpPut, Key: homesync.ManifestKey, Size: 10},
		{Op: objstore.OpHead, Key: homesync.BlobKey(hash)},
		{Op: objstore.OpDelete, Key: homesync.BlobKey(hash)},
		{Op: objstore.OpList, Key: homesync.BlobsPrefix},
	}
	for _, op := range ok {
		if err := homesync.CheckOp(op); err != nil {
			t.Errorf("CheckOp(%v) = %v", op, err)
		}
	}
	bad := []homesync.Op{
		{Op: objstore.OpDelete, Key: homesync.ManifestKey},
		{Op: objstore.OpList, Key: ""},
		{Op: objstore.OpGet, Key: "../u2/manifest.json"},
		{Op: objstore.OpGet, Key: "blobs/xyz"},
		{Op: objstore.OpPut, Key: homesync.BlobKey(hash), Size: -1},
		{Op: objstore.OpPut, Key: homesync.BlobKey(hash), Size: homesync.MaxObject + 1},
		{Op: "POST", Key: homesync.BlobKey(hash)},
	}
	for _, op := range bad {
		if err := homesync.CheckOp(op); err == nil {
			t.Errorf("CheckOp(%v) took it", op)
		}
	}
	if !(homesync.Op{Op: objstore.OpPut}).Writes() || (homesync.Op{Op: objstore.OpGet}).Writes() {
		t.Error("Writes is wrong")
	}
}

func TestManifestCheck(t *testing.T) {
	t.Parallel()
	hash := strings.Repeat("b", 64)
	for name, m := range map[string]homesync.Manifest{
		"version": {Version: 2},
		"abs":     {Version: 1, Entries: []homesync.Entry{{Path: "/etc", Type: "dir"}}},
		"dotdot":  {Version: 1, Entries: []homesync.Entry{{Path: "../x", Type: "dir"}}},
		"unclean": {Version: 1, Entries: []homesync.Entry{{Path: "a//b", Type: "dir"}}},
		"dup":     {Version: 1, Entries: []homesync.Entry{{Path: "a", Type: "dir"}, {Path: "a", Type: "dir"}}},
		"nohash":  {Version: 1, Entries: []homesync.Entry{{Path: "a", Type: "file"}}},
		"notgt":   {Version: 1, Entries: []homesync.Entry{{Path: "a", Type: "symlink"}}},
		"type":    {Version: 1, Entries: []homesync.Entry{{Path: "a", Type: "fifo"}}},
		"underlink": {Version: 1, Entries: []homesync.Entry{{Path: "a", Type: "symlink", Target: "/etc"},
			{Path: "a/passwd", Type: "file", Hash: hash}}},
	} {
		if err := m.Check(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := homesync.ReadManifest(strings.NewReader("{")); err == nil {
		t.Error("bad JSON read")
	}
	if _, err := homesync.ReadManifest(strings.NewReader(`{"version":3}`)); err == nil {
		t.Error("bad version read")
	}
}

// TestPushRestore pushes a home and restores it elsewhere.
func TestPushRestore(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	src := t.TempDir()
	write(t, src, "a.txt", "alpha", 0o644)
	write(t, src, "bin/run.sh", "#!/bin/sh", 0o755)
	write(t, src, "same1", "dup", 0o600)
	write(t, src, "same2", "dup", 0o600)
	write(t, src, ".cache/big", "cached", 0o644)
	write(t, src, "proj/node_modules/x/index.js", "nm", 0o644)
	if err := os.Mkdir(filepath.Join(src, "empty"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.txt", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	ex := []string{"~/.cache", "node_modules"}
	res, err := run(t, s, homesync.OpPush, src, ex, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 4 || res.Bytes != int64(len("alpha")+len("#!/bin/sh")+len("dup")) || res.Transferred != 3 {
		t.Errorf("push = %+v", res)
	}
	if len(s.fake.Keys(prefix+"blobs/")) != 3 {
		t.Errorf("blobs = %v", s.fake.Keys(prefix))
	}

	dst := t.TempDir()
	write(t, dst, "untracked", "mine", 0o644)
	res, err = run(t, s, homesync.OpRestore, dst, ex, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.New || res.Files != 4 || res.Transferred != 4 {
		t.Errorf("restore = %+v", res)
	}
	if read(t, dst, "a.txt") != "alpha" || read(t, dst, "same2") != "dup" || read(t, dst, "untracked") != "mine" {
		t.Error("the files weren't restored")
	}
	fi, err := os.Stat(filepath.Join(dst, "bin/run.sh"))
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("run.sh = %v %v", fi, err)
	}
	src1, _ := os.Stat(filepath.Join(src, "a.txt"))
	dst1, _ := os.Stat(filepath.Join(dst, "a.txt"))
	if !src1.ModTime().Equal(dst1.ModTime()) {
		t.Errorf("mtime %v != %v", dst1.ModTime(), src1.ModTime())
	}
	if fi, err := os.Stat(filepath.Join(dst, "empty")); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o750 {
		t.Errorf("empty dir = %v %v", fi, err)
	}
	if tgt, err := os.Readlink(filepath.Join(dst, "link")); err != nil || tgt != "a.txt" {
		t.Errorf("link = %q %v", tgt, err)
	}
	if exists(dst, ".cache") || exists(dst, "proj/node_modules") {
		t.Error("an excluded path was restored")
	}

	// A restore again changes nothing.
	res, err = run(t, s, homesync.OpRestore, dst, ex, 0)
	if err != nil || res.Transferred != 0 {
		t.Errorf("second restore = %+v %v", res, err)
	}

	// The source changes: one file edited, one removed, one added. Only
	// the new blob is sent, and the removed file's blob stays while the
	// manifest before names it.
	write(t, src, "a.txt", "alpha2", 0o644)
	if err := os.Remove(filepath.Join(src, "same1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(src, "same2")); err != nil {
		t.Fatal(err)
	}
	res, err = run(t, s, homesync.OpPush, src, ex, 0)
	if err != nil || res.Transferred != 1 || res.Deleted != 0 {
		t.Errorf("second push = %+v %v", res, err)
	}
	// A third push drops the blobs neither manifest names.
	res, err = run(t, s, homesync.OpPush, src, ex, 0)
	if err != nil || res.Transferred != 0 || res.Deleted != 2 {
		t.Errorf("third push = %+v %v", res, err)
	}

	// The restore takes the edit, removes the tracked files that went,
	// and keeps the untracked one.
	res, err = run(t, s, homesync.OpRestore, dst, ex, 0)
	if err != nil {
		t.Fatal(err)
	}
	if read(t, dst, "a.txt") != "alpha2" || exists(dst, "same1") || !exists(dst, "untracked") || res.Deleted != 2 {
		t.Errorf("restore after changes: %+v", res)
	}
}

func TestRestoreNew(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	dst := t.TempDir()
	res, err := run(t, s, homesync.OpRestore, dst, nil, 0)
	if err != nil || !res.New {
		t.Fatalf("restore = %+v %v", res, err)
	}
	if !exists(dst, homesync.StateFile) {
		t.Error("no state saved")
	}
}

func TestRestoreReplacesKinds(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	src := t.TempDir()
	write(t, src, "was-dir", "now a file", 0o644)
	write(t, src, "was-file/inner", "x", 0o644)
	if err := os.Symlink("elsewhere", filepath.Join(src, "lnk")); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	write(t, dst, "was-dir/old", "old", 0o644)
	write(t, dst, "was-file", "old", 0o644)
	write(t, dst, "lnk", "a file where a link goes", 0o644)
	if _, err := run(t, s, homesync.OpRestore, dst, nil, 0); err != nil {
		t.Fatal(err)
	}
	if read(t, dst, "was-dir") != "now a file" || read(t, dst, "was-file/inner") != "x" {
		t.Error("kinds weren't replaced")
	}
	if tgt, _ := os.Readlink(filepath.Join(dst, "lnk")); tgt != "elsewhere" {
		t.Errorf("lnk = %q", tgt)
	}
}

func TestPushTooLarge(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	src := t.TempDir()
	write(t, src, "a", "0123456789", 0o644)
	if _, err := run(t, s, homesync.OpPush, src, nil, 5); err == nil || !strings.Contains(err.Error(), "over its") {
		t.Errorf("push = %v", err)
	}
	if len(s.fake.Keys(prefix)) != 0 {
		t.Error("a push over its size stored something")
	}
}

func TestRestoreBadBlob(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	src := t.TempDir()
	write(t, src, "a", "good", 0o644)
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err != nil {
		t.Fatal(err)
	}
	for _, k := range s.fake.Keys(prefix + "blobs/") {
		s.fake.Put(k, []byte("evil"))
	}
	if _, err := run(t, s, homesync.OpRestore, t.TempDir(), nil, 0); err == nil || !strings.Contains(err.Error(), "doesn't match") {
		t.Errorf("restore = %v", err)
	}
	s.fake.Put(prefix+homesync.ManifestKey, []byte(`{"version":1,"entries":[{"path":"/etc","type":"dir"}]}`))
	if _, err := run(t, s, homesync.OpRestore, t.TempDir(), nil, 0); err == nil {
		t.Error("a bad manifest restored")
	}
}

// TestPushChangedDuringUpload edits a file between its hash and its
// upload: the blob is dropped and the file keeps its entry from before.
func TestPushChangedDuringUpload(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	src := t.TempDir()
	write(t, src, "a", "v1", 0o644)
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err != nil {
		t.Fatal(err)
	}
	write(t, src, "a", "v2", 0o644)
	write(t, src, "b", "bee", 0o644)
	s.before = func(ops []homesync.Op) error {
		if ops[0].Op == objstore.OpPut && ops[0].Key != homesync.ManifestKey {
			write(t, src, "a", "v3", 0o644)
			write(t, src, "b", "bxx", 0o644)
		}
		return nil
	}
	res, err := run(t, s, homesync.OpPush, src, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 2 || res.Files != 1 {
		t.Errorf("push = %+v", res)
	}
	s.before = nil
	dst := t.TempDir()
	if _, err := run(t, s, homesync.OpRestore, dst, nil, 0); err != nil {
		t.Fatal(err)
	}
	if read(t, dst, "a") != "v1" || exists(dst, "b") {
		t.Error("a changed file's new blob was used")
	}
	// The next push takes them.
	res, err = run(t, s, homesync.OpPush, src, nil, 0)
	if err != nil || len(res.Warnings) != 0 || res.Files != 2 {
		t.Errorf("next push = %+v %v", res, err)
	}
}

func TestEngineErrors(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	if _, err := run(t, s, "mirror", t.TempDir(), nil, 0); err == nil {
		t.Error("an unknown op ran")
	}
	if _, err := run(t, s, homesync.OpPush, "relative", nil, 0); err == nil {
		t.Error("a relative root ran")
	}
	if _, err := run(t, s, homesync.OpPush, filepath.Join(t.TempDir(), "missing"), nil, 0); err == nil {
		t.Error("a missing home pushed")
	}
	s.before = func([]homesync.Op) error { return errors.New("not the lease holder") }
	if _, err := run(t, s, homesync.OpPush, t.TempDir(), nil, 0); err == nil || !strings.Contains(err.Error(), "lease") {
		t.Errorf("push = %v", err)
	}
	s.before = nil
	s.fake.Fail = func(r *http.Request) int {
		if r.Method == http.MethodPut {
			return http.StatusInternalServerError
		}
		return 0
	}
	src := t.TempDir()
	write(t, src, "a", "x", 0o644)
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err == nil {
		t.Error("a failing PUT pushed")
	}
	s.fake.Fail = func(*http.Request) int { return http.StatusForbidden }
	if _, err := run(t, s, homesync.OpRestore, t.TempDir(), nil, 0); err == nil {
		t.Error("a refused GET restored")
	}
	short := &homesync.Engine{Job: homesync.Job{Op: homesync.OpRestore, Root: t.TempDir()},
		Broker: homesync.BrokerFunc(func(context.Context, []homesync.Op) ([]homesync.Signed, error) { return nil, nil })}
	if _, err := short.Run(context.Background()); err == nil {
		t.Error("a broker with no URLs restored")
	}
	badURL := &homesync.Engine{Job: homesync.Job{Op: homesync.OpRestore, Root: t.TempDir()},
		Broker: homesync.BrokerFunc(func(_ context.Context, ops []homesync.Op) ([]homesync.Signed, error) {
			return []homesync.Signed{{Method: "GET", URL: "http://127.0.0.1:1/x"}}, nil
		})}
	if _, err := badURL.Run(context.Background()); err == nil || strings.Contains(err.Error(), "127.0.0.1:1/x") {
		t.Errorf("unreachable = %v", err)
	}
}

// TestWorker runs a job through the worker protocol.
func TestWorker(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	src := t.TempDir()
	write(t, src, "a", "hello", 0o644)
	done := make(chan int, 1)
	start := func() (io.Writer, io.Reader) {
		toWorker, fromAgent := io.Pipe()
		toAgent, fromWorker := io.Pipe()
		go func() {
			done <- homesync.Serve(context.Background(), toWorker, fromWorker, s.engine)
			_ = fromWorker.Close()
		}()
		return fromAgent, toAgent
	}
	w, r := start()
	res, err := homesync.Drive(context.Background(), homesync.Job{Op: homesync.OpPush, Root: src}, w, r, s)
	if err != nil || res.Files != 1 {
		t.Fatalf("Drive = %+v %v", res, err)
	}
	if code := <-done; code != 0 {
		t.Errorf("Serve = %d", code)
	}

	// A broker error reaches the worker, whose error comes back.
	s.before = func([]homesync.Op) error { return errors.New("not the lease holder") }
	w, r = start()
	if _, err := homesync.Drive(context.Background(), homesync.Job{Op: homesync.OpPush, Root: src}, w, r, s); err == nil ||
		!strings.Contains(err.Error(), "lease") {
		t.Errorf("Drive = %v", err)
	}
	if code := <-done; code != 1 {
		t.Errorf("Serve = %d", code)
	}

	// A bad job line.
	var out bytes.Buffer
	if code := homesync.Serve(context.Background(), strings.NewReader("nope\n"), &out, nil); code != 1 ||
		!strings.Contains(out.String(), "reading the job") {
		t.Errorf("Serve bad job = %d %s", code, out.String())
	}
	// A worker that ends early, or answers garbage.
	if _, err := homesync.Drive(context.Background(), homesync.Job{}, io.Discard, strings.NewReader(""), s); err == nil {
		t.Error("an empty worker gave a result")
	}
	if _, err := homesync.Drive(context.Background(), homesync.Job{}, io.Discard, strings.NewReader("{\n"), s); err == nil {
		t.Error("a garbage worker gave a result")
	}
}

// TestNoSeedLeftovers: a file that a write of the secrets that was killed
// left is neither pushed nor, when an older agent pushed it, restored.
func TestNoSeedLeftovers(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	left, src := ".config/.tidepool-seed-"+rand.Text(), t.TempDir()
	write(t, src, "a.txt", "alpha", 0o644)
	write(t, src, left, "half a secret", 0o600)
	write(t, src, ".tidepool-seed-notes", "mine", 0o644)
	res, err := run(t, s, homesync.OpPush, src, nil, 0)
	if err != nil || res.Files != 2 {
		t.Fatalf("push = %+v, %v", res, err)
	}
	b, _ := s.fake.Get(prefix + homesync.ManifestKey)
	man, err := homesync.ReadManifest(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range man.Entries {
		if en.Path == "a.txt" {
			en.Path = left
			man.Entries = append(man.Entries, en)
			break
		}
	}
	if b, err = json.Marshal(man); err != nil {
		t.Fatal(err)
	}
	s.fake.Put(prefix+homesync.ManifestKey, b)
	dst := t.TempDir()
	if res, err := run(t, s, homesync.OpRestore, dst, nil, 0); err != nil || res.Files != 2 || exists(dst, left) || read(t, dst, "a.txt") != "alpha" {
		t.Errorf("restore = %+v, %v", res, err)
	}
}
