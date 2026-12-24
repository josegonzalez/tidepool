package archive_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
	"github.com/josegonzalez/tidepool/internal/recording/archive"
)

// storeScript is an archive script keeping objects under $STORE, the
// folder written into it, as the contract says.
const storeScript = `#!/bin/sh
set -eu
STORE=%STORE%
mode=$1 ref=$2
[ "$TIDEPOOL_ARCHIVE_MODE" = "$mode" ] || exit 9
[ "$TIDEPOOL_ARCHIVE_REF" = "$ref" ] || exit 9
[ "$HOME" = "$TMPDIR" ] || exit 9
[ -d "$HOME" ] || exit 9
[ -z "${SECRET_FROM_SERVER:-}" ] || exit 8
case "$ref" in fail*) echo "the archive is down" >&2; exit 3;; esac
case "$mode" in
put)
  [ -n "$TIDEPOOL_ARCHIVE_SHA256" ] || exit 9
  [ "$(wc -c < "$3" | tr -d ' ')" = "$TIDEPOOL_ARCHIVE_SIZE" ] || exit 9
  mkdir -p "$STORE/$(dirname "$ref")"
  cp "$3" "$STORE/$ref";;
get)
  case "$ref" in
  nofile*) exit 0;;
  big*) printf 'more than expected' > "$3"; exit 0;;
  hang*) printf 'more than expected' > "$3"; exec sleep 30;;
  esac
  cp "$STORE/$ref" "$3";;
delete)
  rm -f "$STORE/$ref";;
*) exit 64;;
esac
`

func writeScript(t *testing.T) (path, store string) {
	t.Helper()
	dir := t.TempDir()
	store = filepath.Join(dir, "store")
	path = filepath.Join(dir, "archive.sh")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(storeScript, "%STORE%", store)), 0o700); err != nil { //nolint:gosec // G306: a test script must be executable
		t.Fatal(err)
	}
	return path, store
}

func file(t *testing.T, body string) (path string, size int64, sum string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "x.cast")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256([]byte(body))
	return path, int64(len(body)), hex.EncodeToString(s[:])
}

// conformance checks a Backend against the contract.
func conformance(t *testing.T, b archive.Backend) {
	t.Helper()
	ctx := context.Background()
	const rel = "recordings/2026/12/24/abc.cast"
	body := "{\"version\": 2}\n[0.1, \"o\", \"hi\"]\n"
	p, size, sum := file(t, body)
	ref, err := b.Put(ctx, rel, p, size, sum)
	if err != nil {
		t.Fatal(err)
	}
	if name, _, err := archive.ParseRef(ref); err != nil || name != b.Name() {
		t.Fatalf("ref %q names %q, %v", ref, name, err)
	}
	for _, limit := range []int64{0, size} {
		rc, err := b.Open(ctx, ref, limit)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || string(got) != body {
			t.Fatalf("Open(limit %d) = %q, %v", limit, got, err)
		}
	}
	// Past its limit a read fails.
	if rc, err := b.Open(ctx, ref, size-1); err == nil {
		_, err = io.ReadAll(rc)
		_ = rc.Close()
		if !errors.Is(err, archive.ErrTooLarge) {
			t.Errorf("a read past the limit = %v", err)
		}
	} else if !errors.Is(err, archive.ErrTooLarge) {
		t.Errorf("an open past the limit = %v", err)
	}
	// A ref of the other backend is refused, not looked for here.
	other := archive.MakeRef(archive.BackendS3, rel)
	if b.Name() == archive.BackendS3 {
		other = archive.MakeRef(archive.BackendScript, rel)
	}
	if _, err := b.Open(ctx, other, 0); !errors.Is(err, archive.ErrOtherBackend) {
		t.Errorf("Open of another backend's ref = %v", err)
	}
	if err := b.Delete(ctx, other); !errors.Is(err, archive.ErrOtherBackend) {
		t.Errorf("Delete of another backend's ref = %v", err)
	}
	if err := b.Delete(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(ctx, ref); err != nil {
		t.Errorf("a second Delete = %v", err)
	}
	if rc, err := b.Open(ctx, ref, 0); err == nil {
		_ = rc.Close()
		t.Error("Open of a deleted ref succeeded")
	}
	for _, bad := range []string{"", "/abs", "../up", "a/../b", "a\\b", "."} {
		if _, err := b.Put(ctx, bad, p, size, sum); err == nil {
			t.Errorf("Put took the name %q", bad)
		}
		if _, err := b.Open(ctx, archive.MakeRef(b.Name(), bad), 0); err == nil {
			t.Errorf("Open took the ref %q", bad)
		}
		if err := b.Delete(ctx, archive.MakeRef(b.Name(), bad)); err == nil {
			t.Errorf("Delete took the ref %q", bad)
		}
	}
	for _, bad := range []string{rel, "ftp:" + rel} {
		if _, err := b.Open(ctx, bad, 0); err == nil {
			t.Errorf("Open took the ref %q", bad)
		}
	}
	if _, err := b.Put(ctx, rel, filepath.Join(t.TempDir(), "missing"), size, sum); err == nil {
		t.Error("Put of a missing file succeeded")
	}
}

func TestS3(t *testing.T) {
	t.Parallel()
	f := objstoretest.New(t, nil)
	cfg := config.Default()
	oc := f.Config()
	cfg.Storage.ObjectStorage = config.ObjectStorage{Endpoint: oc.Endpoint, Bucket: oc.Bucket, Region: oc.Region,
		Prefix: "/tidepool/", AccessKeyID: config.Secret(oc.AccessKeyID), SecretAccessKey: config.Secret(oc.SecretAccessKey)}
	b, err := archive.For(archive.Options{Config: func() *config.Config { return cfg }})
	if err != nil {
		t.Fatal(err)
	}
	conformance(t, b)
	ctx := context.Background()
	p, size, sum := file(t, "kept")
	ref, err := b.Put(ctx, "recordings/k.cast", p, size, sum)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Get("tidepool/recordings/k.cast"); !ok || ref != "s3:tidepool/recordings/k.cast" {
		t.Errorf("ref %q, keys = %v, want the name under the prefix", ref, f.Keys(""))
	}
	// Without a prefix the name is the key, and a ref made under the
	// old prefix is still found.
	cfg2 := *cfg
	cfg2.Storage.ObjectStorage.Prefix = ""
	b2, _ := archive.For(archive.Options{Config: func() *config.Config { return &cfg2 }, HTTP: http.DefaultClient})
	if ref2, err := b2.Put(ctx, "recordings/k.cast", p, size, sum); err != nil || ref2 != "s3:recordings/k.cast" {
		t.Fatalf("Put without a prefix = %q, %v", ref2, err)
	}
	rc, err := b2.Open(ctx, ref, 0)
	if err != nil {
		t.Fatalf("Open of a ref made under another prefix = %v", err)
	}
	_ = rc.Close()
	// A recording past one upload's size is refused before it is read.
	if _, err := b.Put(ctx, "recordings/big.cast", p, archive.MaxPut+1, sum); !errors.Is(err, archive.ErrTooLarge) {
		t.Errorf("a recording past the PUT limit = %v", err)
	}
}

func TestParseRef(t *testing.T) {
	t.Parallel()
	if n, k, err := archive.ParseRef("script:recordings/a.cast"); err != nil || n != archive.BackendScript || k != "recordings/a.cast" {
		t.Errorf("ParseRef = %q %q %v", n, k, err)
	}
	for _, bad := range []string{"", "recordings/a.cast", "none:a", "s3:", "s3:../a"} {
		if _, _, err := archive.ParseRef(bad); err == nil {
			t.Errorf("ParseRef(%q) succeeded", bad)
		}
	}
}

func TestFor(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	// The default backend, s3, without object storage archives nothing.
	if _, err := archive.For(archive.Options{Config: func() *config.Config { return cfg }}); !errors.Is(err, archive.ErrNoBackend) {
		t.Errorf("s3 unconfigured = %v", err)
	}
	none := config.Default()
	none.Archive.Backend = archive.BackendNone
	if _, err := archive.For(archive.Options{Config: func() *config.Config { return none }}); !errors.Is(err, archive.ErrNoBackend) {
		t.Errorf("none = %v", err)
	}
	bad := config.Default()
	bad.Storage.ObjectStorage = config.ObjectStorage{Endpoint: "ftp://x", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s"}
	if _, err := archive.For(archive.Options{Config: func() *config.Config { return bad }}); err == nil ||
		errors.Is(err, archive.ErrNoBackend) {
		t.Errorf("a bad endpoint = %v", err)
	}
}

func TestScript(t *testing.T) {
	t.Setenv("SECRET_FROM_SERVER", "leaked")
	path, _ := writeScript(t)
	cfg := config.Default()
	cfg.Storage.DataDir = t.TempDir()
	cfg.Archive = config.Archive{Backend: archive.BackendScript, Script: config.ArchiveScript{Path: path}}
	b, err := archive.For(archive.Options{Config: func() *config.Config { return cfg }})
	if err != nil {
		t.Fatal(err)
	}
	conformance(t, b)
	ctx := context.Background()
	p, size, sum := file(t, "x")
	_, err = b.Put(ctx, "fail/x.cast", p, size, sum)
	var se *archive.ScriptError
	if !errors.As(err, &se) || se.Code != 3 || !strings.Contains(err.Error(), "the archive is down") || se.Mode != archive.ModePut {
		t.Errorf("a failing put = %v", err)
	}
	if _, err := b.Open(ctx, "script:fail/x.cast", 0); !errors.As(err, &se) {
		t.Errorf("a failing get = %v", err)
	}
	if _, err := b.Open(ctx, "script:nofile/x.cast", 0); err == nil || !strings.Contains(err.Error(), "wrote no file") {
		t.Errorf("a get writing nothing = %v", err)
	}
	// A get that writes more than the limit fails, and keeps nothing.
	if _, err := b.Open(ctx, "script:big/x.cast", 3); !errors.Is(err, archive.ErrTooLarge) {
		t.Errorf("a get past the limit = %v", err)
	}
	if err := b.Delete(ctx, "script:fail/x.cast"); !errors.As(err, &se) {
		t.Errorf("a failing delete = %v", err)
	}
	// Every call's working directory is gone afterwards.
	left, _ := os.ReadDir(filepath.Join(cfg.Storage.DataDir, archive.RunDir))
	if len(left) != 0 {
		t.Errorf("run directories left: %v", left)
	}
	if !strings.Contains((&archive.ScriptError{Mode: "get", Code: -1}).Error(), "exited -1") {
		t.Error("ScriptError without stderr")
	}
}

func TestScriptStartFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	b := &archive.Script{Path: filepath.Join(dir, "missing"), RunDir: filepath.Join(dir, "runs")}
	p, size, sum := file(t, "x")
	if _, err := b.Put(context.Background(), "r/x.cast", p, size, sum); err == nil || !strings.Contains(err.Error(), "starting") {
		t.Errorf("a missing script = %v", err)
	}
	// A run directory that can't be made fails the call.
	blocker := filepath.Join(dir, "file")
	_ = os.WriteFile(blocker, nil, 0o600)
	b.RunDir = filepath.Join(blocker, "runs")
	if err := b.Delete(context.Background(), "script:r/x.cast"); err == nil {
		t.Error("Delete without a run directory succeeded")
	}
	if _, err := b.Open(context.Background(), "script:r/x.cast", 0); err == nil {
		t.Error("Open without a run directory succeeded")
	}
}

// TestScriptGetStopped stops a get whose file passes its limit while
// the script still runs.
func TestScriptGetStopped(t *testing.T) {
	t.Parallel()
	path, _ := writeScript(t)
	clk := clock.NewFake(time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
	b := &archive.Script{Path: path, RunDir: filepath.Join(t.TempDir(), "runs"), Clock: clk, KillDelay: time.Nanosecond}
	done := make(chan error, 1)
	go func() {
		_, err := b.Open(context.Background(), "script:hang/x.cast", 3)
		done <- err
	}()
	if err := clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	for {
		select {
		case err := <-done:
			if !errors.Is(err, archive.ErrTooLarge) {
				t.Errorf("a get still writing past its limit = %v", err)
			}
			return
		default:
			clk.Advance(archive.WatchEvery)
			runtime.Gosched()
		}
	}
}
