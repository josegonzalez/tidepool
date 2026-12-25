package homesync_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore"
)

// isBlobPut reports whether r is a blob's upload.
func isBlobPut(r *http.Request) bool {
	return r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/"+homesync.BlobsPrefix)
}

// blobPresigns keeps, in sizes, how many URLs each of the store's
// presigns of blob uploads asked for.
func (s *store) blobPresigns(sizes *[]int) {
	s.before = func(ops []homesync.Op) error {
		if ops[0].Op == objstore.OpPut && ops[0].Key != homesync.ManifestKey {
			*sizes = append(*sizes, len(ops))
		}
		return nil
	}
}

// TestPushUnreadableDuringUpload has a file stop being readable between
// its hash and its upload: the push leaves it out with a warning, as a
// file that changed, instead of failing (#255).
func TestPushUnreadableDuringUpload(t *testing.T) {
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
			// A directory opens as a file does, and fails to read.
			if err := os.Remove(filepath.Join(src, "a")); err != nil {
				return err
			}
			return os.Mkdir(filepath.Join(src, "a"), 0o755)
		}
		return nil
	}
	res, err := run(t, s, homesync.OpPush, src, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "a couldn't be read while it was pushed (") ||
		strings.Contains(res.Warnings[0], src) || res.Files != 2 || res.Transferred != 1 {
		t.Errorf("push = %+v", res)
	}
	// The file keeps its entry from before.
	s.before = nil
	dst := t.TempDir()
	if _, err := run(t, s, homesync.OpRestore, dst, nil, 0); err != nil {
		t.Fatal(err)
	}
	if read(t, dst, "a") != "v1" || read(t, dst, "b") != "bee" {
		t.Error("the unreadable file's entry from before wasn't kept")
	}
}

// TestPushSignsAgainWhenRefused has object storage refuse a blob's URL
// as it does one that expired: the push asks for the rest of the batch's
// URLs again and goes on, once for a file (#255).
func TestPushSignsAgainWhenRefused(t *testing.T) {
	t.Parallel()
	home := func(t *testing.T) string {
		src := t.TempDir()
		for _, name := range []string{"a", "b", "c"} {
			write(t, src, name, "body of "+name, 0o644)
		}
		return src
	}
	t.Run("once", func(t *testing.T) {
		t.Parallel()
		s := newStore(t)
		var puts atomic.Int32
		// The second blob's first upload is refused.
		s.fake.Fail = func(r *http.Request) int {
			if isBlobPut(r) && puts.Add(1) == 2 {
				return http.StatusForbidden
			}
			return 0
		}
		var sizes []int
		s.blobPresigns(&sizes)
		res, err := run(t, s, homesync.OpPush, home(t), nil, 0)
		if err != nil || res.Transferred != 3 || res.Files != 3 || len(res.Warnings) != 0 {
			t.Fatalf("push = %+v, %v", res, err)
		}
		// The batch, then the refused file and the one after it.
		if len(sizes) != 2 || sizes[0] != 3 || sizes[1] != 2 || puts.Load() != 4 {
			t.Errorf("presigned %v for %d uploads", sizes, puts.Load())
		}
	})
	t.Run("lasting", func(t *testing.T) {
		t.Parallel()
		s := newStore(t)
		var puts atomic.Int32
		s.fake.Fail = func(r *http.Request) int {
			if isBlobPut(r) {
				puts.Add(1)
				return http.StatusForbidden
			}
			return 0
		}
		var sizes []int
		s.blobPresigns(&sizes)
		res, err := run(t, s, homesync.OpPush, home(t), nil, 0)
		if err == nil || !strings.Contains(err.Error(), "pushing a") || !strings.Contains(err.Error(), "403") {
			t.Fatalf("push = %+v, %v", res, err)
		}
		// One more try with new URLs, and no more.
		if len(sizes) != 2 || puts.Load() != 2 {
			t.Errorf("presigned %v for %d uploads", sizes, puts.Load())
		}
		if keys := s.fake.Keys(prefix); len(keys) != 0 {
			t.Errorf("a failed push stored %v", keys)
		}
	})
	t.Run("no new URLs", func(t *testing.T) {
		t.Parallel()
		s := newStore(t)
		s.fake.Fail = func(r *http.Request) int {
			if isBlobPut(r) {
				return http.StatusForbidden
			}
			return 0
		}
		asked := 0
		s.before = func(ops []homesync.Op) error {
			if ops[0].Op == objstore.OpPut {
				if asked++; asked == 2 {
					return errors.New("no more URLs")
				}
			}
			return nil
		}
		if _, err := run(t, s, homesync.OpPush, home(t), nil, 0); err == nil || !strings.Contains(err.Error(), "no more URLs") {
			t.Errorf("push = %v", err)
		}
	})
}

// failing is a transport whose blob uploads fail as fail says, by how
// many came before; the rest go to base.
type failing struct {
	base http.RoundTripper
	puts atomic.Int32
	// fail returns the error of the nth blob upload, after reading read
	// bytes of its body; nil sends it.
	fail func(n int32) (read int, err error)
}

func (f *failing) RoundTrip(r *http.Request) (*http.Response, error) {
	if !isBlobPut(r) {
		return f.base.RoundTrip(r)
	}
	read, err := f.fail(f.puts.Add(1))
	if err == nil {
		return f.base.RoundTrip(r)
	}
	_, _ = io.ReadFull(r.Body, make([]byte, read))
	_ = r.Body.Close()
	return nil, err
}

// TestPushSendsAgainWhenNothingWasSent fails a blob's upload before any
// of the file was read: the push sends it again, once. An upload that
// failed part way isn't sent again (#255).
func TestPushSendsAgainWhenNothingWasSent(t *testing.T) {
	t.Parallel()
	errDown := errors.New("connection reset")
	for name, tc := range map[string]struct {
		fail func(n int32) (int, error)
		// puts is how many uploads the push makes, and ok whether it
		// succeeds.
		puts int32
		ok   bool
	}{
		"once": {func(n int32) (int, error) {
			if n == 1 {
				return 0, errDown
			}
			return 0, nil
		}, 3, true},
		"lasting":  {func(int32) (int, error) { return 0, errDown }, 2, false},
		"part way": {func(int32) (int, error) { return 1, errDown }, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			src := t.TempDir()
			write(t, src, "a", "alpha", 0o644)
			write(t, src, "b", "bee", 0o644)
			tr := &failing{base: s.http.Transport, fail: tc.fail}
			en := &homesync.Engine{Job: homesync.Job{Op: homesync.OpPush, Root: src, VMID: "vm1"}, Broker: s,
				HTTP: &http.Client{Transport: tr}}
			res, err := en.Run(context.Background())
			if tc.ok {
				if err != nil || res.Transferred != 2 || len(res.Warnings) != 0 {
					t.Errorf("push = %+v, %v", res, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "pushing a") || !errors.Is(err, errDown) {
				t.Errorf("push = %+v, %v", res, err)
			}
			if got := tr.puts.Load(); got != tc.puts {
				t.Errorf("%d uploads, want %d", got, tc.puts)
			}
		})
	}
	// A push that was cancelled isn't tried again.
	s := newStore(t)
	src := t.TempDir()
	write(t, src, "a", "alpha", 0o644)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tr := &failing{base: s.http.Transport, fail: func(int32) (int, error) {
		cancel()
		return 0, context.Canceled
	}}
	en := &homesync.Engine{Job: homesync.Job{Op: homesync.OpPush, Root: src, VMID: "vm1"}, Broker: s, HTTP: &http.Client{Transport: tr}}
	if _, err := en.Run(ctx); !errors.Is(err, context.Canceled) || tr.puts.Load() != 1 {
		t.Errorf("cancelled push = %v after %d uploads", err, tr.puts.Load())
	}
}

// TestFinalPushFailsOnUnreadable is TestPushUnreadableDuringUpload as
// the push before a stop or terminate: no later push takes the file, so
// the push fails, at once, and stores no manifest, and the server keeps
// its changes (#255).
func TestFinalPushFailsOnUnreadable(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	src := t.TempDir()
	write(t, src, "a", "v1", 0o644)
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err != nil {
		t.Fatal(err)
	}
	write(t, src, "a", "v2", 0o644)
	write(t, src, "b", "bee", 0o644)
	presigns := 0
	s.before = func(ops []homesync.Op) error {
		if ops[0].Op == objstore.OpPut && ops[0].Key != homesync.ManifestKey {
			presigns++
			if err := os.Remove(filepath.Join(src, "a")); err != nil {
				return err
			}
			return os.Mkdir(filepath.Join(src, "a"), 0o755)
		}
		return nil
	}
	job := homesync.Job{Op: homesync.OpPush, Root: src, VMID: "vm1", Final: true}
	res, err := s.engine(job, s).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "pushing a: the file couldn't be read (") || strings.Contains(err.Error(), src) {
		t.Fatalf("final push = %+v, %v", res, err)
	}
	// It isn't sent again, and nothing is left out with a warning.
	if len(res.Warnings) != 0 || presigns != 1 {
		t.Errorf("warnings = %v after %d presigns", res.Warnings, presigns)
	}
	// The home in object storage is the one from before.
	s.before = nil
	dst := t.TempDir()
	if _, err := run(t, s, homesync.OpRestore, dst, nil, 0); err != nil {
		t.Fatal(err)
	}
	if read(t, dst, "a") != "v1" || exists(dst, "b") {
		t.Error("a final push that failed changed the stored home")
	}
}
