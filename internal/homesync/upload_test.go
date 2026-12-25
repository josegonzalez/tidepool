package homesync_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore"
)

// blobPutsTo is the store's broker with each blob's PUT sent to url
// instead of the bucket.
func (s *store) blobPutsTo(url string) homesync.Broker {
	return homesync.BrokerFunc(func(ctx context.Context, ops []homesync.Op) ([]homesync.Signed, error) {
		out, err := s.Presign(ctx, ops)
		if err != nil {
			return nil, err
		}
		for i, op := range ops {
			if op.Op == objstore.OpPut && op.Key != homesync.ManifestKey {
				out[i].URL = url
			}
		}
		return out, nil
	})
}

// TestPushFailsWhenAnUploadFails pushes a file whose upload fails before
// its body was sent whole: the push fails, rather than leaving the file
// out as one that changed, and stores no manifest (#250). The file is
// larger than a connection buffers, so the transport is still reading it
// when the request ends, which the race detector checks (#248).
func TestPushFailsWhenAnUploadFails(t *testing.T) {
	t.Parallel()
	// An object store that drops the connection after a byte of the body.
	dropping := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadFull(r.Body, make([]byte, 1))
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			_ = c.Close()
		}
	}))
	t.Cleanup(dropping.Close)
	// One that answers a success before it has read the body, and keeps
	// the connection open until the test ends.
	release := make(chan struct{})
	early := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-release
	}))
	t.Cleanup(early.Close)
	t.Cleanup(func() { close(release) })

	for name, tc := range map[string]struct{ url, want string }{
		"unreachable":    {"http://127.0.0.1:1/blob", "pushing big"},
		"dropped":        {dropping.URL, "pushing big"},
		"answered early": {early.URL, "before the file was sent"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			src := t.TempDir()
			write(t, src, "big", "", 0o644)
			if err := os.Truncate(filepath.Join(src, "big"), 32<<20); err != nil {
				t.Fatal(err)
			}
			job := homesync.Job{Op: homesync.OpPush, Root: src, VMID: "vm1"}
			res, err := s.engine(job, s.blobPutsTo(tc.url)).Run(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), tc.url) {
				t.Fatalf("push = %+v, %v", res, err)
			}
			if len(res.Warnings) != 0 {
				t.Errorf("warnings = %v", res.Warnings)
			}
			if keys := s.fake.Keys(prefix); len(keys) != 0 {
				t.Errorf("a failed push stored %v", keys)
			}
		})
	}
}
