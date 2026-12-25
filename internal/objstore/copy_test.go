package objstore_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
)

func TestPutCopyDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := objstoretest.New(t, nil)
	c, err := objstore.New(f.Config(), nil, f.HTTP())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Put(ctx, "a/one", []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := c.Copy(ctx, "a/one", "b/two words"); err != nil {
		t.Fatal(err)
	}
	if b, ok := f.Get("b/two words"); !ok || string(b) != "hello" {
		t.Errorf("copy = %q, %v", b, ok)
	}
	if err := c.Copy(ctx, "a/missing", "b/x"); !objstore.IsNotFound(err) {
		t.Errorf("Copy of a missing key = %v", err)
	}
	if err := c.Copy(ctx, "", "b/x"); err == nil {
		t.Error("Copy without a source was taken")
	}
	if err := c.Delete(ctx, "a/one"); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Get("a/one"); ok {
		t.Error("Delete left the key")
	}
	if err := c.Delete(ctx, "a/one"); err != nil {
		t.Errorf("Delete of a gone key = %v", err)
	}
}

func TestPutCopyDeleteErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := objstoretest.New(t, nil)
	c, err := objstore.New(f.Config(), nil, f.HTTP())
	if err != nil {
		t.Fatal(err)
	}
	f.Fail = func(r *http.Request) int {
		if r.Method == http.MethodDelete {
			return http.StatusNotFound
		}
		return http.StatusInternalServerError
	}
	if err := c.Put(ctx, "k", []byte("x")); err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("Put = %v", err)
	}
	if err := c.Copy(ctx, "k", "j"); err == nil {
		t.Error("Copy took a 500")
	}
	if err := c.Delete(ctx, "k"); err != nil {
		t.Errorf("Delete of a 404 = %v", err)
	}
	f.Fail = func(*http.Request) int { return http.StatusForbidden }
	if err := c.Delete(ctx, "k"); err == nil {
		t.Error("Delete took a 403")
	}
	// CopyObject can answer 200 with an error in its body.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "<Error><Code>InternalError</Code></Error>")
	}))
	t.Cleanup(srv.Close)
	cfg := f.Config()
	cfg.Endpoint = srv.URL
	c, _ = objstore.New(cfg, nil, srv.Client())
	if err := c.Copy(ctx, "k", "j"); err == nil {
		t.Error("Copy took an error body")
	}
	cfg.Endpoint = "http://127.0.0.1:1"
	c, _ = objstore.New(cfg, nil, nil)
	if err := c.Put(ctx, "k", nil); err == nil || strings.Contains(err.Error(), "Signature") {
		t.Errorf("unreachable Put = %v", err)
	}
}

func TestPutReader(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := objstoretest.New(t, nil)
	c, err := objstore.New(f.Config(), nil, f.HTTP())
	if err != nil {
		t.Fatal(err)
	}
	body := "a recording"
	sum := sha256.Sum256([]byte(body))
	if err := c.PutReader(ctx, "r/one.cast", strings.NewReader(body), int64(len(body)), hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	if b, ok := f.Get("r/one.cast"); !ok || string(b) != body {
		t.Errorf("stored = %q, %v", b, ok)
	}
	empty := sha256.Sum256(nil)
	if err := c.PutReader(ctx, "r/empty.cast", strings.NewReader(""), 0, hex.EncodeToString(empty[:])); err != nil {
		t.Fatal(err)
	}
	if b, ok := f.Get("r/empty.cast"); !ok || len(b) != 0 {
		t.Errorf("empty = %q, %v", b, ok)
	}
	// A body that doesn't match its checksum is refused by the store.
	if err := c.PutReader(ctx, "r/bad.cast", strings.NewReader("other bytes"), 11, hex.EncodeToString(sum[:])); err == nil {
		t.Error("a mismatched body was stored")
	}
	if err := c.PutReader(ctx, "r/x", strings.NewReader(body), 1, "nothex"); err == nil {
		t.Error("a bad checksum was taken")
	}
}
