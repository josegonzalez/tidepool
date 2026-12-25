package objstore_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
)

// TestAWSPresignVector checks the signing against the presigned URL
// example of AWS's "Authenticating Requests: Using Query Parameters"
// (Signature Version 4) documentation.
func TestAWSPresignVector(t *testing.T) {
	t.Parallel()
	q := url.Values{}
	q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	q.Set("X-Amz-Credential", "AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request")
	q.Set("X-Amz-Date", "20130524T000000Z")
	q.Set("X-Amz-Expires", "86400")
	q.Set("X-Amz-SignedHeaders", "host")
	canonical := objstore.CanonicalRequest("GET", "/test.txt", objstore.CanonicalQuery(q),
		map[string]string{"host": "examplebucket.s3.amazonaws.com"})
	got := objstore.Signature("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "20130524", "us-east-1", "20130524T000000Z", canonical)
	if want := "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"; got != want {
		t.Fatalf("signature = %s, want %s\n%s", got, want, canonical)
	}
}

func TestEscape(t *testing.T) {
	t.Parallel()
	if got := objstore.Escape("a b/c~d+é"); got != "a%20b%2Fc~d%2B%C3%A9" {
		t.Errorf("Escape = %s", got)
	}
	if got := objstore.EscapePath("/a b/c"); got != "/a%20b/c" {
		t.Errorf("EscapePath = %s", got)
	}
}

func TestNew(t *testing.T) {
	t.Parallel()
	if _, err := objstore.New(objstore.Config{}, nil, nil); !errors.Is(err, objstore.ErrNotConfigured) {
		t.Errorf("empty config: %v", err)
	}
	cfg := objstore.Config{Endpoint: "ftp://x", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s"}
	if _, err := objstore.New(cfg, nil, nil); err == nil {
		t.Error("an ftp endpoint was taken")
	}
	cfg.Endpoint = "https://s3.example.com/base/"
	c, err := objstore.New(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	method, u, err := c.Presign(objstore.OpGet, "a/b c", "", -1, time.Minute)
	if err != nil || method != "GET" || !strings.HasPrefix(u, "https://s3.example.com/base/b/a/b%20c?") ||
		!strings.Contains(u, "us-east-1") {
		t.Errorf("Presign = %s %s %v", method, u, err)
	}
}

func TestPresignErrors(t *testing.T) {
	t.Parallel()
	f := objstoretest.New(t, nil)
	c, err := objstore.New(f.Config(), nil, f.HTTP())
	if err != nil {
		t.Fatal(err)
	}
	for name, fn := range map[string]func() error{
		"expiry":  func() error { _, _, err := c.Presign(objstore.OpGet, "k", "", 0, 0); return err },
		"long":    func() error { _, _, err := c.Presign(objstore.OpGet, "k", "", 0, objstore.MaxExpiry+1); return err },
		"key":     func() error { _, _, err := c.Presign(objstore.OpGet, "", "", 0, time.Minute); return err },
		"op":      func() error { _, _, err := c.Presign("POST", "k", "", 0, time.Minute); return err },
		"putsize": func() error { _, _, err := c.Presign(objstore.OpPut, "k", "", -1, time.Minute); return err },
	} {
		if err := fn(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func do(t *testing.T, f *objstoretest.Fake, method, u string, body []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, u, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body == nil {
		req.Body = nil
	}
	resp, err := f.HTTP().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// TestFakeRoundTrip presigns every operation against the fake, which
// checks the signatures.
func TestFakeRoundTrip(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }
	f := objstoretest.New(t, clk)
	c, err := objstore.New(f.Config(), clk, f.HTTP())
	if err != nil {
		t.Fatal(err)
	}
	_, put, _ := c.Presign(objstore.OpPut, "p/u/a", "", 5, time.Minute)
	if code, _ := do(t, f, http.MethodPut, put, []byte("hello")); code != 200 {
		t.Fatalf("PUT = %d", code)
	}
	// The signed length is the only length the URL takes.
	if code, _ := do(t, f, http.MethodPut, put, []byte("hello!")); code != 403 {
		t.Errorf("a longer PUT = %d", code)
	}
	_, get, _ := c.Presign(objstore.OpGet, "p/u/a", "", -1, time.Minute)
	if code, b := do(t, f, http.MethodGet, get, nil); code != 200 || string(b) != "hello" {
		t.Errorf("GET = %d %q", code, b)
	}
	// A URL for one key doesn't reach another.
	if code, _ := do(t, f, http.MethodGet, strings.Replace(get, "/p/u/a?", "/p/v/a?", 1), nil); code != 403 {
		t.Errorf("another key = %d", code)
	}
	// Nor another method.
	if code, _ := do(t, f, http.MethodDelete, get, nil); code != 403 {
		t.Errorf("another method = %d", code)
	}
	f.Put("p/u/b", []byte("xy"))
	f.Put("p/v/c", []byte("z"))
	f.PageSize = 1
	keys, bytes, err := c.Usage(context.Background(), "p/u/")
	if err != nil || keys != 2 || bytes != 7 {
		t.Errorf("Usage = %d %d %v", keys, bytes, err)
	}
	if ok, err := c.Exists(context.Background(), "p/u/a"); !ok || err != nil {
		t.Errorf("Exists = %v %v", ok, err)
	}
	if ok, err := c.Exists(context.Background(), "p/u/none"); ok || err != nil {
		t.Errorf("Exists none = %v %v", ok, err)
	}
	_, del, _ := c.Presign(objstore.OpDelete, "p/u/a", "", -1, time.Minute)
	if code, _ := do(t, f, http.MethodDelete, del, nil); code != 204 {
		t.Errorf("DELETE = %d", code)
	}
	if _, ok := f.Get("p/u/a"); ok {
		t.Error("the object is still there")
	}
	// An expired URL is refused.
	now = now.Add(2 * time.Minute)
	if code, _ := do(t, f, http.MethodGet, get, nil); code != 403 {
		t.Errorf("expired GET = %d", code)
	}
	if f.Count(http.MethodGet) == 0 {
		t.Error("no GET counted")
	}
}

func TestOpenAndPresignPut(t *testing.T) {
	t.Parallel()
	f := objstoretest.New(t, nil)
	c, err := objstore.New(f.Config(), nil, f.HTTP())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(context.Background(), "k"); !objstore.IsNotFound(err) {
		t.Errorf("Open of a missing key = %v", err)
	}
	f.Put("k", []byte("v"))
	body, err := c.Open(context.Background(), "k")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(body)
	_ = body.Close()
	if string(b) != "v" {
		t.Errorf("Open = %q", b)
	}
	for _, sum := range []string{"zz", strings.Repeat("a", 62)} {
		if _, _, err := c.PresignPut("k", 1, sum, time.Minute); err == nil {
			t.Errorf("checksum %q presigned", sum)
		}
	}
	if _, _, err := c.PresignPut("k", -1, strings.Repeat("a", 64), time.Minute); err == nil {
		t.Error("a PUT without a size presigned")
	}
	u, h, err := c.PresignPut("k", 1, strings.Repeat("a", 64), time.Minute)
	if err != nil || h[objstore.ChecksumHeader] == "" || !strings.Contains(u, "x-amz-checksum-sha256") {
		t.Errorf("PresignPut = %q, %v, %v", u, h, err)
	}
}

func TestClientErrors(t *testing.T) {
	t.Parallel()
	f := objstoretest.New(t, nil)
	f.Fail = func(*http.Request) int { return http.StatusInternalServerError }
	c, err := objstore.New(f.Config(), nil, f.HTTP())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exists(context.Background(), "k"); err == nil || objstore.IsNotFound(err) ||
		!strings.Contains(err.Error(), "500") {
		t.Errorf("Exists = %v", err)
	}
	if _, _, err := c.Usage(context.Background(), "k"); err == nil {
		t.Error("Usage took a 500")
	}
	cfg := f.Config()
	cfg.Endpoint = "http://127.0.0.1:1"
	c, _ = objstore.New(cfg, nil, nil)
	if _, err := c.Exists(context.Background(), "k"); err == nil || strings.Contains(err.Error(), "Signature") {
		t.Errorf("unreachable Exists = %v", err)
	}
	if _, err := objstore.ParseList(strings.NewReader("<")); err == nil {
		t.Error("bad XML parsed")
	}
}
