package objstoretest_test

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
)

func get(t *testing.T, f *objstoretest.Fake, method, u string, body string) int {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, u, r)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := f.HTTP().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestFakeRefuses(t *testing.T) {
	t.Parallel()
	f := objstoretest.New(t, nil)
	c, err := objstore.New(f.Config(), nil, f.HTTP())
	if err != nil {
		t.Fatal(err)
	}
	f.Put("k", []byte("v"))
	if b, ok := f.Get("k"); !ok || string(b) != "v" {
		t.Fatal("Put/Get")
	}
	_, good, _ := c.Presign(objstore.OpGet, "k", "", -1, time.Minute)
	if get(t, f, "GET", good, "") != 200 {
		t.Fatal("a good GET was refused")
	}
	u, _ := url.Parse(good)
	mutate := func(key, val string) string {
		q := u.Query()
		if val == "" {
			q.Del(key)
		} else {
			q.Set(key, val)
		}
		v := *u
		v.RawQuery = q.Encode()
		return v.String()
	}
	for name, bad := range map[string]string{
		"algorithm":  mutate("X-Amz-Algorithm", ""),
		"credential": mutate("X-Amz-Credential", "AKID/20260101/us-test-1/s3/aws4_request"),
		"date":       mutate("X-Amz-Date", "nope"),
		"expires":    mutate("X-Amz-Expires", "0"),
		"headers":    mutate("X-Amz-SignedHeaders", "x-other"),
		"nohost":     mutate("X-Amz-SignedHeaders", "content-length"),
		"signature":  mutate("X-Amz-Signature", strings.Repeat("0", 64)),
	} {
		if code := get(t, f, "GET", bad, ""); code != 403 {
			t.Errorf("%s: %d", name, code)
		}
	}
	// A PUT whose URL doesn't sign its length is refused.
	if code := get(t, f, "PUT", strings.Replace(good, "/k?", "/k?", 1), "x"); code != 403 {
		t.Errorf("unsigned PUT: %d", code)
	}
	cfg := f.Config()
	cfg.Bucket = "other"
	other, _ := objstore.New(cfg, nil, nil)
	_, u2, _ := other.Presign(objstore.OpGet, "k", "", -1, time.Minute)
	if code := get(t, f, "GET", u2, ""); code != 404 {
		t.Errorf("other bucket: %d", code)
	}
	_, l, _ := other.Presign(objstore.OpList, "", "", -1, time.Minute)
	_ = l
	_, root, _ := c.Presign(objstore.OpHead, "missing", "", -1, time.Minute)
	if code := get(t, f, "HEAD", root, ""); code != 404 {
		t.Errorf("HEAD missing: %d", code)
	}
	// A bucket request that isn't a listing.
	_, list, _ := c.Presign(objstore.OpList, "", "", -1, time.Minute)
	lu, _ := url.Parse(list)
	if code := get(t, f, "GET", strings.Replace(lu.String(), "list-type=2", "list-type=1", 1), ""); code != 403 {
		t.Errorf("changed listing: %d", code)
	}
	if get(t, f, "GET", list, "") != 200 || f.Count("GET") < 2 {
		t.Error("a listing failed")
	}
	f.Fail = func(*http.Request) int { return 503 }
	if code := get(t, f, "GET", good, ""); code != 503 {
		t.Errorf("injected: %d", code)
	}
	if len(f.Keys("")) != 1 {
		t.Error("Keys")
	}
}

func TestFakeChecksums(t *testing.T) {
	t.Parallel()
	f := objstoretest.New(t, nil)
	c, err := objstore.New(f.Config(), nil, f.HTTP())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("blob"))
	if _, _, err := c.PresignPut("k", 4, "nothex", time.Minute); err == nil {
		t.Error("a bad checksum presigned")
	}
	u, h, err := c.PresignPut("k", 4, hex.EncodeToString(sum[:]), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	send := func(body string, headers map[string]string) int {
		req, _ := http.NewRequest(http.MethodPut, u, strings.NewReader(body))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := f.HTTP().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	// Another body of the length, no checksum header, or an unsigned
	// x-amz header are refused; the blob with its header is stored.
	if code := send("blub", h); code != http.StatusBadRequest {
		t.Errorf("other body = %d", code)
	}
	if code := send("blob", nil); code != http.StatusForbidden {
		t.Errorf("no header = %d", code)
	}
	extra := map[string]string{"x-amz-acl": "public-read"}
	for k, v := range h {
		extra[k] = v
	}
	if code := send("blob", extra); code != http.StatusForbidden {
		t.Errorf("unsigned header = %d", code)
	}
	if code := send("blob", h); code != http.StatusOK {
		t.Errorf("blob = %d", code)
	}
	if b, _ := f.Get("k"); string(b) != "blob" {
		t.Errorf("stored %q", b)
	}
}

func TestFakeObjects(t *testing.T) {
	t.Parallel()
	f := objstoretest.New(t, nil)
	f.PageSize = 1
	c, err := objstore.New(f.Config(), nil, f.HTTP())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"a", "b"} {
		_, put, _ := c.Presign(objstore.OpPut, k, "", 1, time.Minute)
		if code := get(t, f, "PUT", put, k); code != 200 {
			t.Fatalf("PUT %s: %d", k, code)
		}
	}
	// A listing pages through the keys.
	if keys, size, err := c.Usage(t.Context(), ""); err != nil || keys != 2 || size != 2 {
		t.Errorf("usage = %d %d %v", keys, size, err)
	}
	_, head, _ := c.Presign(objstore.OpHead, "a", "", -1, time.Minute)
	if code := get(t, f, "HEAD", head, ""); code != 200 {
		t.Errorf("HEAD: %d", code)
	}
	_, del, _ := c.Presign(objstore.OpDelete, "a", "", -1, time.Minute)
	if code := get(t, f, "DELETE", del, ""); code != 204 || len(f.Keys("")) != 1 {
		t.Errorf("DELETE: %d", code)
	}
	// Only GET, HEAD, PUT and DELETE work on objects, and only a listing
	// on the bucket; the fake checks the method signed too.
	u, _ := url.Parse(del)
	if code := get(t, f, "POST", u.String(), ""); code != 403 {
		t.Errorf("POST: %d", code)
	}
	f.Fail = func(r *http.Request) int { return 0 }
	if code := get(t, f, "PATCH", del, ""); code != 403 {
		t.Errorf("PATCH: %d", code)
	}
}
