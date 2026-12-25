// Package objstoretest is an in-process S3-compatible store for tests:
// the subset Tidepool uses (GET, PUT, HEAD and DELETE of objects and
// ListObjectsV2), path-style, answering only requests presigned with its
// keys (SigV4 query signing) that haven't expired.
package objstoretest

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/objstore"
)

// Keys the fake accepts.
const (
	AccessKeyID     = "AKIDTIDEPOOLTEST"
	SecretAccessKey = "tidepool-test-secret" //nolint:gosec // G101: the test double's fixed secret
	Bucket          = "homes"
	Region          = "us-test-1"
)

// Fake is a running fake store.
type Fake struct {
	URL string
	srv *httptest.Server

	mu      sync.Mutex
	objects map[string][]byte
	now     func() time.Time
	// PageSize is how many keys a listing page holds; 1000 when zero.
	PageSize int
	// Fail, when set, is asked for each request that passed its
	// signature check; a status other than 0 answers it instead.
	Fail func(r *http.Request) int
	// Requests counts the requests that passed their signature check,
	// by method.
	Requests map[string]int
}

// New starts a Fake whose clock is now (time.Now when nil), closed when
// the test ends.
func New(t interface{ Cleanup(func()) }, now func() time.Time) *Fake {
	if now == nil {
		now = time.Now
	}
	f := &Fake{objects: map[string][]byte{}, now: now, Requests: map[string]int{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	f.URL = f.srv.URL
	t.Cleanup(f.srv.Close)
	return f
}

// Config is an objstore.Config for the fake.
func (f *Fake) Config() objstore.Config {
	return objstore.Config{Endpoint: f.URL, Bucket: Bucket, Region: Region, AccessKeyID: AccessKeyID,
		SecretAccessKey: SecretAccessKey}
}

// HTTP is a client for the fake's requests with connections of its own.
// Those of http.DefaultTransport are shared by every test of the binary,
// and each httptest.Server closes the idle ones as it closes, which can
// fail another test's request as it is answered: "CloseIdleConnections
// called" (#248).
func (f *Fake) HTTP() *http.Client { return f.srv.Client() }

// Put stores an object directly.
func (f *Fake) Put(key string, body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[key] = append([]byte(nil), body...)
}

// Get returns an object directly.
func (f *Fake) Get(key string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.objects[key]
	return b, ok
}

// Keys returns the keys starting with prefix, sorted.
func (f *Fake) Keys(prefix string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for k := range f.objects {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Count returns how many requests of method passed their signature
// check.
func (f *Fake) Count(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Requests[method]
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	if code := f.verify(r); code != 0 {
		http.Error(w, "signature", code)
		return
	}
	f.mu.Lock()
	f.Requests[r.Method]++
	fail := f.Fail
	f.mu.Unlock()
	if fail != nil {
		if code := fail(r); code != 0 {
			http.Error(w, "injected", code)
			return
		}
	}
	path := strings.TrimPrefix(r.URL.Path, "/")
	bucket, key, _ := strings.Cut(path, "/")
	if bucket != Bucket {
		http.Error(w, "no such bucket", http.StatusNotFound)
		return
	}
	if key == "" {
		if r.Method != http.MethodGet || r.URL.Query().Get("list-type") != "2" {
			http.Error(w, "unsupported", http.StatusNotImplemented)
			return
		}
		f.list(w, r.URL.Query())
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		b, ok := f.objects[key]
		if !ok {
			http.Error(w, "no such key", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		if r.Method == http.MethodGet {
			_, _ = w.Write(b)
		}
	case http.MethodPut:
		if src := r.Header.Get(objstore.CopySourceHeader); src != "" {
			f.copyObject(w, src, key)
			return
		}
		b, err := io.ReadAll(r.Body)
		if err != nil || int64(len(b)) != r.ContentLength {
			http.Error(w, "short body", http.StatusBadRequest)
			return
		}
		if want := r.Header.Get(objstore.ChecksumHeader); want != "" {
			sum := sha256.Sum256(b)
			if base64.StdEncoding.EncodeToString(sum[:]) != want {
				http.Error(w, "BadDigest", http.StatusBadRequest)
				return
			}
		}
		f.objects[key] = b
	case http.MethodDelete:
		delete(f.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "unsupported", http.StatusMethodNotAllowed)
	}
}

// copyObject answers a CopyObject of src (/bucket/key, escaped) to key,
// as S3 does: 404 for a source that is gone. Called with f.mu held.
func (f *Fake) copyObject(w http.ResponseWriter, src, key string) {
	raw, err := url.PathUnescape(src)
	bucket, from, _ := strings.Cut(strings.TrimPrefix(raw, "/"), "/")
	b, ok := f.objects[from]
	if err != nil || bucket != Bucket || !ok {
		http.Error(w, "NoSuchKey", http.StatusNotFound)
		return
	}
	f.objects[key] = append([]byte(nil), b...)
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header + `<CopyObjectResult><ETag>"x"</ETag></CopyObjectResult>`))
}

// list answers a ListObjectsV2, with continuation tokens that are the
// last key of the page before.
func (f *Fake) list(w http.ResponseWriter, q url.Values) {
	size := f.PageSize
	if size <= 0 {
		size = 1000
	}
	keys := f.Keys(q.Get("prefix"))
	after := q.Get("continuation-token")
	page := objstore.ListPage{}
	f.mu.Lock()
	for _, k := range keys {
		if after != "" && k <= after {
			continue
		}
		if len(page.Contents) == size {
			page.IsTruncated = true
			page.NextContinuationToken = page.Contents[len(page.Contents)-1].Key
			break
		}
		page.Contents = append(page.Contents, objstore.Object{Key: k, Size: int64(len(f.objects[k]))})
	}
	f.mu.Unlock()
	var b bytes.Buffer
	b.WriteString(xml.Header)
	_ = xml.NewEncoder(&b).Encode(struct {
		XMLName xml.Name `xml:"ListBucketResult"`
		objstore.ListPage
	}{ListPage: page})
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write(b.Bytes())
}

// verify checks a request's presigned signature and expiry, returning
// the status to refuse it with, or 0.
func (f *Fake) verify(r *http.Request) int {
	q := r.URL.Query()
	if q.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" {
		return http.StatusForbidden
	}
	cred := strings.Split(q.Get("X-Amz-Credential"), "/")
	if len(cred) != 5 || cred[0] != AccessKeyID || cred[2] != Region || cred[3] != "s3" || cred[4] != "aws4_request" {
		return http.StatusForbidden
	}
	stamp := q.Get("X-Amz-Date")
	at, err := time.Parse("20060102T150405Z", stamp)
	if err != nil || at.Format("20060102") != cred[1] {
		return http.StatusForbidden
	}
	secs, err := strconv.Atoi(q.Get("X-Amz-Expires"))
	if err != nil || secs <= 0 {
		return http.StatusForbidden
	}
	if now := f.now(); now.After(at.Add(time.Duration(secs)*time.Second)) || now.Before(at.Add(-15*time.Minute)) {
		return http.StatusForbidden
	}
	headers := map[string]string{}
	for _, h := range strings.Split(q.Get("X-Amz-SignedHeaders"), ";") {
		switch h {
		case "host":
			headers[h] = r.Host
		case "content-length":
			headers[h] = strconv.FormatInt(r.ContentLength, 10)
		case objstore.ChecksumHeader, objstore.CopySourceHeader:
			headers[h] = r.Header.Get(h)
		default:
			return http.StatusForbidden
		}
	}
	// As S3 does, an x-amz-* header the URL didn't sign is refused.
	for name := range r.Header {
		n := strings.ToLower(name)
		if _, ok := headers[n]; !ok && strings.HasPrefix(n, "x-amz-") {
			return http.StatusForbidden
		}
	}
	if _, ok := headers["host"]; !ok {
		return http.StatusForbidden
	}
	if r.Method == http.MethodPut {
		if _, ok := headers["content-length"]; !ok {
			return http.StatusForbidden
		}
	}
	canonical := objstore.CanonicalRequest(r.Method, objstore.EscapePath(r.URL.Path), objstore.CanonicalQuery(q), headers)
	want := objstore.Signature(SecretAccessKey, cred[1], Region, stamp, canonical)
	if !hmac.Equal([]byte(want), []byte(q.Get("X-Amz-Signature"))) {
		return http.StatusForbidden
	}
	return 0
}
