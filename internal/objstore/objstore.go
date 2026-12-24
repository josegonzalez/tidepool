// Package objstore is the S3-compatible object storage subset Tidepool
// uses (PRD §7.9.5): AWS Signature Version 4 query presigning, so that
// the keys in storage.object_storage never leave the control server, and
// the few operations the control server makes itself with them.
//
// URLs are path-style (endpoint/bucket/key), which every S3-compatible
// store serves. A presigned URL signs the host header, a PUT's
// Content-Length and, for a blob, its x-amz-checksum-sha256, and its
// query, so whoever holds it can make exactly that request, on exactly
// that key, until it expires. S3 refuses a presigned request carrying
// x-amz-* headers it didn't sign, so no other is allowed.
package objstore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Operations a URL can be presigned for.
const (
	OpGet    = "GET"
	OpPut    = "PUT"
	OpDelete = "DELETE"
	OpHead   = "HEAD"
	// OpList is a ListObjectsV2 of the bucket, a GET with the prefix in
	// its signed query.
	OpList = "LIST"
)

// MaxExpiry is the longest a presigned URL may live, as SigV4 allows.
const MaxExpiry = 7 * 24 * time.Hour

// defaultRegion is the signing region when none is configured.
const defaultRegion = "us-east-1"

// Config is a bucket and its keys.
type Config struct {
	// Endpoint is an http(s) URL without credentials, query or fragment.
	Endpoint string
	Bucket   string
	Region   string
	// AccessKeyID and SecretAccessKey sign requests.
	AccessKeyID     string
	SecretAccessKey string
}

// ErrNotConfigured means there is no endpoint, bucket or keys.
var ErrNotConfigured = errors.New("objstore: object storage isn't configured (storage.object_storage)")

// Client presigns and makes requests on one bucket.
type Client struct {
	cfg  Config
	base *url.URL
	now  func() time.Time
	http *http.Client
}

// New returns a Client for cfg, with now as its clock (time.Now when
// nil) and hc for its own requests (http.DefaultClient when nil).
func New(cfg Config, now func() time.Time, hc *http.Client) (*Client, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" || cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" {
		return nil, ErrNotConfigured
	}
	u, err := url.Parse(strings.TrimRight(cfg.Endpoint, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("objstore: the endpoint isn't an http(s) URL")
	}
	if cfg.Region == "" {
		cfg.Region = defaultRegion
	}
	if now == nil {
		now = time.Now
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Client{cfg: cfg, base: u, now: now, http: hc}, nil
}

// Presign returns a URL that makes op on key (for OpList, a listing of
// the keys starting with key, from the continuation token after, "" for
// the first page) for expires, and the HTTP method to use it with. A
// PUT's URL signs its Content-Length, size, so it stores only that many
// bytes; size is ignored for the other operations.
func (c *Client) Presign(op, key, after string, size int64, expires time.Duration) (method, rawURL string, err error) {
	if expires <= 0 || expires > MaxExpiry {
		return "", "", fmt.Errorf("objstore: expiry %s is out of range", expires)
	}
	q := url.Values{}
	path := "/" + c.cfg.Bucket
	method = op
	switch op {
	case OpGet, OpPut, OpDelete, OpHead:
		if key == "" {
			return "", "", errors.New("objstore: an object operation needs a key")
		}
		path += "/" + key
	case OpList:
		method = http.MethodGet
		q.Set("list-type", "2")
		q.Set("prefix", key)
		if after != "" {
			q.Set("continuation-token", after)
		}
	default:
		return "", "", fmt.Errorf("objstore: unknown operation %q", op)
	}
	length := int64(-1)
	if op == OpPut {
		if size < 0 {
			return "", "", errors.New("objstore: a PUT needs its size")
		}
		length = size
	}
	return method, c.sign(method, path, q, length, nil, expires), nil
}

// ChecksumHeader is the header that carries a PUT's SHA-256, base64, so
// the store refuses a body that doesn't match it.
const ChecksumHeader = "x-amz-checksum-sha256"

// PresignPut is Presign of a PUT of size bytes whose SHA-256 is sum
// (hex): it signs ChecksumHeader too, and returns the headers the
// request must carry.
func (c *Client) PresignPut(key string, size int64, sum string, expires time.Duration) (rawURL string, headers map[string]string,
	err error) {
	raw, err := hex.DecodeString(sum)
	if err != nil || len(raw) != sha256.Size {
		return "", nil, errors.New("objstore: a checksum is a hex SHA-256")
	}
	if _, _, err := c.Presign(OpPut, key, "", size, expires); err != nil {
		return "", nil, err
	}
	headers = map[string]string{ChecksumHeader: base64.StdEncoding.EncodeToString(raw)}
	return c.sign(http.MethodPut, "/"+c.cfg.Bucket+"/"+key, url.Values{}, size, headers, expires), headers, nil
}

// sign presigns method on path (unescaped, starting with /) with the
// query q, the Content-Length length unless it is negative, and the
// extra headers (lower-case names).
func (c *Client) sign(method, path string, q url.Values, length int64, extra map[string]string, expires time.Duration) string {
	now := c.now().UTC()
	date := now.Format("20060102")
	stamp := now.Format("20060102T150405Z")
	scope := date + "/" + c.cfg.Region + "/s3/aws4_request"
	q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	q.Set("X-Amz-Credential", c.cfg.AccessKeyID+"/"+scope)
	q.Set("X-Amz-Date", stamp)
	q.Set("X-Amz-Expires", strconv.Itoa(int(expires/time.Second)))
	headers := map[string]string{"host": c.base.Host}
	if length >= 0 {
		headers["content-length"] = strconv.FormatInt(length, 10)
	}
	for k, v := range extra {
		headers[k] = v
	}
	q.Set("X-Amz-SignedHeaders", SignedHeaders(headers))
	basePath := strings.TrimRight(c.base.Path, "/")
	uri := EscapePath(basePath + path)
	canonical := CanonicalQuery(q)
	sig := Signature(c.cfg.SecretAccessKey, date, c.cfg.Region, stamp,
		CanonicalRequest(method, uri, canonical, headers))
	return c.base.Scheme + "://" + c.base.Host + uri + "?" + canonical + "&X-Amz-Signature=" + sig
}

// CanonicalRequest is SigV4's canonical request for a presigned URL
// signing headers (lower-case names), with an unsigned payload.
func CanonicalRequest(method, escapedPath, canonicalQuery string, headers map[string]string) string {
	names := sortedNames(headers)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + ":" + strings.TrimSpace(headers[n]) + "\n")
	}
	return method + "\n" + escapedPath + "\n" + canonicalQuery + "\n" + b.String() + "\n" +
		strings.Join(names, ";") + "\nUNSIGNED-PAYLOAD"
}

// SignedHeaders is X-Amz-SignedHeaders for headers.
func SignedHeaders(headers map[string]string) string { return strings.Join(sortedNames(headers), ";") }

func sortedNames(headers map[string]string) []string {
	names := make([]string, 0, len(headers))
	for n := range headers {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Signature is the hex SigV4 signature of a canonical request.
func Signature(secret, date, region, stamp, canonicalRequest string) string {
	sum := sha256.Sum256([]byte(canonicalRequest))
	scope := date + "/" + region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	k := hmacSHA256([]byte("AWS4"+secret), date)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, "s3")
	k = hmacSHA256(k, "aws4_request")
	return hex.EncodeToString(hmacSHA256(k, toSign))
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// CanonicalQuery is q sorted by key and value, each escaped as SigV4
// wants, without X-Amz-Signature.
func CanonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		if k != "X-Amz-Signature" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, Escape(k)+"="+Escape(v))
		}
	}
	return strings.Join(parts, "&")
}

// Escape escapes s as SigV4 wants: every byte but A-Z, a-z, 0-9 and
// -_.~ as %XX.
func Escape(s string) string { return escape(s, false) }

// EscapePath is Escape keeping "/".
func EscapePath(s string) string { return escape(s, true) }

func escape(s string, keepSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ('A' <= ch && ch <= 'Z') || ('a' <= ch && ch <= 'z') || ('0' <= ch && ch <= '9') ||
			ch == '-' || ch == '_' || ch == '.' || ch == '~' || (keepSlash && ch == '/') {
			b.WriteByte(ch)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", ch)
	}
	return b.String()
}

// Object is one key of a listing.
type Object struct {
	Key  string `xml:"Key"`
	Size int64  `xml:"Size"`
}

// ListPage is one page of a ListObjectsV2.
type ListPage struct {
	Contents              []Object `xml:"Contents"`
	IsTruncated           bool     `xml:"IsTruncated"`
	NextContinuationToken string   `xml:"NextContinuationToken"`
}

// maxListPage bounds a listing page's body.
const maxListPage = 8 << 20

// ParseList reads a ListObjectsV2 answer.
func ParseList(r io.Reader) (ListPage, error) {
	var p ListPage
	if err := xml.NewDecoder(io.LimitReader(r, maxListPage)).Decode(&p); err != nil {
		return ListPage{}, fmt.Errorf("objstore: reading a listing: %w", err)
	}
	return p, nil
}

// StatusError is an answer that wasn't a success.
type StatusError struct {
	Op     string
	Status int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("objstore: %s answered %d %s", e.Op, e.Status, http.StatusText(e.Status))
}

// IsNotFound reports whether err is a 404.
func IsNotFound(err error) bool {
	se, ok := errors.AsType[*StatusError](err)
	return ok && se.Status == http.StatusNotFound
}

// presignedTTL is how long the URLs the client uses itself live.
const presignedTTL = 5 * time.Minute

// do makes op on key with the client's own keys.
func (c *Client) do(ctx context.Context, op, key, after string) (*http.Response, error) {
	method, u, err := c.Presign(op, key, after, -1, presignedTTL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("objstore: %s: %w", strings.ToLower(op), redactURL(err))
	}
	if resp.StatusCode/100 != 2 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		return nil, &StatusError{Op: strings.ToLower(op), Status: resp.StatusCode}
	}
	return resp, nil
}

// redactURL drops the URL, which holds a signature, from an HTTP
// client's error.
func redactURL(err error) error {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		return ue.Err
	}
	return err
}

// send makes a request the client signed itself, and closes the answer,
// returning a StatusError for one that wasn't a success.
func (c *Client) send(ctx context.Context, op, method, rawURL string, body []byte, headers map[string]string) ([]byte, error) {
	return c.sendReader(ctx, op, method, rawURL, bytes.NewReader(body), int64(len(body)), headers)
}

// sendReader is send of size bytes read from body.
func (c *Client) sendReader(ctx context.Context, op, method, rawURL string, body io.Reader, size int64,
	headers map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, err
	}
	req.ContentLength = size
	if size == 0 {
		req.Body = http.NoBody
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("objstore: %s: %w", op, redactURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		return nil, &StatusError{Op: op, Status: resp.StatusCode}
	}
	return out, nil
}

// Put stores body at key, signing its length and SHA-256.
func (c *Client) Put(ctx context.Context, key string, body []byte) error {
	sum := sha256.Sum256(body)
	u, headers, err := c.PresignPut(key, int64(len(body)), hex.EncodeToString(sum[:]), presignedTTL)
	if err != nil {
		return err
	}
	_, err = c.send(ctx, "put", http.MethodPut, u, body, headers)
	return err
}

// PutReader stores size bytes read from body at key, signing that size
// and sum, their hex SHA-256, so the store refuses a body that doesn't
// match: a large object is sent without holding it in memory. A single
// PUT holds at most 5 GiB on S3.
func (c *Client) PutReader(ctx context.Context, key string, body io.Reader, size int64, sum string) error {
	u, headers, err := c.PresignPut(key, size, sum, presignedTTL)
	if err != nil {
		return err
	}
	_, err = c.sendReader(ctx, "put", http.MethodPut, u, body, size, headers)
	return err
}

// CopySourceHeader names a CopyObject's source.
const CopySourceHeader = "x-amz-copy-source"

// Copy copies the object at src to dst in the bucket, within object
// storage (CopyObject), so its content never passes through the control
// server. A source that is gone is a 404 StatusError.
func (c *Client) Copy(ctx context.Context, src, dst string) error {
	if src == "" || dst == "" {
		return errors.New("objstore: a copy needs both keys")
	}
	headers := map[string]string{CopySourceHeader: EscapePath("/" + c.cfg.Bucket + "/" + src)}
	u := c.sign(http.MethodPut, "/"+c.cfg.Bucket+"/"+dst, url.Values{}, 0, headers, presignedTTL)
	out, err := c.send(ctx, "copy", http.MethodPut, u, nil, headers)
	if err != nil {
		return err
	}
	// CopyObject can answer 200 with an error in its body.
	if bytes.Contains(out, []byte("<Error>")) {
		return &StatusError{Op: "copy", Status: http.StatusInternalServerError}
	}
	return nil
}

// Delete deletes key; one that is gone is no error.
func (c *Client) Delete(ctx context.Context, key string) error {
	resp, err := c.do(ctx, OpDelete, key, "")
	if IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// Open returns key's content, which the caller closes.
func (c *Client) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	resp, err := c.do(ctx, OpGet, key, "")
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// Exists reports whether key exists.
func (c *Client) Exists(ctx context.Context, key string) (bool, error) {
	resp, err := c.do(ctx, OpHead, key, "")
	if IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	return true, nil
}

// maxListPages bounds a Usage walk: a thousand keys a page.
const maxListPages = 100000

// Usage returns the number of keys starting with prefix and their total
// size.
func (c *Client) Usage(ctx context.Context, prefix string) (keys int, bytes int64, err error) {
	return c.UsageEach(ctx, prefix, 0, nil)
}

// ErrTooManyKeys means a listing passed the most keys it may count.
var ErrTooManyKeys = errors.New("objstore: the prefix holds more keys than may be counted")

// UsageEach is Usage that calls each (when not nil) with every key it
// lists and its size, and stops with ErrTooManyKeys past maxKeys keys, which bounds
// its cost (0 for no bound), returning what it counted until then.
func (c *Client) UsageEach(ctx context.Context, prefix string, maxKeys int, each func(key string, size int64)) (keys int, bytes int64, err error) {
	after := ""
	for range maxListPages {
		resp, err := c.do(ctx, OpList, prefix, after)
		if err != nil {
			return 0, 0, err
		}
		page, err := ParseList(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return 0, 0, err
		}
		for _, o := range page.Contents {
			keys++
			bytes += o.Size
			if each != nil {
				each(o.Key, o.Size)
			}
		}
		if maxKeys > 0 && keys > maxKeys {
			return keys, bytes, ErrTooManyKeys
		}
		if !page.IsTruncated || page.NextContinuationToken == "" {
			return keys, bytes, nil
		}
		after = page.NextContinuationToken
	}
	return 0, 0, errors.New("objstore: the listing never ended")
}
