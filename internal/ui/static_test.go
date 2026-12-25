package ui

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

// fsGlobAll returns every embedded file under dir, by path.
func fsGlobAll(dir string) (map[string]string, error) {
	out := map[string]string{}
	err := fs.WalkDir(embedded, dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(embedded, p)
		out[p] = string(data)
		return err
	})
	return out, err
}

func TestHashedPath(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"vendor/htmx.min.js": "vendor/htmx.min.abc.js",
		"css/app.css":        "css/app.abc.css",
		"vendor/VERSIONS":    "vendor/VERSIONS.abc",
	} {
		if got := hashedPath(in, "abc"); got != want {
			t.Errorf("hashedPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestContentType(t *testing.T) {
	t.Parallel()
	for p, want := range map[string]string{
		"a.css":           "text/css; charset=utf-8",
		"a.js":            "text/javascript; charset=utf-8",
		"a.woff2":         "font/woff2",
		"a.svg":           "image/svg+xml",
		"a.png":           "image/png",
		"a.txt":           "text/plain; charset=utf-8",
		"vendor/VERSIONS": "text/plain; charset=utf-8",
		"a.bin":           "application/octet-stream",
	} {
		if got := contentType(p); got != want {
			t.Errorf("contentType(%q) = %q, want %q", p, got, want)
		}
	}
}

func TestStaticCaching(t *testing.T) {
	t.Parallel()
	h, _ := newRouter(t)
	u, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	htmx, err := u.assets.url("vendor/htmx.min.js")
	if err != nil {
		t.Fatal(err)
	}

	// The hashed URL is cached for a year.
	rec := get(t, h, htmx)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d", htmx, rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != cacheImmutable {
		t.Errorf("hashed Cache-Control = %q", got)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/javascript; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	want, _ := fs.ReadFile(embedded, "static/vendor/htmx.min.js")
	if !bytes.Equal(rec.Body.Bytes(), want) {
		t.Error("the hashed URL serves different bytes")
	}
	sum := sha256.Sum256(want)
	if !strings.Contains(htmx, hex.EncodeToString(sum[:])[:hashLength]) {
		t.Errorf("%s does not carry the content's hash", htmx)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}

	// The plain URL is revalidated, with the same ETag.
	rec = get(t, h, "/static/vendor/htmx.min.js")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != cacheRevalidate || rec.Header().Get("ETag") != etag {
		t.Errorf("plain URL = %d, Cache-Control %q, ETag %q", rec.Code, rec.Header().Get("Cache-Control"), rec.Header().Get("ETag"))
	}
	rec = get(t, h, "/static/vendor/htmx.min.js", func(r *http.Request) { r.Header.Set("If-None-Match", etag) })
	if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
		t.Errorf("conditional GET = %d with %d bytes, want 304", rec.Code, rec.Body.Len())
	}

	// Bundle sources aren't served on their own, and unknown files 404.
	for _, p := range []string{"/static/css/00-base.css", "/static/js/00-shell.js", "/static/nope.js", "/static/vendor/htmx.min.000000000000.js"} {
		if rec := get(t, h, p); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, rec.Code)
		}
	}
}

func TestBundles(t *testing.T) {
	t.Parallel()
	u, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	css := string(u.assets.byPath[bundleCSS].body)
	if strings.Contains(css, "/*") {
		t.Error("app.css is not minified")
	}
	if !strings.Contains(css, ".topbar") || !strings.Contains(css, ".drawer") || !strings.Contains(css, ".state-running") {
		t.Error("app.css lacks a source file")
	}
	// Media queries in range syntax survive minifying.
	for _, q := range []string{`\(width\s*<=\s*900px\)`, `\(width\s*>\s*900px\)`} {
		if !regexp.MustCompile(q).MatchString(css) {
			t.Errorf("app.css lacks the media query %s", q)
		}
	}
	// Fonts are linked by their hashed URLs.
	font, _ := u.assets.url("vendor/ibm-plex-mono-latin-400-normal.woff2")
	if !strings.Contains(css, font) {
		t.Errorf("app.css does not link %s", font)
	}
	if regexp.MustCompile(`/static/vendor/[a-z0-9-]+\.woff2`).MatchString(css) {
		t.Error("app.css links a font by its plain URL")
	}
	js := string(u.assets.byPath[bundleJS].body)
	if !strings.Contains(js, `Alpine.data("shell"`) || strings.Contains(js, "// The page shell") {
		t.Errorf("app.js is not the minified shell: %.200s", js)
	}
}

func TestJoinSources(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{
		"css/b.css":       {Data: []byte("b{}")},
		"css/a.css":       {Data: []byte("a{}\n")},
		"css/notes.txt":   {Data: []byte("skip")},
		"css/sub/c.css":   {Data: []byte("skip")},
		"css/empty.css":   {Data: []byte("")},
		"css/z-last.css":  {Data: []byte("z{}")},
		"other/ignored.c": {Data: []byte("x")},
	}
	got, err := joinSources(fsys, "css", ".css")
	if err != nil {
		t.Fatal(err)
	}
	if want := "a{}\nb{}\nz{}\n"; string(got) != want {
		t.Errorf("joinSources = %q, want %q", got, want)
	}
	if _, err := joinSources(fsys, "missing", ".css"); err == nil {
		t.Error("a missing directory is not an error")
	}
}

func TestURLRewriterPrefersTheLongestPath(t *testing.T) {
	t.Parallel()
	a := &assets{byPath: map[string]*asset{}, byHashed: map[string]*asset{}}
	a.add("a.js", []byte("1"))
	a.add("a.js.map", []byte("2"))
	short, _ := a.url("a.js")
	long, _ := a.url("a.js.map")
	got := a.urlRewriter().Replace(`url("/static/a.js.map") url("/static/a.js") url("/static/b.js")`)
	want := `url("` + long + `") url("` + short + `") url("/static/b.js")`
	if got != want {
		t.Errorf("urlRewriter = %s, want %s", got, want)
	}
}

func TestCheckCustomProps(t *testing.T) {
	t.Parallel()
	templates := fstest.MapFS{"a.html": {Data: []byte(`<p data-x="var(--from-template)">`)}}
	if err := checkCustomProps(templates, ":root { --from-template: 1; --a: 2; } .x { a: var(--a); b: var(--b, 0); }"); err != nil {
		t.Errorf("defined properties: %v", err)
	}
	err := checkCustomProps(templates, ".x { a: var(--z); b: var(--y); c: var(--z); }")
	if err == nil || !strings.Contains(err.Error(), "--from-template, --y, --z") || !strings.Contains(err.Error(), "var(--name, <fallback>)") {
		t.Errorf("undefined properties: %v", err)
	}
	// Comments neither define nor read properties.
	err = checkCustomProps(fstest.MapFS{}, "/* --c: 1; */ .x { a: var(--c); }\n/* var(--d)\n */ :root { --e: 1; }")
	if err == nil || !strings.Contains(err.Error(), "never defined: --c (") {
		t.Errorf("properties in comments: %v", err)
	}
}

func TestAcceptsGzip(t *testing.T) {
	t.Parallel()
	for header, want := range map[string]bool{
		"":                     false,
		"gzip":                 true,
		"GZIP":                 true,
		"br, gzip, deflate":    true,
		"gzip;q=0.5":           true,
		"gzip;q=0":             false,
		"gzip; q=0.000":        false,
		"*":                    true,
		"*;q=0":                false,
		"identity":             false,
		"br;q=1, deflate":      false,
		"gzip;q=nonsense":      true,
		"deflate, gzip ; q=1 ": true,
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if header != "" {
			r.Header.Set("Accept-Encoding", header)
		}
		if got := acceptsGzip(r); got != want {
			t.Errorf("acceptsGzip(%q) = %v, want %v", header, got, want)
		}
	}
}

func TestStaticGzip(t *testing.T) {
	t.Parallel()
	h, _ := newRouter(t)
	u, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	css, _ := u.assets.url(bundleCSS)
	acceptGzip := func(r *http.Request) { r.Header.Set("Accept-Encoding", "gzip, br") }

	plain := get(t, h, css)
	zipped := get(t, h, css, acceptGzip)
	for _, rec := range []*httptest.ResponseRecorder{plain, zipped} {
		if rec.Code != http.StatusOK || rec.Header().Get("Vary") != "Accept-Encoding" {
			t.Errorf("GET %s = %d, Vary %q", css, rec.Code, rec.Header().Get("Vary"))
		}
	}
	if plain.Header().Get("Content-Encoding") != "" || zipped.Header().Get("Content-Encoding") != "gzip" {
		t.Errorf("Content-Encoding = %q and %q", plain.Header().Get("Content-Encoding"), zipped.Header().Get("Content-Encoding"))
	}
	if plain.Header().Get("ETag") == zipped.Header().Get("ETag") {
		t.Error("the gzipped copy shares the plain ETag")
	}
	if zipped.Body.Len() >= plain.Body.Len() {
		t.Errorf("gzipped %d bytes, plain %d", zipped.Body.Len(), plain.Body.Len())
	}
	zr, err := gzip.NewReader(zipped.Body)
	if err != nil {
		t.Fatal(err)
	}
	unzipped, err := io.ReadAll(zr)
	if err != nil || !bytes.Equal(unzipped, plain.Body.Bytes()) {
		t.Errorf("the gzipped copy doesn't unzip to the file: %v", err)
	}

	// Each copy revalidates with its own ETag.
	rec := get(t, h, css, acceptGzip, func(r *http.Request) { r.Header.Set("If-None-Match", zipped.Header().Get("ETag")) })
	if rec.Code != http.StatusNotModified {
		t.Errorf("conditional gzipped GET = %d, want 304", rec.Code)
	}
	rec = get(t, h, css, acceptGzip, func(r *http.Request) { r.Header.Set("If-None-Match", plain.Header().Get("ETag")) })
	if rec.Code != http.StatusOK {
		t.Errorf("gzipped GET with the plain ETag = %d, want 200", rec.Code)
	}

	// Fonts are compressed already and are never gzipped.
	font := get(t, h, "/static/vendor/ibm-plex-mono-latin-400-normal.woff2", acceptGzip)
	if font.Header().Get("Content-Encoding") != "" || font.Header().Get("Vary") != "" {
		t.Errorf("font: Content-Encoding %q, Vary %q", font.Header().Get("Content-Encoding"), font.Header().Get("Vary"))
	}
	// Every vendored text file has a gzipped copy.
	for p, f := range u.assets.byPath {
		if compressible(f.contentType) && len(f.body) > 1024 && f.gzipped == nil {
			t.Errorf("%s has no gzipped copy", p)
		}
	}
}

// A file that gzip would make bigger is served as is.
func TestTinyFilesAreNotGzipped(t *testing.T) {
	t.Parallel()
	a := &assets{byPath: map[string]*asset{}, byHashed: map[string]*asset{}}
	a.add("a.js", []byte("x"))
	if a.byPath["a.js"].gzipped != nil {
		t.Error("a one-byte file was gzipped")
	}
}

// The vendored files match vendor/SHA256SUMS, which scripts/uideps.sh
// writes, and the list names every vendored file.
func TestVendoredFilesMatchTheirChecksums(t *testing.T) {
	t.Parallel()
	sums, err := fs.ReadFile(embedded, "static/vendor/SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{"SHA256SUMS": true, "VERSIONS": true}
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		sum, name, ok := strings.Cut(sc.Text(), "  ")
		if !ok {
			t.Fatalf("bad SHA256SUMS line %q", sc.Text())
		}
		listed[name] = true
		data, err := fs.ReadFile(embedded, "static/vendor/"+name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got := sha256.Sum256(data)
		if hex.EncodeToString(got[:]) != sum {
			t.Errorf("%s does not match SHA256SUMS; run scripts/uideps.sh", name)
		}
	}
	entries, err := fs.ReadDir(embedded, "static/vendor")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !listed[e.Name()] {
			t.Errorf("static/vendor/%s is not in SHA256SUMS", e.Name())
		}
	}
	versions, _ := fs.ReadFile(embedded, "static/vendor/VERSIONS")
	for _, pkg := range []string{"htmx.org ", "htmx-ext-sse ", "htmx-ext-ws ", "@alpinejs/csp ", "@xterm/xterm ", "@xterm/addon-fit ", "asciinema-player ", "@fontsource/ibm-plex-mono "} {
		if !strings.Contains(string(versions), pkg) {
			t.Errorf("VERSIONS lacks %s", pkg)
		}
	}
}

// The main pages keep Logpond's budget of about 60KB gzipped for what they
// load (PRD §11): the bytes served for the page and the files it links, to
// a browser that accepts gzip. Fonts load only when used and the terminal
// and player files only on their pages.
func TestHomePageBudget(t *testing.T) {
	t.Parallel()
	const budget = 60 * 1024
	h, _ := newRouter(t)
	acceptGzip := func(r *http.Request) { r.Header.Set("Accept-Encoding", "gzip, deflate, br") }
	page := get(t, h, "/", acceptGzip).Body.Bytes()
	total := len(page)
	for _, m := range regexp.MustCompile(`(?:href|src)="(/static/[^"]+)"`).FindAllSubmatch(page, -1) {
		rec := get(t, h, string(m[1]), acceptGzip)
		if rec.Header().Get("Content-Encoding") != "gzip" {
			t.Errorf("%s is not served gzipped", m[1])
		}
		t.Logf("%6d %s", rec.Body.Len(), m[1])
		total += rec.Body.Len()
	}
	if total > budget {
		t.Errorf("the home page loads %d bytes over the wire, over the %d budget", total, budget)
	}
	t.Logf("the home page loads %d bytes over the wire", total)
}
