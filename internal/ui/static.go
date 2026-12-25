package ui

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Cache-Control values for static files. A file requested at its hashed
// URL never changes, so browsers keep it for a year without asking again;
// at its plain URL it is revalidated with its ETag on every use.
const (
	cacheImmutable   = "public, max-age=31536000, immutable"
	cacheRevalidate  = "no-cache"
	hashLength       = 12
	staticURLPrefix  = "/static/"
	bundleCSS        = "css/app.css"
	bundleJS         = "js/app.js"
	bundleCSSSources = "css"
	bundleJSSources  = "js"
	vendorPrefix     = "vendor/"
	cssMediaType     = "text/css"
	jsMediaType      = "text/javascript"
)

// asset is one file served under /static/.
type asset struct {
	body        []byte
	contentType string
	etag        string
	// gzipped is body compressed once at startup, for text files where
	// that makes it smaller; nil otherwise. It has its own ETag.
	gzipped     []byte
	gzippedETag string
	// url is the hashed URL templates link to.
	url string
}

// assets holds every static file by its plain path under /static/
// ("vendor/htmx.min.js") and by its hashed path
// ("vendor/htmx.min.3f2a1b9c0d4e.js").
type assets struct {
	byPath   map[string]*asset
	byHashed map[string]*asset
}

// loadAssets reads the static files, builds the CSS and JS bundles,
// minifies them and the pages' own stylesheets and scripts, and checks
// that every custom property the stylesheets and templates read with
// var() is defined.
func loadAssets(static, templates fs.FS) (*assets, error) {
	a := &assets{byPath: map[string]*asset{}, byHashed: map[string]*asset{}}

	// Everything but the bundle sources: the vendored files and images as
	// they are, and Tidepool's own stylesheets and scripts, which only
	// some pages link, minified below.
	type source struct {
		path, mediaType string
		body            []byte
	}
	var own []source
	err := fs.WalkDir(static, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p == bundleCSSSources || p == bundleJSSources {
				return fs.SkipDir
			}
			return nil
		}
		body, err := fs.ReadFile(static, p)
		if err != nil {
			return err
		}
		switch mediaType := ownMediaType(p); mediaType {
		case "":
			a.add(p, body)
		default:
			own = append(own, source{p, mediaType, body})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	css, err := joinSources(static, bundleCSSSources, ".css")
	if err != nil {
		return nil, err
	}
	js, err := joinSources(static, bundleJSSources, ".js")
	if err != nil {
		return nil, err
	}
	own = append(own, source{bundleCSS, cssMediaType, css}, source{bundleJS, jsMediaType, js})
	var sheets []string
	for _, s := range own {
		if s.mediaType == cssMediaType {
			sheets = append(sheets, string(s.body))
		}
	}
	if err := checkCustomProps(templates, strings.Join(sheets, "\n")); err != nil {
		return nil, err
	}
	// Stylesheets link fonts by their plain /static/ URLs; point them at
	// the hashed ones so they are cached for good too.
	rewrite := a.urlRewriter()
	for _, s := range own {
		if s.mediaType == cssMediaType {
			s.body = []byte(rewrite.Replace(string(s.body)))
		}
		min, err := minify(s.mediaType, s.body)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.path, err)
		}
		a.add(s.path, min)
	}
	return a, nil
}

// ownMediaType returns the media type of one of Tidepool's own
// stylesheets and scripts, and "" for any other file: vendored files are
// served byte for byte (vendor/SHA256SUMS).
func ownMediaType(p string) string {
	if strings.HasPrefix(p, vendorPrefix) {
		return ""
	}
	switch path.Ext(p) {
	case ".css":
		return cssMediaType
	case ".js":
		return jsMediaType
	}
	return ""
}

// add registers body at p and at its hashed path.
func (a *assets) add(p string, body []byte) {
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])[:hashLength]
	hashed := hashedPath(p, hash)
	f := &asset{
		body:        body,
		contentType: contentType(p),
		etag:        `"` + hash + `"`,
		url:         staticURLPrefix + hashed,
	}
	if compressible(f.contentType) {
		if gz := gzipBytes(body); len(gz) < len(body) {
			f.gzipped = gz
			f.gzippedETag = `"` + hash + `-gzip"`
		}
	}
	a.byPath[p] = f
	a.byHashed[hashed] = f
}

// compressible reports whether files of a content type are worth
// compressing: text, not fonts or images that are compressed already.
func compressible(contentType string) bool {
	return strings.HasPrefix(contentType, "text/") || contentType == "image/svg+xml"
}

// gzipBytes returns data compressed with gzip at the best compression.
func gzipBytes(data []byte) []byte {
	var buf bytes.Buffer
	// Writes to a bytes.Buffer don't fail, and the level is valid.
	w, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	_, _ = w.Write(data)
	_ = w.Close()
	return buf.Bytes()
}

// acceptsGzip reports whether the request's Accept-Encoding takes gzip
// (or any encoding, "*") with a quality above zero.
func acceptsGzip(r *http.Request) bool {
	for _, header := range r.Header.Values("Accept-Encoding") {
		for part := range strings.SplitSeq(header, ",") {
			coding, params, _ := strings.Cut(part, ";")
			coding = strings.ToLower(strings.TrimSpace(coding))
			if coding != "gzip" && coding != "*" {
				continue
			}
			q := 1.0
			if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
				if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
					q = f
				}
			}
			return q > 0
		}
	}
	return false
}

// hashedPath puts hash before the file's extension:
// vendor/htmx.min.js -> vendor/htmx.min.<hash>.js. A file without an
// extension gets it at the end.
func hashedPath(p, hash string) string {
	ext := path.Ext(p)
	return strings.TrimSuffix(p, ext) + "." + hash + ext
}

// url returns the hashed URL of the static file at p, for templates.
func (a *assets) url(p string) (string, error) {
	f, ok := a.byPath[p]
	if !ok {
		return "", fmt.Errorf("no static file %q", p)
	}
	return f.url, nil
}

// urlRewriter replaces the plain /static/ URLs of known files with their
// hashed URLs, longest path first so one path that starts with another is
// replaced whole.
func (a *assets) urlRewriter() *strings.Replacer {
	paths := make([]string, 0, len(a.byPath))
	for p := range a.byPath {
		paths = append(paths, p)
	}
	slices.SortFunc(paths, func(x, y string) int {
		return cmp.Or(cmp.Compare(len(y), len(x)), strings.Compare(x, y))
	})
	pairs := make([]string, 0, 2*len(paths))
	for _, p := range paths {
		pairs = append(pairs, staticURLPrefix+p, a.byPath[p].url)
	}
	return strings.NewReplacer(pairs...)
}

// serve writes the static file at p, a hashed or plain path under
// /static/, gzipped when the file has a gzipped copy and the request
// accepts it. http.ServeContent answers conditional and range requests.
func (a *assets) serve(w http.ResponseWriter, r *http.Request, p string) {
	cacheControl := cacheImmutable
	f, ok := a.byHashed[p]
	if !ok {
		cacheControl = cacheRevalidate
		if f, ok = a.byPath[p]; !ok {
			http.NotFound(w, r)
			return
		}
	}
	h := w.Header()
	h.Set("Cache-Control", cacheControl)
	h.Set("Content-Type", f.contentType)
	body, etag := f.body, f.etag
	if f.gzipped != nil {
		h.Add("Vary", "Accept-Encoding")
		if acceptsGzip(r) {
			body, etag = f.gzipped, f.gzippedETag
			h.Set("Content-Encoding", "gzip")
		}
	}
	h.Set("ETag", etag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
}

// contentType returns the Content-Type for a static file by its
// extension. Files without one (VERSIONS, SHA256SUMS) are plain text.
func contentType(p string) string {
	switch path.Ext(p) {
	case ".css":
		return "text/css; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".woff2":
		return "font/woff2"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".txt", "":
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}

// joinSources joins the files in dir with the extension ext in name
// order, each ending in a newline so one file's last line never runs into
// the next file's first.
func joinSources(fsys fs.FS, dir, ext string) ([]byte, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	for _, e := range entries { // fs.ReadDir sorts by name
		if e.IsDir() || path.Ext(e.Name()) != ext {
			continue
		}
		data, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		buf.Write(data)
		if len(data) > 0 && data[len(data)-1] != '\n' {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes(), nil
}

var (
	customPropDef = regexp.MustCompile(`(--[A-Za-z0-9_-]+)\s*:`)
	customPropUse = regexp.MustCompile(`var\(\s*(--[A-Za-z0-9_-]+)\s*\)`)
	cssComment    = regexp.MustCompile(`(?s)/\*.*?\*/`)
)

// checkCustomProps fails when a stylesheet or a template reads a custom
// property with var(--name), without a fallback, that nothing defines, so
// a typo stops the server at startup instead of leaving a page unstyled.
// Comments are ignored.
func checkCustomProps(templates fs.FS, css string) error {
	sources := []string{css}
	err := fs.WalkDir(templates, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(templates, p)
		sources = append(sources, string(data))
		return err
	})
	if err != nil {
		return err
	}
	for i, s := range sources {
		sources[i] = cssComment.ReplaceAllString(s, "")
	}
	defined := map[string]bool{}
	for _, s := range sources {
		for _, m := range customPropDef.FindAllStringSubmatch(s, -1) {
			defined[m[1]] = true
		}
	}
	var missing []string
	for _, s := range sources {
		for _, m := range customPropUse.FindAllStringSubmatch(s, -1) {
			if !defined[m[1]] && !slices.Contains(missing, m[1]) {
				missing = append(missing, m[1])
			}
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf("custom properties read with var() but never defined: %s (define them, or give a fallback with var(--name, <fallback>) to opt out)", strings.Join(missing, ", "))
	}
	return nil
}
