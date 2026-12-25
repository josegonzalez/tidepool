package ui

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/go-chi/chi/v5"
)

// newRouter returns a router with the embedded UI mounted, and the logs
// it writes.
func newRouter(t *testing.T) (http.Handler, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	u, err := New(Options{Logger: slog.New(slog.NewTextHandler(&logs, nil)), Viewer: adminViewer})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	u.Mount(r)
	return r, &logs
}

func get(t *testing.T, h http.Handler, target string, mod ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for _, m := range mod {
		m(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Content-Type") == "text/html; charset=utf-8" && rec.Header().Get("Content-Encoding") == "" {
		checkPageFiles(t, rec.Body.String())
	}
	return rec
}

func TestHomePage(t *testing.T) {
	t.Parallel()
	h, _ := newRouter(t)
	rec := get(t, h, "/")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"<title>Activity · Tidepool</title>",
		`<html lang="en">`,
		`<a href="/" class="active" aria-current="page">Activity</a>`,
		`<a href="/vms">Servers</a>`,
		`<a href="/sessions">Sessions</a>`,
		`<a href="/hosts">Hosts</a>`,
		`<a href="/access">Access</a>`,
		`href="/vms/new">+ New server</a>`,
		`data-theme-toggle`,
		`id="account-menu"`,
		`<a href="/login">Sign in</a>`,
		`id="mobile-menu"`,
		`setTheme('dark')`,
		`>My servers</h1>`,
		`data-empty="servers"`,
		`+ New server from a template`,
		`>Activity</h2>`,
		`data-empty="activity"`,
		`"allowEval":false`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the home page lacks %s", want)
		}
	}
	// Only admins see the Admin link.
	if strings.Contains(body, ">Admin</a>") {
		t.Error("the signed-out home page links the admin pages")
	}
	// Every asset is linked by its hashed URL, and app.js loads before
	// Alpine.
	links := regexp.MustCompile(`(?:href|src)="(/static/[^"]+)"`).FindAllStringSubmatch(body, -1)
	if len(links) != 6 {
		t.Fatalf("static links = %v, want 6", links)
	}
	hashed := regexp.MustCompile(`^/static/.+\.[0-9a-f]{12}\.(css|js|svg)$`)
	for _, l := range links {
		if !hashed.MatchString(l[1]) {
			t.Errorf("%s is not a hashed URL", l[1])
		}
		if rec := get(t, h, l[1]); rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d", l[1], rec.Code)
		}
	}
	if app, alpine := strings.Index(body, "/static/js/app."), strings.Index(body, "/static/vendor/alpine-csp.min."); app < 0 || alpine < app {
		t.Error("app.js must load before Alpine")
	}
}

func TestEveryUIResponseHasSecurityHeaders(t *testing.T) {
	t.Parallel()
	h, _ := newRouter(t)
	u, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	css, _ := u.assets.url(bundleCSS)
	for _, target := range []string{"/", css, "/static/vendor/htmx.min.js", "/static/nope.js"} {
		rec := get(t, h, target)
		if got := rec.Header().Get("Content-Security-Policy"); got != ContentSecurityPolicy {
			t.Errorf("%s: Content-Security-Policy = %q", target, got)
		}
		for name, want := range map[string]string{
			"X-Frame-Options":        "DENY",
			"Referrer-Policy":        "same-origin",
			"X-Content-Type-Options": "nosniff",
		} {
			if got := rec.Header().Get(name); got != want {
				t.Errorf("%s: %s = %q, want %q", target, name, got, want)
			}
		}
	}
}

func TestThemeIsRenderedFromTheCookie(t *testing.T) {
	t.Parallel()
	h, _ := newRouter(t)
	for _, tc := range []struct{ cookie, want string }{
		{"", `<html lang="en">`},
		{"auto", `<html lang="en">`},
		{"light", `<html lang="en" data-theme="light">`},
		{"dark", `<html lang="en" data-theme="dark">`},
		{"dark-mode", `<html lang="en">`},
	} {
		rec := get(t, h, "/", func(r *http.Request) {
			if tc.cookie != "" {
				r.AddCookie(&http.Cookie{Name: themeCookie, Value: tc.cookie})
			}
		})
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("cookie %q: the page lacks %s", tc.cookie, tc.want)
		}
	}
}

func TestThemeFrom(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{"light": "light", "dark": "dark", "auto": "auto", "": "auto", "purple": "auto"} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if value != "" {
			r.AddCookie(&http.Cookie{Name: themeCookie, Value: value})
		}
		if got := themeFrom(r); got != want {
			t.Errorf("themeFrom(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestNav(t *testing.T) {
	t.Parallel()
	links := nav("Sessions")
	active := 0
	for _, l := range links {
		if l.Active {
			active++
			if l.Label != "Sessions" {
				t.Errorf("%s is active", l.Label)
			}
		}
	}
	if active != 1 {
		t.Errorf("%d links are active, want 1", active)
	}
	if navLinks[2].Active {
		t.Error("nav changed navLinks")
	}
}

// minimalFS is the smallest tree build accepts, with files replaced or
// added by over.
func minimalFS(over map[string]string) fstest.MapFS {
	files := map[string]string{
		"templates/layout.html":     `{{define "layout"}}<html>{{template "content" .}}<link href="{{asset "css/app.css"}}"></html>{{end}}`,
		"templates/pages/home.html": `{{define "content"}}home{{end}}`,
		"static/css/00-base.css":    ":root { --x: 1px; }\n.a { width: var(--x); }",
		"static/js/00-app.js":       "var a = 1;",
		"static/vendor/lib.js":      "lib();",
	}
	for k, v := range over {
		if v == "" {
			delete(files, k)
		} else {
			files[k] = v
		}
	}
	fsys := fstest.MapFS{}
	for k, v := range files {
		fsys[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return fsys
}

func TestBuildErrors(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		over map[string]string
		want string
	}{
		"no css directory":        {map[string]string{"static/css/00-base.css": ""}, "static files"},
		"no js directory":         {map[string]string{"static/js/00-app.js": ""}, "static files"},
		"undefined property":      {map[string]string{"static/css/01-x.css": ".b { color: var(--nope); }"}, "--nope"},
		"undefined in a template": {map[string]string{"templates/pages/x.html": `{{define "content"}}<p data-x="var(--gone)"></p>{{end}}`}, "--gone"},
		"bad javascript":          {map[string]string{"static/js/01-bad.js": "function ("}, "js/app.js"},
		"no layout":               {map[string]string{"templates/layout.html": ""}, "templates"},
		"bad layout":              {map[string]string{"templates/layout.html": `{{define "layout"}}{{end`}, "templates"},
		"no pages":                {map[string]string{"templates/pages/home.html": ""}, "no templates in pages/"},
		"bad page":                {map[string]string{"templates/pages/x.html": `{{define "content"}}{{.Nope}}{{end}}`}, "rendering x"},
		"page parse error":        {map[string]string{"templates/pages/x.html": `{{define "content"}}{{if}}{{end}}`}, "templates"},
		"unknown asset":           {map[string]string{"templates/pages/x.html": `{{define "content"}}{{asset "vendor/gone.js"}}{{end}}`}, `no static file "vendor/gone.js"`},
	} {
		_, err := build(minimalFS(tc.over), Options{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
	if _, err := build(minimalFS(nil), Options{}); err != nil {
		t.Errorf("minimal tree: %v", err)
	}
}

func TestRenderFailureIsA500(t *testing.T) {
	t.Parallel()
	// The page renders at startup, but not with a dark theme.
	fsys := minimalFS(map[string]string{
		"templates/pages/home.html": `{{define "content"}}{{if eq .Theme "dark"}}{{asset "nope"}}{{end}}ok{{end}}`,
	})
	var logs bytes.Buffer
	u, err := build(fsys, Options{Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	u.Mount(r)
	rec := get(t, r, "/", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: themeCookie, Value: "dark"}) })
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "<html>") {
		t.Errorf("GET / = %d %q, want a plain 500", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if !strings.Contains(logs.String(), "rendering a page") || !strings.Contains(logs.String(), "page=home") {
		t.Errorf("logs = %s", logs.String())
	}
	if rec := get(t, r, "/"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ok") {
		t.Errorf("GET / without the cookie = %d %q", rec.Code, rec.Body)
	}
}

func TestRenderUnknownPage(t *testing.T) {
	t.Parallel()
	u, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := u.pages.render(io.Discard, "nope", pageData{}); err == nil || !strings.Contains(err.Error(), `no page "nope"`) {
		t.Errorf("render(nope) = %v", err)
	}
	if u.logger != slog.Default() {
		t.Error("the default logger is not slog.Default()")
	}
}

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestRenderWriteError(t *testing.T) {
	t.Parallel()
	u, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := u.pages.render(failingWriter{}, "home", pageData{Theme: themeAuto}); err != io.ErrClosedPipe {
		t.Errorf("render to a failing writer = %v", err)
	}
}

// htmx runs within the Content-Security-Policy: no eval, no scripts in
// swapped content, no injected indicator styles, and swaps never settle
// a style attribute, which htmx would apply with setAttribute (#206).
func TestHTMXConfigFitsTheContentSecurityPolicy(t *testing.T) {
	t.Parallel()
	h, _ := newRouter(t)
	body := get(t, h, "/").Body.String()
	m := regexp.MustCompile(`<meta name="htmx-config" content='([^']*)'>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no htmx-config meta element")
	}
	var config struct {
		AllowEval              *bool    `json:"allowEval"`
		AllowScriptTags        *bool    `json:"allowScriptTags"`
		IncludeIndicatorStyles *bool    `json:"includeIndicatorStyles"`
		AttributesToSettle     []string `json:"attributesToSettle"`
	}
	if err := json.Unmarshal([]byte(m[1]), &config); err != nil {
		t.Fatalf("htmx-config %q: %v", m[1], err)
	}
	for name, v := range map[string]*bool{"allowEval": config.AllowEval, "allowScriptTags": config.AllowScriptTags, "includeIndicatorStyles": config.IncludeIndicatorStyles} {
		if v == nil || *v {
			t.Errorf("htmx-config %s is not false", name)
		}
	}
	if config.AttributesToSettle == nil || slices.Contains(config.AttributesToSettle, "style") {
		t.Errorf("htmx-config attributesToSettle = %q, want a list without style", config.AttributesToSettle)
	}
}

// The Content-Security-Policy allows no inline scripts or styles, so the
// templates must not have any.
func TestTemplatesHaveNoInlineScriptsOrStyles(t *testing.T) {
	t.Parallel()
	patterns := map[string]*regexp.Regexp{
		"a style attribute":     regexp.MustCompile(`\sstyle=`),
		"a <style> element":     regexp.MustCompile(`<style`),
		"an inline <script>":    regexp.MustCompile(`<script(?:\s[^>]*)?>`),
		"an on* event handler":  regexp.MustCompile(`\son[a-z]+=`),
		"a javascript: URL":     regexp.MustCompile(`javascript:`),
		"an x-bind:style":       regexp.MustCompile(`(?::|x-bind:)style=`),
		"an arrow function":     regexp.MustCompile(`=>`),
		"a template literal":    regexp.MustCompile("`"),
		"a property assignment": regexp.MustCompile(`@[a-z.:-]+="[^"]*\.[A-Za-z]+\s*=[^=]`),
	}
	scriptWithSrc := regexp.MustCompile(`<script\s[^>]*src=`)
	files, err := fsGlobAll("templates")
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		for what, re := range patterns {
			for _, m := range re.FindAllString(body, -1) {
				if what == "an inline <script>" && scriptWithSrc.MatchString(m) {
					continue
				}
				t.Errorf("%s has %s: %q", name, what, m)
			}
		}
	}
}
