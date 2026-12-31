package ui

import (
	"html/template"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"text/template/parse"
)

// What only some pages use is in stylesheets and scripts those pages
// link in their "head" (static/pages/, docs/development.md). These tests
// fail when a page can match a rule of a stylesheet it doesn't link, or
// uses a script it doesn't link: on the templates' source, which covers
// every branch, and on every page the package's tests render, which
// covers the classes that come from Go.

// sheetOrder is the order pages link stylesheets in, after app.css. A
// later one's rules win over an earlier one's of the same specificity.
var sheetOrder = []string{
	"pages/auth.css",
	"pages/panel.css",
	"pages/account.css",
	"pages/templates.css",
	"pages/admin.css",
	"pages/servers.css",
	"pages/hosts.css",
	"pages/access.css",
	"pages/sessions.css",
	"jobs/jobs.css",
	"terminal/terminal.css",
}

// scriptOrder is the order pages link the scripts of pages/ in, after
// app.js: a form's answer is swapped in by panel.js before a page's own
// script handles it.
var scriptOrder = []string{
	"pages/panel.js",
	"pages/templates.js",
	"pages/admin.js",
	"pages/access.js",
	"pages/servers.js",
	"pages/server.js",
}

// scriptMarkers are the attributes that make a page need a script,
// beside the Alpine components it defines (x-data), which are read from
// the scripts. Every script that isn't in app.js needs a marker or a
// component.
var scriptMarkers = map[string][]string{
	"pages/panel.js":                 {"data-swap-errors"},
	"pages/admin.js":                 {"data-confirm"},
	"pages/access.js":                {"data-show-tab", "data-keep-login"},
	"pages/servers.js":               {"data-reload-rows"},
	"pages/server.js":                {`id="vm-live"`, `id="vm-panel"`},
	"jobs/jobs.js":                   {"data-job-stream"},
	"terminal/terminal.js":           {`id="terminal"`},
	"terminal/live.js":               {`id="live-terminal"`},
	"player/player.js":               {`id="session-player"`},
	"vendor/htmx-ext-sse.min.js":     {"sse-connect"},
	"vendor/xterm.js":                {`id="terminal"`, `id="live-terminal"`},
	"vendor/xterm-addon-fit.js":      {`id="terminal"`},
	"vendor/asciinema-player.min.js": {`id="session-player"`},
	// The styles of what those scripts draw.
	"vendor/xterm.css":            {`id="terminal"`, `id="live-terminal"`},
	"vendor/asciinema-player.css": {`id="session-player"`},
}

// notLinked are the scripts no page links yet.
var notLinked = []string{"vendor/htmx-ext-ws.min.js"}

// dynamic stands for a template's output in its source.
const dynamic = "\x00"

var (
	actionPattern    = regexp.MustCompile(`(?s)\{\{-?\s*(\w*).*?\}\}`)
	attrPattern      = regexp.MustCompile(`\s:?([a-z][a-z0-9-]*)(?:="([^"]*)")?`)
	tagPattern       = regexp.MustCompile(`<([a-z][a-z0-9]*)((?:[^>"']|"[^"]*"|'[^']*')*)>`)
	linkPattern      = regexp.MustCompile(`^(?:href|src)="(?:\{\{asset "([^"]+)"\}\}|/static/([^"]+)\.[0-9a-f]{12}(\.\w+))"`)
	componentPattern = regexp.MustCompile(`Alpine\.data\("(\w+)"`)
	notPattern       = regexp.MustCompile(`:not\([^)]*\)`)
	selAttrPattern   = regexp.MustCompile(`\[([a-z-]+)(?:="([^"]*)")?\]`)
	pseudoPattern    = regexp.MustCompile(`::?[a-z-]+`)
	selNamePattern   = regexp.MustCompile(`[.#]?[a-zA-Z][\w-]*`)
)

// element is one element of a page: its tag, id, classes and attributes,
// the attributes by name, and by name="value" for type.
type element struct {
	tag, id string
	classes []string
	attrs   []string
}

// markup is what a page's HTML, or its template's source, has.
type markup struct {
	elements []element
	// attrs are every element's attributes, by name and as name="value".
	attrs map[string]bool
	// linked are the static files the page links, in order.
	linked []string
}

// readMarkup reads HTML or a template's source. An action that outputs
// something becomes dynamic, so class="state-{{.}}" has every class that
// starts with state-; one that doesn't is left out, so every branch of
// an if is there.
func readMarkup(src string) markup {
	m := markup{attrs: map[string]bool{}}
	m.linked = findLinks(src)
	if strings.Contains(src, "{{") {
		src = actionPattern.ReplaceAllStringFunc(src, func(a string) string {
			switch actionPattern.FindStringSubmatch(a)[1] {
			case "else":
				return " "
			case "if", "with", "range", "end", "template":
				return ""
			}
			return dynamic
		})
	}
	for _, t := range findTags(src) {
		r := readTag(t)
		for _, a := range r.attrs {
			m.attrs[a] = true
		}
		m.elements = append(m.elements, r.element)
	}
	return m
}

// findLinks returns the static files src links, in order. It matches
// linkPattern only where a link can start, since running it, or
// tagPattern, over every page the tests fetch took much of their CPU time.
func findLinks(src string) []string {
	var out []string
	for at := 0; ; {
		i := strings.Index(src[at:], `="`)
		if i < 0 {
			return out
		}
		i += at
		at = i + 2
		for _, name := range []string{"href", "src"} {
			if !strings.HasSuffix(src[:i], name) {
				continue
			}
			if l := linkPattern.FindStringSubmatch(src[i-len(name):]); l != nil {
				out = append(out, l[1]+l[2]+l[3])
				at = i - len(name) + len(l[0])
			}
		}
	}
}

// findTags returns what tagPattern matches in src: each opening tag, up
// to the first > outside quotes.
func findTags(src string) []string {
	var out []string
	for at := 0; ; {
		i := strings.IndexByte(src[at:], '<')
		if i < 0 {
			return out
		}
		at += i + 1
		if at == len(src) || src[at] < 'a' || src[at] > 'z' {
			continue
		}
		if end := tagEnd(src, at); end > 0 {
			out = append(out, src[at-1:end])
			at = end
		}
	}
}

// tagEnd returns where the tag that src has open at i ends, or 0 when it
// doesn't.
func tagEnd(src string, i int) int {
	for ; i < len(src); i++ {
		switch c := src[i]; c {
		case '>':
			return i + 1
		case '"', '\'':
			q := strings.IndexByte(src[i+1:], c)
			if q < 0 {
				return 0
			}
			i += q + 1
		}
	}
	return 0
}

// The scanners find what the patterns do, in every template's source and
// in markup that is cut short or oddly quoted.
func TestFindMarkup(t *testing.T) {
	t.Parallel()
	anywhere := regexp.MustCompile(strings.TrimPrefix(linkPattern.String(), "^"))
	srcs := []string{
		"", "<", "<a", "<a>", "a<b>c</b><!-- <i> -->", `<a href="x>y">z`, `<a title='">'><b>`, `<a "<b>`, `<a '<b c="d">`,
		`<A><a1 b><br/>`, `<x y="<z>">`, "<p\nq>", `href="/static/a.0123456789ab.css"src="/static/b/c.ba9876543210.js"`,
		`xsrc="/static/a.0123456789ab.js" href="/static/a.css" ="" href="{{asset "d.css"}}"`, `="/static/a.0123456789ab.js"`,
	}
	err := fs.WalkDir(embedded, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(embedded, p)
		srcs = append(srcs, string(data), actionPattern.ReplaceAllString(string(data), dynamic))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	links := 0
	for _, src := range srcs {
		if got, want := findTags(src), tagPattern.FindAllString(src, -1); !slices.Equal(got, want) {
			t.Errorf("tags of %.80q: %q, want %q", src, got, want)
		}
		var want []string
		for _, l := range anywhere.FindAllStringSubmatch(src, -1) {
			want = append(want, l[1]+l[2]+l[3])
		}
		if got := findLinks(src); !slices.Equal(got, want) {
			t.Errorf("links of %.80q: %q, want %q", src, got, want)
		}
		links += len(want)
	}
	if links < 10 {
		t.Errorf("only %d links compared", links)
	}
}

// tag is an opening tag as readTag reads it: its element, and its
// attributes by name and as name="value".
type tag struct {
	element element
	attrs   []string
}

// tags are the tags read so far. The pages the tests read have most of
// theirs in common, and reading each again took much of the tests' time.
var tags sync.Map

// readTag reads an opening tag.
func readTag(text string) tag {
	if r, ok := tags.Load(text); ok {
		return r.(tag)
	}
	t := tagPattern.FindStringSubmatch(text)
	r := tag{element: element{tag: t[1]}}
	e := &r.element
	for _, a := range attrPattern.FindAllStringSubmatch(t[2], -1) {
		name, value := a[1], a[2]
		pair := name + `="` + value + `"`
		r.attrs = append(r.attrs, name, pair)
		e.attrs = append(e.attrs, name)
		switch name {
		case "class":
			e.classes = append(e.classes, strings.Fields(value)...)
		case "id":
			e.id = value
		case "type":
			e.attrs = append(e.attrs, pair)
		}
	}
	tags.Store(text, r)
	return r
}

// hasClass reports whether the element can have the class.
func (e element) hasClass(class string) bool {
	return slices.ContainsFunc(e.classes, func(c string) bool {
		prefix, _, partly := strings.Cut(c, dynamic)
		return c == class || partly && prefix != "" && strings.HasPrefix(class, prefix)
	})
}

// selector is a rule's selector, as one element for each it names:
// ".tabs a.active" is two.
type selector struct {
	text     string
	elements []element
}

// parseSelector reads a selector. It leaves out what a page needn't have
// at first: what :not() excludes, pseudo-classes, open details and
// dialogs, and other attributes' values but type's.
func parseSelector(text string) selector {
	out := selector{text: text}
	plain := pseudoPattern.ReplaceAllString(notPattern.ReplaceAllString(text, ""), "")
	for _, compound := range strings.FieldsFunc(plain, func(r rune) bool { return strings.ContainsRune(" >+~\n\t", r) }) {
		var e element
		for _, a := range selAttrPattern.FindAllStringSubmatch(compound, -1) {
			switch a[1] {
			case "open":
			case "type":
				e.attrs = append(e.attrs, `type="`+a[2]+`"`)
			default:
				e.attrs = append(e.attrs, a[1])
			}
		}
		for _, name := range selNamePattern.FindAllString(selAttrPattern.ReplaceAllString(compound, ""), -1) {
			switch name[0] {
			case '.':
				e.classes = append(e.classes, name[1:])
			case '#':
				e.id = name[1:]
			default:
				e.tag = name
			}
		}
		out.elements = append(out.elements, e)
	}
	return out
}

// canMatch reports whether the page can have what the selector matches:
// for each element the selector names, one with its tag, id, classes and
// attributes, wherever it is.
func (m markup) canMatch(s selector) bool {
	for _, want := range s.elements {
		if !slices.ContainsFunc(m.elements, func(e element) bool {
			return (want.tag == "" || want.tag == e.tag) && (want.id == "" || want.id == e.id) &&
				!slices.ContainsFunc(want.classes, func(c string) bool { return !e.hasClass(c) }) &&
				!slices.ContainsFunc(want.attrs, func(a string) bool { return !slices.Contains(e.attrs, a) })
		}) {
			return false
		}
	}
	return true
}

// hasClasses returns a func that reports whether the page has every class
// a selector names, on any elements. A selector it refuses can't match,
// and most are refused, which spares canMatch going through every element
// for each rule.
func (m markup) hasClasses() func(selector) bool {
	var all element
	seen := map[string]bool{}
	for _, e := range m.elements {
		for _, c := range e.classes {
			if !seen[c] {
				seen[c] = true
				all.classes = append(all.classes, c)
			}
		}
	}
	has := map[string]bool{}
	return func(s selector) bool {
		for _, want := range s.elements {
			for _, c := range want.classes {
				if _, ok := has[c]; !ok {
					has[c] = all.hasClass(c)
				}
				if !has[c] {
					return false
				}
			}
		}
		return true
	}
}

// selectors returns the selectors of a stylesheet's rules, those in media
// queries too, without at-rules and keyframes.
func selectors(css string) []selector {
	var out []selector
	keyframes := 0
	depth := 0
	start := 0
	css = cssComment.ReplaceAllString(css, "")
	for i, c := range css {
		switch c {
		case '{':
			depth++
			switch s := strings.TrimSpace(css[start:i]); {
			case strings.HasPrefix(s, "@keyframes"):
				keyframes = depth
			case s != "" && s[0] != '@' && keyframes == 0:
				for one := range strings.SplitSeq(s, ",") {
					out = append(out, parseSelector(strings.TrimSpace(one)))
				}
			}
			start = i + 1
		case '}':
			if keyframes == depth {
				keyframes = 0
			}
			depth--
			start = i + 1
		case ';':
			start = i + 1
		}
	}
	return out
}

// pageFiles are the stylesheets and scripts only some pages link.
type pageFiles struct {
	// selectors are each stylesheet's rules' selectors, but for vendored
	// ones.
	selectors map[string][]selector
	// components are the Alpine components each script defines.
	components map[string][]string
}

func loadPageFiles(static fs.FS) (*pageFiles, error) {
	f := &pageFiles{selectors: map[string][]selector{}, components: map[string][]string{}}
	err := fs.WalkDir(static, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == "css" || p == "js" {
			return err
		}
		if dir := path.Dir(p); dir == bundleCSSSources || dir == bundleJSSources || ownMediaType(p) == "" {
			return nil
		}
		data, err := fs.ReadFile(static, p)
		if path.Ext(p) == ".css" {
			f.selectors[p] = selectors(string(data))
			return err
		}
		f.components[p] = nil
		for _, c := range componentPattern.FindAllStringSubmatch(string(data), -1) {
			f.components[p] = append(f.components[p], c[1])
		}
		return err
	})
	return f, err
}

var embeddedPageFiles = sync.OnceValues(func() (*pageFiles, error) {
	static, err := fs.Sub(embedded, "static")
	if err != nil {
		return nil, err
	}
	return loadPageFiles(static)
})

// missing returns why the page lacks a stylesheet or script: one line
// for each file it needs and doesn't link.
func (f *pageFiles) missing(m markup) []string {
	var out []string
	hasClasses := m.hasClasses()
	for sheet, sels := range f.selectors {
		if slices.Contains(m.linked, sheet) {
			continue
		}
		if i := slices.IndexFunc(sels, func(s selector) bool { return hasClasses(s) && m.canMatch(s) }); i >= 0 {
			out = append(out, sheet+" for "+sels[i].text)
		}
	}
	need := func(file, attr string) {
		if m.attrs[attr] && !slices.Contains(m.linked, file) {
			out = append(out, file+" for "+attr)
		}
	}
	for script, components := range f.components {
		for _, c := range components {
			need(script, `x-data="`+c+`"`)
		}
	}
	for file, markers := range scriptMarkers {
		for _, marker := range markers {
			need(file, marker)
		}
	}
	slices.Sort(out)
	return out
}

// checkPageFiles fails the test when the rendered page lacks a stylesheet
// or script it needs. Fragments and other answers without a <head> pass.
func checkPageFiles(t *testing.T, body string) {
	t.Helper()
	if !strings.Contains(body, "</head>") {
		return
	}
	f, err := embeddedPageFiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, missing := range f.missing(readMarkup(body)) {
		// A live or terminal page that can't connect leaves the terminal's
		// files out; the templates' source has both cases.
		if !strings.HasPrefix(missing, "terminal/") {
			t.Errorf("the page doesn't link %s", missing)
		}
	}
}

// templateSource returns the source of the named template and of every
// template it includes.
func templateSource(t *template.Template, name string) string {
	var b strings.Builder
	seen := map[string]bool{}
	var walk func(n parse.Node)
	walk = func(n parse.Node) {
		switch n := n.(type) {
		case *parse.ListNode:
			if n != nil {
				for _, c := range n.Nodes {
					walk(c)
				}
			}
		case *parse.IfNode:
			walk(n.List)
			walk(n.ElseList)
		case *parse.WithNode:
			walk(n.List)
			walk(n.ElseList)
		case *parse.RangeNode:
			walk(n.List)
			walk(n.ElseList)
		case *parse.TemplateNode:
			if !seen[n.Name] {
				seen[n.Name] = true
				root := t.Lookup(n.Name).Tree.Root
				b.WriteString(root.String())
				walk(root)
			}
		}
	}
	walk(&parse.TemplateNode{Name: name})
	return b.String()
}

// parsedPages parses the pages without rendering them, which would add
// escapers to their source.
func parsedPages(t *testing.T) map[string]string {
	t.Helper()
	asset := template.FuncMap{"asset": func(string) string { return "" }, "shown": func(s string) string { return s }, "named": func(s string) string { return s }}
	files, err := fs.Glob(embedded, "templates/pages/*.html")
	if err != nil || len(files) == 0 {
		t.Fatalf("pages = %v, %v", files, err)
	}
	out := map[string]string{}
	for _, file := range files {
		page, err := template.New("").Funcs(asset).ParseFS(embedded, "templates/layout.html", "templates/partials/*.html", file)
		if err != nil {
			t.Fatal(err)
		}
		out[strings.TrimSuffix(path.Base(file), ".html")] = templateSource(page, "layout")
	}
	return out
}

func TestPagesLinkTheStylesAndScriptsTheyNeed(t *testing.T) {
	t.Parallel()
	f, err := embeddedPageFiles()
	if err != nil {
		t.Fatal(err)
	}
	linked := map[string]bool{}
	for name, src := range parsedPages(t) {
		m := readMarkup(src)
		for _, missing := range f.missing(m) {
			t.Errorf("templates/pages/%s.html doesn't link %s", name, missing)
		}
		var sheets, scripts []string
		for _, file := range m.linked {
			linked[file] = true
			if sels, ok := f.selectors[file]; ok {
				sheets = append(sheets, file)
				if !slices.ContainsFunc(sels, m.canMatch) {
					t.Errorf("templates/pages/%s.html links %s and uses none of its rules", name, file)
				}
			}
			if slices.Contains(scriptOrder, file) {
				scripts = append(scripts, file)
			}
		}
		inOrder(t, name, sheets, sheetOrder)
		inOrder(t, name, scripts, scriptOrder)
	}
	for sheet := range f.selectors {
		if !linked[sheet] || !slices.Contains(sheetOrder, sheet) {
			t.Errorf("%s isn't linked by any page, or isn't in sheetOrder", sheet)
		}
	}
	for script, components := range f.components {
		if !linked[script] {
			t.Errorf("no page links %s", script)
		}
		if path.Dir(script) == "pages" && !slices.Contains(scriptOrder, script) {
			t.Errorf("%s isn't in scriptOrder", script)
		}
		if len(components) == 0 && len(scriptMarkers[script]) == 0 {
			t.Errorf("%s has no component and no scriptMarkers, so nothing tells which pages need it", script)
		}
	}
	vendored, err := fs.Glob(embedded, "static/vendor/*.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range vendored {
		file := strings.TrimPrefix(p, "static/")
		if linked[file] == slices.Contains(notLinked, file) {
			t.Errorf("%s: linked = %v, and notLinked says the opposite", file, linked[file])
		}
	}
}

// inOrder fails when the page doesn't link files in the order of want,
// once each.
func inOrder(t *testing.T, page string, files, want []string) {
	t.Helper()
	last := -1
	for _, file := range files {
		i := slices.Index(want, file)
		if i <= last {
			t.Errorf("templates/pages/%s.html links %v; want each once, in the order %v", page, files, want)
			return
		}
		last = i
	}
}

// Every marker is in a template, so a renamed attribute doesn't turn its
// check off.
func TestScriptMarkersAreUsed(t *testing.T) {
	t.Parallel()
	used := map[string]bool{}
	for _, src := range parsedPages(t) {
		for a := range readMarkup(src).attrs {
			used[a] = true
		}
	}
	for file, markers := range scriptMarkers {
		for _, marker := range markers {
			if !used[marker] {
				t.Errorf("%s: no template has %s", file, marker)
			}
		}
	}
}

// hasClasses never refuses a selector that canMatch accepts, for every
// rule on every page's source, where some classes are only partly known.
func TestHasClasses(t *testing.T) {
	t.Parallel()
	f, err := embeddedPageFiles()
	if err != nil {
		t.Fatal(err)
	}
	pages := parsedPages(t)
	pages["(dynamic)"] = `<p class="state-{{.}} a a"><b class="a b"></b></p><i class="{{.}}"></i><u class=""></u>`
	pages["(no classes)"] = `<p id="one"><b></b></p>`
	sels := selectors(".state-on {} .state- {} .stat {} .a.b {} .a .b {} .b .none {} .none {} p {} #one {} p.a > b.b {} .on {}")
	for _, s := range f.selectors {
		sels = append(sels, s...)
	}
	matched, refused := 0, 0
	for name, src := range pages {
		m := readMarkup(src)
		hasClasses := m.hasClasses()
		for _, s := range sels {
			switch can, has := m.canMatch(s), hasClasses(s); {
			case can && !has:
				t.Errorf("%s: hasClasses refuses %q, which can match", name, s.text)
			case can:
				matched++
			case !has:
				refused++
			}
		}
	}
	if matched == 0 || refused == 0 {
		t.Errorf("%d selectors matched and %d were refused; want some of each", matched, refused)
	}

	hasClasses := readMarkup(pages["(dynamic)"]).hasClasses()
	for class, want := range map[string]bool{"state-on": true, "state-": true, "a": true, "b": true, "stat": false, "on": false, "none": false} {
		if got := hasClasses(parseSelector("." + class)); got != want {
			t.Errorf("hasClasses(.%s) = %v, want %v", class, got, want)
		}
	}
}

func TestMissingPageFiles(t *testing.T) {
	t.Parallel()
	f, err := loadPageFiles(fstest.MapFS{
		"css/00-base.css": {Data: []byte(".everywhere {}")},
		"pages/a.css": {Data: []byte(`/* .comment {} */ @media (width < 1px) { .only-narrow, .x > b:hover {} } p.both {}
			@keyframes spin { from { color: red; } } .card:not(.open) .mark-done::before { color: red; }
			input[type="date"] {} #one [data-two] {} details[open] .inside {}`)},
		"pages/b.js":     {Data: []byte(`Alpine.data("thing", () => ({}));`)},
		"vendor/lib.css": {Data: []byte(".vendored {}")},
	})
	if err != nil {
		t.Fatal(err)
	}
	for src, want := range map[string]string{
		`<p class="everywhere comment vendored spin">`:          "",
		`<p class="only-narrow">`:                               "pages/a.css for .only-narrow",
		`<p class="x">`:                                         "",
		`<p class="x"><b>`:                                      "pages/a.css for .x > b:hover",
		`<p class="card{{if .A}} mark-done{{end}}">`:            "pages/a.css for .card:not(.open) .mark-done::before",
		`<p class="card {{if .A}}y{{else}}mark-{{.B}}{{end}}">`: "pages/a.css for .card:not(.open) .mark-done::before",
		`<p class="card {{.}}">`:                                "",
		`<input type="text">`:                                   "",
		`<input type="date">`:                                   `pages/a.css for input[type="date"]`,
		`<p id="one"><i :data-two="x">`:                         "pages/a.css for #one [data-two]",
		`<details><p class="inside">`:                           "pages/a.css for details[open] .inside",
		`<i class="both"><p>`:                                   "",
		`<form x-data="thing">`:                                 `pages/b.js for x-data="thing"`,
		`<script src="{{asset "pages/b.js"}}"></script><form x-data="thing">`: "",
		`<link href="/static/pages/a.0123456789ab.css"><input type="date">`:   "",
		`<ul sse-connect="/x">`: "vendor/htmx-ext-sse.min.js for sse-connect",
	} {
		if got := strings.Join(f.missing(readMarkup(src)), "; "); got != want {
			t.Errorf("%s: missing %q, want %q", src, got, want)
		}
	}
}
