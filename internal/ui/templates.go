package ui

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"path"
	"strings"

	"github.com/josegonzalez/tidepool/internal/visible"
)

// link is a labelled URL in the top bar, the slide-in menu or the account
// menu.
type link struct {
	Label  string
	Href   string
	Active bool
}

// account is what the account menu shows: the signed-in user's name and
// initial, their links and the sign-out button, or a placeholder for a
// page without a signed-in user.
type account struct {
	Name    string
	Initial string
	Links   []link
	// SignOut shows the sign-out button, a form that posts to /logout.
	SignOut bool
}

// formData is what the sign-in, password and invite pages show.
type formData struct {
	Error    string
	Next     string
	Username string
	Token    string
	// Forced is a temporary password being replaced.
	Forced bool
	// Proxy is a user signed in through the auth proxy.
	Proxy bool
	// ProxyName is the trusted auth proxy's user name on the invite
	// page when it signs into no account yet (auth.ProxyIdentity).
	ProxyName string
	// LinkUser is the account a link invite links, on the invite page.
	LinkUser string
	// Problem says up front why the visitor can't accept the invite.
	Problem string
}

// pageData is what every page template gets.
type pageData struct {
	// Title goes before " · Tidepool" in the document title.
	Title string
	// Theme is "auto", "light" or "dark" (theme.go).
	Theme   string
	Nav     []link
	Account account
	// Bare leaves the navigation and the account menu out, for pages
	// shown before sign-in.
	Bare bool
	// Form is the sign-in, password and invite pages' data.
	Form formData
	// Page is the page's own data.
	Page any
}

// navLinks are the top bar's links (PRD §14.1, with Hosts and Access as
// drawn in the chosen main screens). Pages that don't exist yet answer
// 404 until their milestones add them. Admin is shown to admins only
// (navFor).
var navLinks = []link{
	{Label: "Activity", Href: "/"},
	{Label: "Servers", Href: "/vms"},
	{Label: "Jobs", Href: jobsPage},
	{Label: "Sessions", Href: "/sessions"},
	{Label: "Hosts", Href: "/hosts"},
	{Label: "Access", Href: "/access"},
	{Label: "Admin", Href: adminUsersPage},
}

// nav returns the top bar's links with the one labelled active marked.
func nav(active string) []link {
	out := make([]link, len(navLinks))
	for i, l := range navLinks {
		l.Active = l.Label == active
		out[i] = l
	}
	return out
}

// signedOut is the account menu without a signed-in user.
var signedOut = account{
	Name:  "Account",
	Links: []link{{Label: "Account", Href: "/account"}, {Label: "Sign in", Href: "/login"}},
}

// pages holds one parsed template per file in templates/pages/, each
// with layout.html and the partials, by the file's name without .html.
type pages struct {
	byName map[string]*template.Template
	// partials holds layout.html and every file in templates/partials/:
	// the fragments htmx requests and streams get.
	partials *template.Template
}

// loadPages parses the layout and every page, and renders each page once
// so a template that links a static file that doesn't exist fails at
// startup. Templates show what others wrote with {{shown .Field}}, which
// escapes what can't be seen in it (internal/visible), or a name with
// {{named .Field}}, which keeps apart names that differ in spaces; fields that send it
// back, such as a hidden input's value, take it as it is.
func loadPages(fsys fs.FS, asset func(string) (string, error)) (*pages, error) {
	base, err := template.New("").Funcs(template.FuncMap{"asset": asset, "shown": visible.Text, "named": visible.Name}).ParseFS(fsys, "layout.html")
	if err != nil {
		return nil, err
	}
	partials, err := fs.Glob(fsys, "partials/*.html")
	if err != nil {
		return nil, err
	}
	if len(partials) > 0 {
		if base, err = base.ParseFS(fsys, partials...); err != nil {
			return nil, err
		}
	}
	files, err := fs.Glob(fsys, "pages/*.html")
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("no templates in pages/")
	}
	p := &pages{byName: map[string]*template.Template{}, partials: base}
	for _, file := range files {
		t, err := p.partials.Clone()
		if err != nil {
			return nil, err
		}
		if t, err = t.ParseFS(fsys, file); err != nil {
			return nil, err
		}
		name := strings.TrimSuffix(path.Base(file), ".html")
		p.byName[name] = t
		if err := p.render(io.Discard, name, pageData{Theme: themeAuto, Account: signedOut}); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// render writes the named page in the layout to w. It renders into a
// buffer first, so a failed render writes nothing.
func (p *pages) render(w io.Writer, name string, data pageData) error {
	t, ok := p.byName[name]
	if !ok {
		return fmt.Errorf("no page %q", name)
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", data); err != nil {
		return fmt.Errorf("rendering %s: %w", name, err)
	}
	_, err := buf.WriteTo(w)
	return err
}

// renderPartial writes the named partial template to w. It renders into
// a buffer first, so a failed render writes nothing.
func (p *pages) renderPartial(w io.Writer, name string, data any) error {
	var buf bytes.Buffer
	if err := p.partials.ExecuteTemplate(&buf, name, data); err != nil {
		return fmt.Errorf("rendering %s: %w", name, err)
	}
	_, err := buf.WriteTo(w)
	return err
}
