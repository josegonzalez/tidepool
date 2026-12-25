package commands

import (
	"strings"
	"testing"
)

// TestPreviewCLI runs preview add, list and rm against the servers API.
// It sets the environment and swaps stdout, so it isn't parallel.
func TestPreviewCLI(t *testing.T) {
	s := newServersAPI(t)
	s.useToken(t, "bob")
	ok(t, "create", "calm-heron", "--template", "go-dev", "--no-wait")
	if out := fail(t, "preview", "add", "calm-heron", "3000"); !strings.Contains(out, "no preview domain") {
		t.Errorf("add without a domain = %q", out)
	}
	s.Config.Users.Preview.Domain = "preview.example.com"

	if out := ok(t, "preview", "list", "calm-heron"); strings.Contains(out, "preview.example.com") {
		t.Errorf("an empty list = %q", out)
	}
	if out := ok(t, "preview", "add", "calm-heron", "3000"); !strings.Contains(out,
		"Port 3000 of calm-heron is at https://3000-calm-heron-bob.preview.example.com (private)") {
		t.Errorf("add = %q", out)
	}
	out := ok(t, "preview", "add", "calm-heron", "8080", "--subdomain", "demo", "--access", "public", "--json")
	for _, want := range []string{`"url": "https://demo.preview.example.com"`, `"access": "public"`, `"custom": true`} {
		if !strings.Contains(out, want) {
			t.Errorf("add --json lacks %s: %q", want, out)
		}
	}
	out = ok(t, "preview", "list", "calm-heron")
	for _, want := range []string{"3000", "https://3000-calm-heron-bob.preview.example.com", "private", "8080", "https://demo.preview.example.com", "public"} {
		if !strings.Contains(out, want) {
			t.Errorf("list lacks %q: %q", want, out)
		}
	}
	if out := ok(t, "preview", "list", "calm-heron", "--json"); !strings.Contains(out, `"subdomain": "demo"`) {
		t.Errorf("list --json = %q", out)
	}

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"add", "calm-heron", "3000"}, "already has a preview"},
		{[]string{"add", "calm-heron", "http"}, `"http" is not a port`},
		{[]string{"add", "calm-heron", "70000"}, "is not a port"},
		{[]string{"add", "nobody", "3000"}, `no server "nobody"`},
		{[]string{"add", "calm-heron", "9000", "--access", "shared"}, "access"},
		{[]string{"list", "nobody"}, `no server "nobody"`},
		{[]string{"rm", "calm-heron", "x"}, "is not a port"},
		{[]string{"rm", "nobody", "3000"}, `no server "nobody"`},
		{[]string{"rm", "calm-heron", "9000"}, "calm-heron has no preview of port 9000"},
	} {
		if out := fail(t, append([]string{"preview"}, c.args...)...); !strings.Contains(out, c.want) {
			t.Errorf("preview %v = %q, want %q", c.args, out, c.want)
		}
	}

	if out := ok(t, "preview", "rm", "calm-heron", "3000"); !strings.Contains(out, "Removed the preview of port 3000 of calm-heron") {
		t.Errorf("rm = %q", out)
	}
	if out := ok(t, "preview", "rm", "calm-heron", "8080", "--json"); !strings.Contains(out, `"port": 8080`) {
		t.Errorf("rm --json = %q", out)
	}

	// A template's forced access shows as the template's.
	s.CreateTemplate("locked", `{"provider": "fake", "image": "i", "size": "small", "regions": ["local"], "previews": {"access": "public"}}`)
	ok(t, "create", "open-door", "--template", "locked", "--no-wait")
	if out := ok(t, "preview", "add", "open-door", "80"); !strings.Contains(out, "(public)") {
		t.Errorf("a forced add = %q", out)
	}
	if _, err := s.Store.DB().Exec(`UPDATE previews SET access = 'private' WHERE port = 80`); err != nil {
		t.Fatal(err)
	}
	if out := ok(t, "preview", "list", "open-door"); !strings.Contains(out, "public (the template's)") {
		t.Errorf("a forced list = %q", out)
	}

	// A failing API fails each command where it calls it.
	_ = s.Store.Close()
	for _, args := range [][]string{{"add", "calm-heron", "1"}, {"list", "calm-heron"}, {"rm", "calm-heron", "1"}} {
		fail(t, append([]string{"preview"}, args...)...)
	}
}
