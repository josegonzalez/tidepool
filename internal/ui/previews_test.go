package ui

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"testing"

	"github.com/josegonzalez/tidepool/internal/previews"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestServerPreviewsCard(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	page := "/vms/" + v.ID
	// Without a preview domain the card says previews are off.
	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, `<h2 id="previews-heading">Previews</h2>`, "data-previews-off")
	lacks(t, w, `id="preview-add"`)
	expectPage(t, s.send(http.MethodPost, page+"/previews", url.Values{"port": {"3000"}}), http.StatusConflict,
		`<p id="vm-preview-error" class="form-error" role="alert" tabindex="-1">`, "no preview domain")

	s.Config.Users.Preview.Domain = "preview.example.com"
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `data-empty="previews"`, "an address under preview.example.com",
		`id="preview-add"`, `<select id="preview-access" name="access">`, "Private previews open for signed-in users with access to this server")

	// Adding goes back to the page, which lists the preview.
	w = s.send(http.MethodPost, page+"/previews", url.Values{"port": {" 3000 "}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != page {
		t.Fatalf("add = %d %q: %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	w = s.send(http.MethodPost, page+"/previews", url.Values{"port": {"8080"}, "subdomain": {" Demo "}, "access": {"public"}}, "X-Test-User", "ada")
	if w.Code != http.StatusSeeOther {
		t.Fatalf("an admin's add = %d: %s", w.Code, w.Body)
	}
	w = s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK,
		`<a class="wrap" href="https://3000-brave-otter-bob.preview.example.com" rel="noopener noreferrer" target="_blank">https://3000-brave-otter-bob.preview.example.com</a>`,
		`<span class="chip" data-access>private</span>`, `aria-label="Make the preview of port 3000 public">Make public</button>`,
		`href="https://demo.preview.example.com"`, `<span class="chip chip-warn" data-access>public</span>`,
		`aria-label="Make the preview of port 8080 private">Make private</button>`, `aria-label="Remove the preview of port 8080">Remove</button>`)
	lacks(t, w, "data-empty=\"previews\"", "vm-preview-error")
	m := regexp.MustCompile(`data-preview="([^"]+)">\s*<td role="cell" data-label="Port">3000<`).FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatal("the page doesn't name port 3000's preview")
	}
	one := "/previews/" + m[1]

	// Refusals keep the page and say why, as htmx swaps it in.
	for form, want := range map[*url.Values]string{
		{"port": {"3000"}}:                        "already has a preview",
		{"port": {"9000"}, "subdomain": {"demo"}}: "Another preview has that subdomain",
		{"port": {"x"}}:                           "The port is not valid: must be a port from 1 to 65535.",
		{"port": {"9000"}, "subdomain": {"1-x"}}:  "The subdomain is not valid",
	} {
		status := http.StatusConflict
		if _, bad := (*form)["subdomain"]; (*form).Get("port") == "x" || (bad && (*form).Get("subdomain") != "demo") {
			status = http.StatusBadRequest
		}
		expectPage(t, s.send(http.MethodPost, page+"/previews", *form, "HX-Request", "true"), status, `id="vm-preview-error"`, want,
			`aria-describedby="vm-preview-error"`)
	}

	if w := s.send(http.MethodPost, one, url.Values{"access": {"public"}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != page {
		t.Fatalf("make public = %d: %s", w.Code, w.Body)
	}
	lacks(t, s.send(http.MethodGet, page, nil), `<span class="chip" data-access>private</span>`)
	expectPage(t, s.send(http.MethodPost, one, url.Values{"access": {"shared"}}), http.StatusBadRequest, "The access is not valid")

	// Another developer's server and its previews are missing.
	other := s.create("ada", "calm-heron")
	theirs, err := s.previews.Add(s.Ctx, other, previews.AddRequest{Port: 1, By: vmstest.Ada})
	if err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodPost, "/vms/"+other.ID+"/previews", url.Values{"port": {"2"}}), http.StatusNotFound, "No such server")
	expectPage(t, s.send(http.MethodPost, "/previews/"+theirs.ID+"/remove", url.Values{}), http.StatusNotFound, "No such server")
	expectPage(t, s.send(http.MethodPost, "/previews/nope", url.Values{}), http.StatusNotFound, "No such server")
	if w := s.send(http.MethodPost, one, nil); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("a change without a form = %d", w.Code)
	}

	if w := s.send(http.MethodPost, one+"/remove", url.Values{}); w.Code != http.StatusSeeOther {
		t.Fatalf("remove = %d: %s", w.Code, w.Body)
	}
	lacks(t, s.send(http.MethodGet, page, nil), "3000-brave-otter-bob")

	// A server at the cap, and a terminating one, offer no form.
	for i := range previews.MaxPerServer - 1 {
		if _, err := s.previews.Add(s.Ctx, v, previews.AddRequest{Port: 5000 + i, By: vmstest.Bob}); err != nil {
			t.Fatal(err)
		}
	}
	w = s.send(http.MethodGet, page, nil)
	lacks(t, w, `id="preview-add"`, "Make private")
	expectPage(t, w, http.StatusOK, strconv.Itoa(5000+previews.MaxPerServer-2))
	expectPage(t, s.send(http.MethodPost, page+"/previews", url.Values{"port": {"2"}}), http.StatusConflict, "as many previews as it can")

	// Without previews wired in there is no card.
	if c, err := (&UI{}).previewsCard(nil, vms.VM{}); c != nil || err != nil {
		t.Errorf("a card without previews: %+v, %v", c, err)
	}
	_ = s.Store.Close()
	expectPage(t, s.send(http.MethodPost, one, url.Values{}), http.StatusInternalServerError, "could not be rendered")
}

func TestServerPreviewsForced(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	s.Config.Users.Preview.Domain = "preview.example.com"
	tpl := s.CreateTemplate("locked", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "previews": {"access": "private"}}`)
	v, _, err := s.Service.Create(s.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: s.perms}, vms.CreateRequest{Template: tpl.Name})
	if err != nil {
		t.Fatal(err)
	}
	page := "/vms/" + v.ID
	if w := s.send(http.MethodPost, page+"/previews", url.Values{"port": {"3000"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("add = %d: %s", w.Code, w.Body)
	}
	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "The template makes every preview private.", `<span class="chip" data-access>private</span>`)
	lacks(t, w, `id="preview-access"`, "Make public")
	expectPage(t, s.send(http.MethodPost, page+"/previews", url.Values{"port": {"4000"}, "access": {"public"}}), http.StatusConflict,
		`id="vm-preview-error"`, "template")
}
