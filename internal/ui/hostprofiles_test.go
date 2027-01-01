package ui

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestProfileEditorCoversEveryField(t *testing.T) {
	t.Parallel()
	kinds := config.HostProfileFieldKinds()
	seen := map[string]bool{}
	for _, row := range profileRows {
		for _, f := range row.Fields {
			if seen[f.Key] || kinds[f.Key] == "" {
				t.Errorf("%s is in the editor twice, or no field", f.Key)
			}
			seen[f.Key] = true
		}
	}
	for key := range kinds {
		if !seen[key] {
			t.Errorf("the editor lacks %s", key)
		}
	}
}

// profileForm is the editor's form with the values, as the page's script
// sends it for a profile with the name that sets the keys set.
func profileForm(values map[string]string, name string, version int, set ...string) url.Values {
	f := url.Values{"name": {name}, "base_name": {name}, "base_version": {strconv.Itoa(version)}}
	var fields, inherit []string
	for key := range config.HostProfileFieldKinds() {
		fields = append(fields, key)
		if !slices.Contains(set, key) {
			inherit = append(inherit, key)
		}
	}
	f.Set("inherit", strings.Join(inherit, " "))
	f.Set("fields", strings.Join(fields, " "))
	for _, row := range profileRows {
		for _, d := range row.Fields {
			switch v := values[d.Key]; {
			case d.Input == inputChecks:
				f["f."+d.Key] = splitList(v)
			case d.Input != inputCheck:
				f.Set("f."+d.Key, v)
			case v == "true":
				f.Set("f."+d.Key, "true")
			}
		}
	}
	return f
}

// edit fills in a field, as typing in it does.
func edit(f url.Values, key string, values ...string) {
	f["f."+key] = values
	f.Set("inherit", strings.Join(slices.DeleteFunc(strings.Fields(f.Get("inherit")), func(k string) bool { return k == key }), " "))
}

func TestHostProfilePages(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	ada := []string{"X-Test-User", "ada"}
	base := s.u.profileBase()
	const list = "/admin/host-profiles"
	has(t, s.asAda(list), "No host profiles yet", `href="/admin/host-profiles/new"`, `<a href="/admin/host-profiles" class="active" aria-current="page">Host profiles</a>`)
	has(t, s.asAda(list+"/new"), "Create host profile", `name="f.jit_max_duration" value="`+base["jit_max_duration"]+`"`, "Inherit the host default for sudo", "↺")

	// Only what differs from the host defaults is set.
	form := profileForm(base, "web", 0)
	edit(form, "breakglass", "true")
	edit(form, "description", "Web <b>servers</b>")
	w := s.send(http.MethodPost, list, form, ada...)
	page, ok := strings.CutSuffix(w.Header().Get("Location"), "?created=1")
	if w.Code != http.StatusSeeOther || !ok {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	id := strings.TrimPrefix(page, list+"/")
	p, err := s.u.hosts.Profile(s.Ctx, id)
	if err != nil || strings.Join(p.Spec.Keys(), " ") != "breakglass description" {
		t.Fatalf("created %+v, %v", p, err)
	}
	has(t, s.asAda(page+"?created=1"), "Created the host profile.", "<h1>Host profile: web</h1>", "v1 published", "0 hosts", "No host uses it yet.",
		"breakglass, description", "Publish v2")
	has(t, s.asAda(list), `<a href="`+page+`">web</a>`, "Web &lt;b&gt;servers&lt;/b&gt;", "0 hosts", "usable")

	// Names and values that can't be used keep what was filled in.
	expectPage(t, s.send(http.MethodPost, list, profileForm(base, "WEB", 0), ada...), http.StatusConflict, "Another host profile has that name.", `value="WEB"`, `aria-describedby="editor-error"`)
	expectPage(t, s.send(http.MethodPost, list, profileForm(base, "-x", 0), ada...), http.StatusBadRequest, "Nothing was published. The name must be 1-64 letters")
	bad := profileForm(p.Settings.FlatValues(), "web", 1, p.Spec.Keys()...)
	edit(bad, "jit_max_duration", "8 hours")
	w = s.send(http.MethodPost, page, bad, ada...)
	expectPage(t, w, http.StatusBadRequest, "Nothing was published. Fix the fields below.", `value="8 hours"`, "tf-error", `data-published="8h"`,
		`aria-invalid="true" aria-describedby="err-jit_max_duration"`, `id="err-jit_max_duration"`)
	nobody := profileForm(p.Settings.FlatValues(), "web", 1, p.Spec.Keys()...)
	edit(nobody, "approvers")
	expectPage(t, s.send(http.MethodPost, page, nobody, ada...), http.StatusBadRequest, `value="admins" aria-invalid="true" aria-describedby="err-approvers"`)

	// Publishing, renaming and saving nothing.
	next := profileForm(p.Settings.FlatValues(), "web", 1, "breakglass")
	edit(next, "approvals_required", "2")
	expectRedirect(t, s.send(http.MethodPost, page, next, ada...), page+"?published=2")
	has(t, s.asAda(page+"?published=2"), "Published version 2.", "approvals_required, description")
	hasNot(t, s.asAda(page+"?published=9"), `role="status"`)
	p, _ = s.u.hosts.Profile(s.Ctx, id)
	rename := profileForm(p.Settings.FlatValues(), "web", 2, p.Spec.Keys()...)
	rename.Set("name", "web2")
	expectRedirect(t, s.send(http.MethodPost, page, rename, ada...), page+"?renamed=1")
	has(t, s.asAda(page+"?renamed=1"), "Renamed the host profile.", "Host profile: web2")
	expectRedirect(t, s.send(http.MethodPost, page, profileForm(p.Settings.FlatValues(), "web2", 2, p.Spec.Keys()...), ada...), page+"?saved=1")
	has(t, s.asAda(page+"?saved=1"), "Nothing changed")

	// A page from before the rename doesn't undo it, also when sent again.
	old := profileForm(p.Settings.FlatValues(), "web", 2, p.Spec.Keys()...)
	edit(old, "sudo", "true")
	expectPage(t, s.send(http.MethodPost, page, old, ada...), http.StatusConflict, "someone renamed the host profile", "<h1>Host profile: web2</h1>",
		`name="base_name" value="web"`, `name="name" value="web" data-published="web"`)
	if p, _ := s.u.hosts.Profile(s.Ctx, id); p.Name != "web2" || p.Version != 2 {
		t.Errorf("an old page left %s v%d", p.Name, p.Version)
	}

	// Someone published since.
	stale := profileForm(p.Settings.FlatValues(), "web2", 1, p.Spec.Keys()...)
	edit(stale, "grant_expiry", "continue")
	w = s.send(http.MethodPost, page, stale, ada...)
	expectPage(t, w, http.StatusConflict, "someone published v2 since", "Open the current version", `<option value="continue" selected>`, `name="base_version" value="1"`)
	for what, f := range map[string]url.Values{"without a version": {"name": {"web2"}}, "too big": {"name": {strings.Repeat("a", maxTemplateForm+1)}}} {
		if w := s.send(http.MethodPost, page, f, ada...); w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d", what, w.Code)
		}
	}

	// In use it can't be deleted, and its hosts link to it for admins.
	h, err := s.u.hosts.Register(s.Ctx, hosts.Caller{UserID: vmstest.Ada, Admin: true}, hosts.NewHost{Name: "db-1", Address: "192.0.2.10", Port: 22, Profile: id})
	if err != nil {
		t.Fatal(err)
	}
	link := `<a href="` + page + `">web2</a>`
	has(t, s.asAda("/hosts"), `<a class="host-name" href="`+page+`">web2</a>`)
	has(t, s.asAda("/hosts/"+h.ID), link)
	has(t, s.asAda(page), "1 host</span>", "It applies to its host at once.", "Publish to 1 host")
	expectPage(t, s.send(http.MethodPost, page+"/delete", nil, ada...), http.StatusConflict, "Nothing was deleted: a host,")
	s.exec(`UPDATE host_profile_versions SET spec = '{"recording":"nope","relay_selector":{"site":"x"},"re\u202elay":1}' WHERE version = 2`)
	has(t, s.asAda(page), `<code data-unknown="relay_selector">relay_selector</code>, <code data-unknown="re\u202elay">re\u202elay</code>`, "Publishing removes them.", "Nobody can connect to its 1 host until this is fixed", "relay_selector: ")
	has(t, s.asAda(list), "2 problem(s)")
	s.exec(`UPDATE hosts SET state = 'deregistered', deregistered_at = ?`, s.Clock.Now().Add(-time.Hour))
	expectRedirect(t, s.send(http.MethodPost, page+"/delete", nil, ada...), list+"?deleted=1")
	has(t, s.asAda(list+"?deleted=1"), "Deleted the host profile.")
	for _, req := range [][2]string{{http.MethodGet, page}, {http.MethodPost, page}, {http.MethodPost, page + "/delete"}} {
		expectPage(t, s.send(req[0], req[1], url.Values{}, ada...), http.StatusNotFound, "There is no such host profile.")
	}
}

func TestHostProfileFailures(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	ada := []string{"X-Test-User", "ada"}
	p, err := s.u.hosts.CreateProfile(s.Ctx, vmstest.Ada, "web", config.EmptyHostProfileSpec)
	if err != nil {
		t.Fatal(err)
	}
	const list = "/admin/host-profiles"
	page := list + "/" + p.ID
	if w := s.send(http.MethodPost, list, nil, append(ada, "Content-Type", "text/plain")...); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text = %d", w.Code)
	}
	form := profileForm(s.u.profileBase(), "web", 1)
	// Without its script nothing is saved, as which fields inherit isn't
	// known.
	form.Del("fields")
	for _, to := range []string{list, page} {
		expectPage(t, s.send(http.MethodPost, to, form, ada...), http.StatusBadRequest, "this page needs JavaScript", `role="alert"`)
	}
	form.Set("fields", "sudo")
	failing := func(reqs ...[2]string) {
		t.Helper()
		for _, req := range reqs {
			if w := s.send(req[0], req[1], form, ada...); w.Code != http.StatusInternalServerError {
				t.Errorf("%s %s = %d", req[0], req[1], w.Code)
			}
		}
	}
	s.exec(`ALTER TABLE users RENAME TO away`)
	form.Set("name", "db")
	failing([2]string{http.MethodGet, list}, [2]string{http.MethodGet, page}, [2]string{http.MethodPost, page}, [2]string{http.MethodPost, page + "/delete"}, [2]string{http.MethodPost, list})
}

// TestHostProfileValues checks that what is filled in is what is set: a
// number however it is written, and a value equal to the default.
func TestHostProfileValues(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	ada := []string{"X-Test-User", "ada"}
	base := s.u.profileBase()
	p, err := s.u.hosts.CreateProfile(s.Ctx, vmstest.Ada, "web", `{"standing_access":false}`)
	if err != nil {
		t.Fatal(err)
	}
	page := "/admin/host-profiles/" + p.ID
	version := 1
	for _, rps := range []string{"010", "+10", " 10 "} {
		f := profileForm(p.Settings.FlatValues(), "web", version, "standing_access")
		edit(f, "previews.rate_limit.rps", rps)
		edit(f, "recording", base["recording"])
		edit(f, "previews.rate_limit.burst", strconv.Itoa(20+version))
		version++
		expectRedirect(t, s.send(http.MethodPost, page, f, ada...), page+"?published="+strconv.Itoa(version))
		got, err := s.u.hosts.Profile(s.Ctx, p.ID)
		if err != nil || got.Settings.Previews.RateLimit.RPS != 10 || strings.Join(got.Spec.Keys(), " ") != "previews.rate_limit.burst previews.rate_limit.rps recording standing_access" {
			t.Errorf("%q published %s, %v", rps, got.Spec, err)
		}
	}
	// A page from before a field existed doesn't have it, so it inherits.
	older := profileForm(p.Settings.FlatValues(), "web", version, "standing_access")
	older.Del("f.jobs.allowed")
	older.Set("fields", strings.Replace(older.Get("fields"), "jobs.allowed", "", 1))
	older.Set("inherit", strings.Replace(older.Get("inherit"), "jobs.allowed", "", 1))
	version++
	expectRedirect(t, s.send(http.MethodPost, page, older, ada...), page+"?published="+strconv.Itoa(version))
	if got, err := s.u.hosts.Profile(s.Ctx, p.ID); err != nil || got.Spec != `{"standing_access":false}` {
		t.Errorf("an older page published %s, %v", got.Spec, err)
	}
	// What can't be read can be replaced though the page shows no change.
	hasNot(t, s.asAda(page), "data-broken")
	for _, spec := range []string{`{"sudo":"yes"}`, ""} {
		s.exec(`UPDATE host_profile_versions SET spec = ? WHERE version = ?`, spec, version)
		has(t, s.asAda(page), " data-broken ", "Publishing replaces stored values")
		version++
		expectRedirect(t, s.send(http.MethodPost, page, profileForm(base, "web", version-1), ada...), page+"?published="+strconv.Itoa(version))
	}
	zero := profileForm(p.Settings.FlatValues(), "web", version, "standing_access")
	edit(zero, "previews.rate_limit.rps", "-0")
	expectPage(t, s.send(http.MethodPost, page, zero, ada...), http.StatusBadRequest, `id="err-previews.rate_limit.rps"`)
}
