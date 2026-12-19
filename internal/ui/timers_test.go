package ui

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestServerTimersCard(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	page := "/vms/" + v.ID
	// A pending server has no timers running yet, and no lifetime to
	// extend.
	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, `<h2 id="timers-heading" class="caption">Timers</h2>`, "not running", `id="vm-pause"`,
		"Up to 1d, the template's longest pause", "At most 7d paused in all in a lifetime and in a month.")
	lacks(t, w, `id="vm-extend"`, `id="vm-resume"`, "As an admin")

	s.running(v)
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `<span class="chip" data-timer="idle">1h 0m left</span> then stop`,
		`<span class="chip" data-timer="life">1d 0h left</span> then terminate`, `id="vm-extend"`, "1d left of the template's 1d in all.")

	// Pausing goes back to the page, which shows the pause and who set it.
	w = s.send(http.MethodPost, page+"/pause", url.Values{"duration": {"2h"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != page {
		t.Fatalf("pause = %d %q: %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	w = s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, `<span class="chip chip-warn">paused until&nbsp;<time datetime="2026-12-17T14:00:00Z" data-local>Dec 17 14:00 UTC</time></span> by bob`,
		`id="vm-resume"`, "Change pause", `<span class="chip" data-timer="idle">3h 0m left</span>`)
	lacks(t, w, "admin override")

	// The home page's card shows it too.
	expectPage(t, s.send(http.MethodGet, "/", nil), http.StatusOK, `data-pause>paused until&nbsp;<time datetime="2026-12-17T14:00:00Z" data-local>`,
		"&nbsp;by bob</span>", `<span class="chip" data-timer="idle">idle 3h 0m</span>`, `<span class="chip" data-timer="life">life 1d 2h</span>`)

	if w := s.send(http.MethodPost, page+"/resume", url.Values{}); w.Code != http.StatusSeeOther {
		t.Fatalf("resume = %d", w.Code)
	}
	lacks(t, s.send(http.MethodGet, page, nil), "data-pause")
	// Resuming again is refused on the page, as htmx swaps it in.
	expectPage(t, s.send(http.MethodPost, page+"/resume", url.Values{}, "HX-Request", "true"), http.StatusConflict,
		`<p id="vm-timer-error" class="form-error" role="alert" tabindex="-1">The server isn&#39;t paused.</p>`)

	if w := s.send(http.MethodPost, page+"/extend", url.Values{"duration": {"3h"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("extend = %d: %s", w.Code, w.Body)
	}
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, "(extended by 3h)", "21h left of the template's 1d in all.")

	// Refusals keep the page, marking the form they are about.
	expectPage(t, s.send(http.MethodPost, page+"/pause", url.Values{"duration": {"2d"}}), http.StatusBadRequest,
		"The duration is not valid: is longer than the template&#39;s longest pause of 1d.",
		`aria-describedby="vm-pause-hint vm-timer-error" aria-invalid="true"`)
	expectPage(t, s.send(http.MethodPost, page+"/pause", url.Values{"duration": {"soon"}}), http.StatusBadRequest, "such as 2h")
	expectPage(t, s.send(http.MethodPost, page+"/extend", url.Values{"duration": {"22h"}}), http.StatusBadRequest,
		"extend.max_total", `aria-describedby="vm-extend-hint vm-timer-error" aria-invalid="true"`)
	expectPage(t, s.send(http.MethodPost, page+"/extend", url.Values{}), http.StatusBadRequest, "must be given")
	expectPage(t, s.send(http.MethodPost, page+"/extend", url.Values{"duration": {"x"}}), http.StatusBadRequest, "such as 2h")

	// An admin may pass the limits, and the page says so.
	w = s.send(http.MethodGet, page, nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, "As an admin you may go past it, as an override.")
	if w := s.send(http.MethodPost, page+"/pause", url.Values{"duration": {"2d"}}, "X-Test-User", "ada"); w.Code != http.StatusSeeOther {
		t.Fatalf("admin pause = %d: %s", w.Code, w.Body)
	}
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, "by ada <span class=\"muted\">(admin override)</span>")

	// Another developer's server is missing, and a terminated one offers
	// no forms.
	other := s.create("ada", "calm-heron")
	expectPage(t, s.send(http.MethodPost, "/vms/"+other.ID+"/pause", url.Values{}), http.StatusNotFound, "No such server")
	if _, _, err := s.Service.Terminate(s.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	w = s.send(http.MethodGet, page, nil)
	lacks(t, w, `id="vm-pause"`, `id="vm-extend"`)
	expectPage(t, s.send(http.MethodPost, page+"/pause", url.Values{}), http.StatusConflict, "The server&#39;s state doesn&#39;t allow this.")
	if w := s.send(http.MethodPost, page+"/pause", nil); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("a pause without a form = %d", w.Code)
	}
}

func TestServerTimersTemplateOff(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	tpl := s.CreateTemplate("locked", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"pause": {"allowed": false, "holds_lifetime": false}, "extend": {"allowed": false}}`)
	v, _, err := s.Service.Create(s.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: s.perms}, vms.CreateRequest{Template: tpl.Name})
	if err != nil {
		t.Fatal(err)
	}
	s.running(v)
	page := "/vms/" + v.ID
	w := s.send(http.MethodGet, page, nil)
	lacks(t, w, `id="vm-pause"`, `id="vm-extend"`)
	expectPage(t, s.send(http.MethodPost, page+"/pause", url.Values{}), http.StatusConflict, "doesn&#39;t allow pausing")
	expectPage(t, s.send(http.MethodPost, page+"/extend", url.Values{"duration": {"1h"}}), http.StatusConflict, "doesn&#39;t allow extending")
	// An admin may anyway, as an override.
	w = s.send(http.MethodGet, page, nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, "The template doesn't allow pausing; as an admin you may pause it anyway, as an override.",
		"The template doesn't allow extending; as an admin you may extend it anyway, as an override.")
	if w := s.send(http.MethodPost, page+"/pause", url.Values{}, "X-Test-User", "ada"); w.Code != http.StatusSeeOther {
		t.Fatalf("admin pause = %d: %s", w.Code, w.Body)
	}
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, "(idle timer only)")

	// A server whose lifetime hasn't begun can't be extended.
	pending, _, err := s.Service.Create(s.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: s.perms}, vms.CreateRequest{Template: tpl.Name})
	if err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodPost, "/vms/"+pending.ID+"/extend", url.Values{"duration": {"1h"}}, "X-Test-User", "ada"),
		http.StatusConflict, "lifetime hasn&#39;t begun")
}

func TestServerTimersFail(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	_ = s.Store.Close()
	expectPage(t, s.send(http.MethodPost, "/vms/"+v.ID+"/pause", url.Values{}), http.StatusInternalServerError, "could not be rendered")
}

func TestCreateServerPaused(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	expectPage(t, s.send(http.MethodGet, "/vms/new", nil), http.StatusOK, `id="server_pause"`)
	w := s.send(http.MethodPost, "/vms", url.Values{"template": {s.Template.ID}, "pause": {"4h"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create = %d: %s", w.Code, w.Body)
	}
	list, err := s.Service.List(s.Ctx, vms.Filter{})
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	if p, ok := list[0].PauseAt(s.Clock.Now()); !ok || !p.ExpiresAt.Equal(s.Clock.Now().Add(4*time.Hour)) {
		t.Errorf("pause = %+v, %v", p, ok)
	}
	for _, pause := range []string{"soon", "0s", "2d"} {
		expectPage(t, s.send(http.MethodPost, "/vms", url.Values{"template": {s.Template.ID}, "pause": {pause}}), http.StatusBadRequest,
			"The pause is not valid", `value="`+pause+`"`, `aria-describedby="server_pause_hint new-server-error" aria-invalid="true"`)
	}
}

func TestLeft(t *testing.T) {
	t.Parallel()
	for d, want := range map[time.Duration]string{-time.Second: "0s", 45 * time.Second: "45s", 52 * time.Minute: "52m",
		3*time.Hour + 5*time.Minute: "3h 5m", 50 * time.Hour: "2d 2h"} {
		if got := left(d); got != want {
			t.Errorf("left(%s) = %q, want %q", d, got, want)
		}
	}
}

func TestServerTimersTerminatedTemplateGone(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	tpl := s.CreateTemplate("doomed", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"]}`)
	v, _, err := s.Service.Create(s.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: s.perms}, vms.CreateRequest{Template: tpl.Name})
	if err != nil {
		t.Fatal(err)
	}
	s.running(v)
	if _, _, err := s.Service.Pause(s.Ctx, v.ID, vms.PauseRequest{By: vmstest.Bob, Duration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Service.Terminate(s.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	s.RunAll()
	if err := s.Templates.Delete(s.Ctx, tpl.ID); err != nil {
		t.Fatal(err)
	}
	// The page shows the terminated server, with no timers to resume.
	w := s.send(http.MethodGet, "/vms/"+v.ID, nil)
	expectPage(t, w, http.StatusOK, "terminated")
	lacks(t, w, "data-timers", `id="vm-resume"`)
}
