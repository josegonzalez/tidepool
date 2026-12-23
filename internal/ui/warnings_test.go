package ui

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// warn runs the timers after d, the agent of v seen, so the warnings due
// then are sent.
func (s *vmSite) warn(v vms.VM, d time.Duration) {
	s.t.Helper()
	s.Clock.Advance(d)
	if err := s.Service.Heartbeat(s.Ctx, v.ID, vms.Heartbeat{}); err != nil {
		s.t.Fatal(err)
	}
	if _, _, err := s.Service.CheckTimers(s.Ctx); err != nil {
		s.t.Fatal(err)
	}
}

func TestWarningBanner(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.running(v)
	page := "/vms/" + v.ID
	lacks(t, s.send(http.MethodGet, page, nil), "data-warning")

	// 15 minutes before the idle action, the page and the card show it,
	// with Pause; Extend doesn't hold an idle action.
	s.warn(v, 45*time.Minute)
	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, `data-warning="idle"`, "Stops for being idle in 15 minutes, at",
		`<time datetime="2026-12-17T13:00:00Z" data-local>13:00 UTC</time>`, `id="warning-pause-`+v.ID+`"`,
		`<span class="chip chip-warn" data-timer="idle">15m left</span>`)
	lacks(t, w, `id="warning-extend-`)
	w = s.send(http.MethodGet, "/", nil)
	expectPage(t, w, http.StatusOK, `data-warning="idle"`, `id="card-warning-pause-`+v.ID+`"`, `name="back" value="home"`,
		`<span class="chip chip-warn" data-timer="idle">idle 15m</span>`)

	// In the last minute the chip turns red.
	s.warn(v, 14*time.Minute)
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `<span class="chip chip-danger" data-timer="idle">1m left</span>`,
		"Stops for being idle in 1 minute")

	// Pausing from the card goes back home, and ends the warning.
	if w := s.send(http.MethodPost, page+"/pause", url.Values{"back": {"home"}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("pause = %d %q", w.Code, w.Header().Get("Location"))
	}
	lacks(t, s.send(http.MethodGet, "/", nil), "data-warning")
}

func TestWarningBannerLifetime(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	tpl := s.CreateTemplate("short", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"max_lifetime": "2h", "idle_timeout": "3h", "extend": {"max_total": "30m"}}`)
	v, _, err := s.Service.Create(s.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: s.perms}, vms.CreateRequest{Template: tpl.Name})
	if err != nil {
		t.Fatal(err)
	}
	s.running(v)
	page := "/vms/" + v.ID
	s.warn(v, time.Hour+45*time.Minute)
	// Extend offers what the template leaves, and a pause holds the
	// lifetime, so Pause is offered too.
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `data-warning="lifetime"`,
		"Terminates for reaching its lifetime in 15 minutes", `name="duration" value="30m"`, ">Extend 30m</button>",
		`id="warning-pause-`+v.ID+`"`, `<span class="chip chip-warn" data-timer="life">15m left</span>`)
	if w := s.send(http.MethodPost, page+"/extend", url.Values{"duration": {"30m"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("extend = %d: %s", w.Code, w.Body)
	}
	lacks(t, s.send(http.MethodGet, page, nil), "data-warning")
	// Once nothing is left to extend by, the banner offers no Extend.
	s.warn(v, 30*time.Minute)
	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, `data-warning="lifetime"`)
	lacks(t, w, "warning-extend-")
}

func TestWarningBannerTemplateOff(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	tpl := s.CreateTemplate("locked", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"pause": {"allowed": false, "holds_lifetime": false}, "extend": {"allowed": false}}`)
	v, _, err := s.Service.Create(s.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: s.perms}, vms.CreateRequest{Template: tpl.Name})
	if err != nil {
		t.Fatal(err)
	}
	s.running(v)
	s.warn(v, 45*time.Minute)
	// Neither button shows, not even to an admin, whose override is the
	// timers card's.
	for _, user := range []string{"bob", "ada"} {
		w := s.send(http.MethodGet, "/vms/"+v.ID, nil, "X-Test-User", user)
		expectPage(t, w, http.StatusOK, `data-warning="idle"`)
		lacks(t, w, "warning-actions")
	}
}

func TestWarningBannerPause(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.running(v)
	if _, _, err := s.Service.Pause(s.Ctx, v.ID, vms.PauseRequest{Duration: 30 * time.Minute, By: vmstest.Bob}); err != nil {
		t.Fatal(err)
	}
	s.warn(v, 15*time.Minute)
	expectPage(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), http.StatusOK, `data-warning="pause"`, "The pause ends in 15 minutes")
}

// TestServersStreamWarnings: a change of a server's pending warning
// reaches the servers' stream, so the cards reload.
func TestServersStreamWarnings(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.running(v)
	srv := httptest.NewServer(s.h)
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/ui/vms/stream?mine=1&after="+s.Feed.Hub().Cursor(), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	s.warn(v, 45*time.Minute)
	r := bufio.NewReader(resp.Body)
	var events []string
	for len(events) < 2 {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if typ, ok := strings.CutPrefix(line, "event: "); ok {
			events = append(events, strings.TrimSpace(typ))
		}
	}
	// The feed's entry and the warning itself.
	if strings.Join(events, ",") != "activity,warning" && strings.Join(events, ",") != "warning,activity" {
		t.Errorf("events = %q", events)
	}
}
