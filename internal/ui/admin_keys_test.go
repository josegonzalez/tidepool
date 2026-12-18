package ui

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/store"
)

// keysSite is a site whose keys page shows a real key ring.
func keysSite(t *testing.T) (*site, *pki.PKI) {
	t.Helper()
	var p *pki.PKI
	s := newSiteWith(t, func(st *store.Store, clk *clock.Fake) Keys {
		var err error
		p, err = pki.Load(context.Background(), pki.Options{Source: pkitest.Keys(t), Store: st, Clock: clk, Generate: pkitest.Generate()})
		if err != nil {
			t.Fatal(err)
		}
		return p
	})
	return s, p
}

func TestAdminKeysPage(t *testing.T) {
	t.Parallel()
	s, _ := keysSite(t)
	dev := signedInDeveloper(t, s)
	if w := dev.send(http.MethodGet, "/admin/keys", nil); w.Code != http.StatusForbidden {
		t.Errorf("a developer's keys page = %d", w.Code)
	}
	if w := dev.send(http.MethodPost, "/admin/keys/ssh-ca/rotate", url.Values{}); w.Code != http.StatusForbidden {
		t.Errorf("a developer's rotate = %d", w.Code)
	}
	admin := signedInAdmin(t, s)
	expectPage(t, admin.send(http.MethodGet, "/admin/keys", nil), http.StatusOK, "<title>Keys · Tidepool</title>",
		`aria-current="page">Keys</a>`, "SSH CA", "TLS CA", "OIDC signing key", "Publish period 1h; retire delay 24h 5m",
		"Publish period 2h; retire delay 11m", `action="/admin/keys/ssh-ca/rotate"`, "Replace now")

	// Rotate: the next key shows when it may be activated.
	expectRedirect(t, admin.send(http.MethodPost, "/admin/keys/ssh-ca/rotate", url.Values{}), "/admin/keys?done=rotated")
	w := admin.send(http.MethodGet, "/admin/keys?done=rotated", nil)
	expectPage(t, w, http.StatusOK, "A next key is published.", `data-allowed="activate"`, "Activate from", "Dec 16 13:00 UTC",
		`action="/admin/keys/ssh-ca/cancel"`, `data-state="next"`, "Agentless hosts refuse the gateway",
		"before activating it:</p>", `<pre class="small" data-public-key><code>ssh-ed25519 `)
	// Too early: the page says when.
	expectPage(t, admin.send(http.MethodPost, "/admin/keys/ssh-ca/activate", url.Values{}), http.StatusConflict,
		"That step isn&#39;t allowed until Dec 16 13:00 UTC.")
	expectPage(t, admin.send(http.MethodPost, "/admin/keys/ssh-ca/rotate", url.Values{}), http.StatusConflict, "is being rotated already")
	expectPage(t, admin.send(http.MethodPost, "/admin/keys/ssh-ca/retire", url.Values{}), http.StatusConflict, "has no retiring key")
	s.clock.Advance(time.Hour)
	expectPage(t, admin.send(http.MethodGet, "/admin/keys", nil), http.StatusOK, `action="/admin/keys/ssh-ca/activate"`)
	expectRedirect(t, admin.send(http.MethodPost, "/admin/keys/ssh-ca/activate", url.Values{}), "/admin/keys?done=activated")
	expectPage(t, admin.send(http.MethodGet, "/admin/keys?done=activated", nil), http.StatusOK, "The new key signs now.",
		`data-allowed="retire"`, "Retire from", "Dec 16 14:01 UTC", `data-state="retiring"`)
	expectPage(t, admin.send(http.MethodPost, "/admin/keys/ssh-ca/activate", url.Values{}), http.StatusConflict, "has no next key")
	s.clock.Advance(time.Hour + time.Minute)
	expectRedirect(t, admin.send(http.MethodPost, "/admin/keys/ssh-ca/retire", url.Values{}), "/admin/keys?done=retired")
	expectPage(t, admin.send(http.MethodGet, "/admin/keys?done=retired", nil), http.StatusOK, "The old key is retired",
		`data-state="retired"`)

	// Cancel, and immediate.
	expectRedirect(t, admin.send(http.MethodPost, "/admin/keys/oidc/rotate", url.Values{}), "/admin/keys?done=rotated")
	expectRedirect(t, admin.send(http.MethodPost, "/admin/keys/oidc/cancel", url.Values{}), "/admin/keys?done=cancelled")
	expectPage(t, admin.send(http.MethodGet, "/admin/keys?done=cancelled", nil), http.StatusOK, "The next key is cancelled")
	expectRedirect(t, admin.send(http.MethodPost, "/admin/keys/oidc/rotate", url.Values{"immediate": {"1"}}), "/admin/keys?done=immediate")
	expectPage(t, admin.send(http.MethodPost, "/admin/keys/tls-ca/rotate", url.Values{"immediate": {"1"}}), http.StatusBadRequest,
		"can&#39;t be replaced at once")
	expectPage(t, admin.send(http.MethodPost, "/admin/keys/gateway/rotate", url.Values{}), http.StatusNotFound, "No rotatable key has that name.")
}

// brokenKeys fails every call.
type brokenKeys struct{}

var errDiskGone = errors.New("disk gone")

func (brokenKeys) Keys(context.Context) ([]pki.Key, error) { return nil, errDiskGone }
func (brokenKeys) Policy(string) (pki.Policy, bool)        { return pki.Policy{}, true }
func (brokenKeys) Rotate(context.Context, string, bool) (pki.Key, error) {
	return pki.Key{}, errDiskGone
}
func (brokenKeys) Activate(context.Context, string) (pki.Key, error) { return pki.Key{}, errDiskGone }
func (brokenKeys) Retire(context.Context, string) (pki.Key, error)   { return pki.Key{}, errDiskGone }
func (brokenKeys) Cancel(context.Context, string) (pki.Key, error)   { return pki.Key{}, errDiskGone }

func TestAdminKeysPageFails(t *testing.T) {
	t.Parallel()
	s := newSiteWith(t, func(*store.Store, *clock.Fake) Keys { return brokenKeys{} })
	admin := signedInAdmin(t, s)
	if w := admin.send(http.MethodGet, "/admin/keys", nil); w.Code != http.StatusInternalServerError {
		t.Errorf("a broken keys page = %d", w.Code)
	}
	if w := admin.send(http.MethodPost, "/admin/keys/ssh-ca/rotate", url.Values{}); w.Code != http.StatusInternalServerError {
		t.Errorf("a broken rotate = %d", w.Code)
	}
	// Without Keys, there is no page and no sidebar link.
	plain := newSite(t)
	admin = signedInAdmin(t, plain)
	if w := admin.send(http.MethodGet, "/admin/users", nil); strings.Contains(w.Body.String(), `href="/admin/keys"`) {
		t.Error("the sidebar links to a keys page that isn't mounted")
	}
}

func TestDurationText(t *testing.T) {
	t.Parallel()
	for d, want := range map[time.Duration]string{0: "none", 11 * time.Minute: "11m", 2 * time.Hour: "2h", 24*time.Hour + 5*time.Minute: "24h 5m"} {
		if got := durationText(d); got != want {
			t.Errorf("durationText(%v) = %q", d, got)
		}
	}
}
