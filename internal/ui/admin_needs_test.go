package ui

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/reconcile"
	"github.com/josegonzalez/tidepool/internal/vms"
)

const needsGhost = "aaaaaaaaaaaaaaaaaaaaaaaaaa"

// fakeCall calls the site's Fake as the server's resource.
func (s *vmSite) fakeCall(id string, req providers.Request) providers.Response {
	s.t.Helper()
	resp, err := s.Providers.Call(s.Ctx, "fake", "vm:"+id, req)
	if err != nil {
		s.t.Fatal(err)
	}
	return resp
}

// orphan makes an instance labelled for a server id no row has.
func (s *vmSite) orphan(vmID string) string {
	s.t.Helper()
	resp := s.fakeCall(vmID, providers.Request{Mode: providers.ModeCreate,
		Labels: map[string]string{vms.LabelInstallation: s.Service.Installation(), vms.LabelVM: vmID}})
	var res providers.CreateResult
	_ = resp.Decode(&res)
	return res.InstanceID
}

func (s *vmSite) reconcile() []reconcile.Item {
	s.t.Helper()
	s.Clock.Advance(time.Second)
	if err := s.rc.Check(s.Ctx); err != nil {
		s.t.Fatal(err)
	}
	items, _, err := s.rc.List(s.Ctx)
	if err != nil {
		s.t.Fatal(err)
	}
	return items
}

func TestNeedsAttentionPage(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	// Sign-in's rules keep it to admins (auth.DefaultRules); the empty
	// page says so.
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		"<title>Needs attention · Tidepool</title>", `aria-current="page">Needs attention</a>`, "Nothing needs attention", "Not checked yet")

	expectRedirect(t, s.send(http.MethodPost, "/admin/needs-attention/check", url.Values{}, "X-Test-User", "ada"),
		"/admin/needs-attention?done=checked")
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention?done=checked", nil, "X-Test-User", "ada"), http.StatusOK,
		"A check is queued.")
	// The server jobs below run every pending job; the check runs here.
	if _, err := s.Store.DB().Exec(`UPDATE jobs SET state = 'succeeded' WHERE kind = ?`, reconcile.KindCheck); err != nil {
		t.Fatal(err)
	}

	one := s.create("bob", "one")
	s.running(one)
	two := s.create("bob", "two")
	s.running(two)
	one, _ = s.Service.Get(s.Ctx, one.ID)
	two, _ = s.Service.Get(s.Ctx, two.ID)
	s.fakeCall(one.ID, providers.Request{Mode: providers.ModeDestroy, InstanceID: one.InstanceID})
	s.fakeCall(two.ID, providers.Request{Mode: providers.ModeStop, InstanceID: two.InstanceID})
	a := s.orphan(needsGhost)
	items := s.reconcile()
	ids := map[reconcile.Kind]string{}
	for _, it := range items {
		ids[it.Kind] = it.ID
	}
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		"Drift <span class=\"muted\" data-count>(3)</span>", "orphan instance", "<code>"+a+"</code>",
		"labelled for <code>"+needsGhost+"</code>, which no server has", "instance missing", `<a href="/vms/`+one.ID+`">one</a>`,
		"state mismatch", "is stopped; this clears once they agree", `<option value="go-dev">go-dev</option>`,
		`<option value="`+a+`"></option>`, `list="relinks-`, "labels: <code>tidepool.installation=", "Re-link", "Remove", "Destroy", "listed",
		"a temporary copy of a home is deleted with its changes")

	// Mistakes show on the page.
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/"+ids[reconcile.StateMismatch]+"/remove", url.Values{},
		"X-Test-User", "ada"), http.StatusConflict, "resolve this kind of item.")
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/nope/destroy", url.Values{}, "X-Test-User", "ada"),
		http.StatusNotFound, "That item is no longer on the list")
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/"+ids[reconcile.OrphanRow]+"/relink", url.Values{},
		"X-Test-User", "ada"), http.StatusBadRequest, "Choose one first.")
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/"+ids[reconcile.OrphanResource]+"/adopt",
		url.Values{"owner": {"bob"}, "template": {"go-dev"}, "name": {"one"}}, "X-Test-User", "ada"),
		http.StatusConflict, "The owner already has a server with that name.")
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/"+ids[reconcile.OrphanResource]+"/adopt",
		url.Values{"owner": {"bob"}, "template": {"go-dev"}, "name": {"x"}, "region": {"mars"}}, "X-Test-User", "ada"),
		http.StatusBadRequest, "The region is not valid")
	if w := s.send(http.MethodPost, "/admin/needs-attention/check", nil, "X-Test-User", "ada"); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("a check without a form = %d", w.Code)
	}

	// Destroying shows on the item until the job runs.
	expectRedirect(t, s.send(http.MethodPost, "/admin/needs-attention/"+ids[reconcile.OrphanResource]+"/destroy", url.Values{},
		"X-Test-User", "ada"), "/admin/needs-attention?done=destroy")
	w := s.send(http.MethodGet, "/admin/needs-attention?done=destroy", nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, "The instance is being destroyed.", "Destroying…")
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/"+ids[reconcile.OrphanResource]+"/destroy", url.Values{},
		"X-Test-User", "ada"), http.StatusConflict, "The instance is being destroyed.")
	_, err := s.Store.DB().Exec(`UPDATE jobs SET state = 'failed', error = 'it broke' WHERE kind = ?`, reconcile.KindDestroy)
	if err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		"The last destroy failed: it broke")

	// Re-link and remove.
	expectRedirect(t, s.send(http.MethodPost, "/admin/needs-attention/"+ids[reconcile.OrphanRow]+"/relink",
		url.Values{"instance_id": {a}}, "X-Test-User", "ada"), "/admin/needs-attention?done=relinked")
	s.fakeCall(two.ID, providers.Request{Mode: providers.ModeDestroy, InstanceID: two.InstanceID})
	items = s.reconcile()
	running, _, err := s.Queue.Enqueue(s.Ctx, vms.KindStop, map[string]string{"vm_id": two.ID}, jobs.ForVM(two.ID))
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"running", "succeeded"} {
		if _, err := s.Store.DB().Exec(`UPDATE jobs SET state = ? WHERE id = ?`, state, running.ID); err != nil {
			t.Fatal(err)
		}
		if state == "running" {
			expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/"+items[0].ID+"/remove", url.Values{}, "X-Test-User", "ada"),
				http.StatusConflict, "A job is running for the server. Try again once it is done.")
		}
	}
	expectRedirect(t, s.send(http.MethodPost, "/admin/needs-attention/"+items[0].ID+"/remove", url.Values{}, "X-Test-User", "ada"),
		"/admin/needs-attention?done=removed")

	// Adopt.
	b := s.orphan(needsGhost)
	items = s.reconcile()
	expectRedirect(t, s.send(http.MethodPost, "/admin/needs-attention/"+items[0].ID+"/adopt",
		url.Values{"owner": {"bob"}, "template": {"go-dev"}, "name": {"back"}}, "X-Test-User", "ada"),
		"/admin/needs-attention?done=adopted")
	if got, _ := s.Service.Get(s.Ctx, needsGhost); got.InstanceID != b || got.Name != "back" {
		t.Errorf("adopted = %+v", got)
	}

	// A failed list shows on the checks.
	s.Fake.FailNext(providers.ModeList, errors.New("boom"))
	s.reconcile()
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK, "list failed")
	s.Fake.FailNext(providers.ModeList, &providers.Error{Provider: "fake", Mode: providers.ModeList, Kind: providers.KindUnsupported,
		Err: providers.ErrUnsupported})
	s.reconcile()
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK, "has no list mode")

	// A page whose data can't be read says so.
	if _, err := s.Store.DB().Exec(`ALTER TABLE needs_attention RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if w := s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"); w.Code != http.StatusInternalServerError {
		t.Errorf("GET without the table = %d", w.Code)
	}
	if _, err := s.Store.DB().Exec(`ALTER TABLE away RENAME TO needs_attention`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.DB().Exec(`ALTER TABLE templates RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if w := s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"); w.Code != http.StatusInternalServerError {
		t.Errorf("GET without the templates = %d", w.Code)
	}
}

func TestNeedsAttentionNeedsServices(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	u, err := New(Options{Reconcile: s.rc})
	if err != nil {
		t.Fatal(err)
	}
	if u.reconcile != nil {
		t.Error("the page is on without templates and providers")
	}
	if got := labelsText(map[string]string{"z": "1", "tidepool.vm": "x", "a": "2"}); got != "tidepool.vm=x a=2 z=1" {
		t.Errorf("labelsText = %q", got)
	}
}

func TestNeedsAttentionCutAndNoID(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	pid, err := s.Providers.ID(s.Ctx, "fake")
	if err != nil {
		t.Fatal(err)
	}
	now := s.Clock.Now()
	// The first, oldest, has no instance id: it can be adopted or
	// destroyed only once the provider reports one.
	for i := range reconcile.ListLimit + 1 {
		if _, err := s.Store.DB().Exec(`INSERT INTO needs_attention (id, kind, provider_id, instance_id, first_seen_at, last_seen_at)
			VALUES (?, 'orphan_resource', ?, ?, ?, ?)`, fmt.Sprint("n", i), pid, map[bool]string{true: ""}[i == 0]+
			map[bool]string{true: fmt.Sprint("i-", i)}[i > 0], now.Add(time.Duration(i)*time.Second), now); err != nil {
			t.Fatal(err)
		}
	}
	w := s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, `data-count>(501)</span>`, "Showing the oldest 500 of 501.", "(no id yet)")
	if strings.Contains(w.Body.String(), `action="/admin/needs-attention/n0/destroy"`) ||
		strings.Contains(w.Body.String(), `action="/admin/needs-attention/n0/adopt"`) {
		t.Error("an instance without an id can be destroyed or adopted")
	}
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/n0/destroy", url.Values{}, "X-Test-User", "ada"),
		http.StatusConflict, "has no id to destroy it by")
	for _, c := range []struct {
		err  error
		want string
	}{
		{reconcile.ErrRecorded, "A server records the instance now."},
		{reconcile.ErrProviderGone, "provider was deleted, so Tidepool can't destroy it"},
		{vms.ErrLabelled, "labelled for another server"},
		{&vms.VolumeStateError{Problem: "your sync home is being restored from a snapshot"}, "The sync home of the server's owner is being restored, moved or deleted."},
	} {
		if code, msg := needsError(c.err); code != http.StatusConflict || !strings.Contains(msg, c.want) {
			t.Errorf("needsError(%v) = %d %q", c.err, code, msg)
		}
	}
}

func TestNeedsAttentionHeldServers(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "held")
	s.running(v)
	hold := func() {
		t.Helper()
		if _, err := s.Store.DB().Exec(`UPDATE vms SET state = 'stopped', sync_held_at = ?, sync_held_reason = 'lifetime' WHERE id = ?`,
			s.Clock.Now().UTC(), v.ID); err != nil {
			t.Fatal(err)
		}
	}
	hold()
	if _, err := s.Store.DB().Exec(`INSERT INTO sync_homes (user_id, lease_vm_id, updated_at) VALUES (?, ?, ?)`, v.OwnerID, v.ID,
		s.Clock.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		`Held servers <span class="muted" data-held-count>(1)</span>`, `data-held-server="`+v.ID+`"`, `<a href="/vms/`+v.ID+`">held</a>`,
		"of bob", "lifetime", "Force terminate")
	expectRedirect(t, s.send(http.MethodPost, "/admin/needs-attention/servers/"+v.ID+"/start", url.Values{}, "X-Test-User", "ada"),
		"/admin/needs-attention?done=started")
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention?done=started", nil, "X-Test-User", "ada"), http.StatusOK,
		"The server is starting.")
	hold()
	expectRedirect(t, s.send(http.MethodPost, "/admin/needs-attention/servers/"+v.ID+"/terminate", url.Values{}, "X-Test-User", "ada"),
		"/admin/needs-attention?done=forced")
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/servers/"+needsGhost+"/terminate", url.Values{}, "X-Test-User", "ada"),
		http.StatusNotFound, "That item is no longer on the list")
	if _, err := s.Store.DB().Exec(`DROP TABLE sync_homes`); err != nil {
		t.Fatal(err)
	}
	if w := s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"); w.Code != http.StatusInternalServerError {
		t.Errorf("GET without sync_homes = %d", w.Code)
	}
}
