package ui

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
)

func uiHostKey(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), k
}

// keyID is the id of the key with the fingerprint.
func (s *vmSite) keyID(vm string, key ssh.PublicKey) string {
	s.t.Helper()
	keys, err := s.keys.List(s.Ctx, pki.KindVM, vm)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, k := range keys {
		if k.Fingerprint == hostkeys.Fingerprint(key) {
			return k.ID
		}
	}
	s.t.Fatalf("no key %s", hostkeys.Fingerprint(key))
	return ""
}

// TestNeedsAttentionHostKeys: a key a server presented that isn't pinned
// waits on the page until an admin accepts or dismisses it (§7.11.7).
func TestNeedsAttentionHostKeys(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		`Host keys <span class="muted" data-keys-count>(0)</span>`, `data-empty="host-keys"`, "No host keys to decide on")

	one := s.create("bob", "one")
	s.running(one)
	two := s.create("bob", "two")
	s.running(two)
	// one's agent hasn't reported; two's key changed.
	_, unreported := uiHostKey(t)
	_ = s.keys.Check(s.Ctx, pki.Identity{Kind: pki.KindVM, ID: one.ID}, unreported)
	pinned, pinnedKey := uiHostKey(t)
	if err := s.keys.Report(s.Ctx, pki.Identity{Kind: pki.KindVM, ID: two.ID}, []string{pinned}); err != nil {
		t.Fatal(err)
	}
	_, changed := uiHostKey(t)
	_ = s.keys.Check(s.Ctx, pki.Identity{Kind: pki.KindVM, ID: two.ID}, changed)
	unreportedID, changedID := s.keyID(one.ID, unreported), s.keyID(two.ID, changed)
	// one's agent is older than the control server, so it can't report;
	// two's runs the control server's version.
	if _, err := s.Store.DB().Exec(`UPDATE vms SET agent_version = CASE id WHEN ? THEN '0.9.0' ELSE '1.0.0' END`, one.ID); err != nil {
		t.Fatal(err)
	}
	w := s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, "Its agent runs 0.9.0, not this control server's version")
	if n := strings.Count(w.Body.String(), "data-agent-behind"); n != 1 {
		t.Errorf("%d hints, want one", n)
	}
	if _, err := s.Store.DB().Exec(`UPDATE vms SET agent_version = NULL WHERE id = ?`, one.ID); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		"Its agent hasn't connected yet, so it can't report its keys.")

	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		`data-keys-count>(2)</span>`, "host key to accept", "Its agent hasn't reported its keys", "host key changed",
		`Pinned: <code class="fingerprint">`+htmlFP(pinnedKey)+`</code>`,
		`<code class="fingerprint" data-fingerprint>`+htmlFP(changed)+`</code> <span class="muted small">ssh-ed25519</span>`,
		`<a href="/vms/`+one.ID+`">one</a> <span class="muted small">bob</span>`, "ssh-keygen -lf",
		`action="/admin/needs-attention/host-keys/`+two.ID+`/`+changedID+`/accept"`,
		`action="/admin/needs-attention/host-keys/`+one.ID+`/`+unreportedID+`/dismiss"`)

	expectRedirect(t, s.send(http.MethodPost, "/admin/needs-attention/host-keys/"+two.ID+"/"+changedID+"/accept", url.Values{},
		"X-Test-User", "ada"), "/admin/needs-attention?done=accepted")
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention?done=accepted", nil, "X-Test-User", "ada"), http.StatusOK,
		"The host key is pinned.", `data-keys-count>(1)</span>`)
	if err := s.keys.Check(s.Ctx, pki.Identity{Kind: pki.KindVM, ID: two.ID}, changed); err != nil {
		t.Errorf("the accepted key = %v", err)
	}
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/host-keys/"+one.ID+"/"+unreportedID+"/dismiss", url.Values{},
		"X-Test-User", "ada"), http.StatusConflict, "form-error")
	expectRedirect(t, s.send(http.MethodPost, "/admin/needs-attention/host-keys/"+one.ID+"/"+unreportedID+"/dismiss", url.Values{"fingerprint": {hostkeys.Fingerprint(unreported)}},
		"X-Test-User", "ada"), "/admin/needs-attention?done=dismissed")
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention?done=dismissed", nil, "X-Test-User", "ada"), http.StatusOK,
		"The host key is dismissed.", `data-keys-count>(0)</span>`)

	// A key decided on already, or that isn't there, says so.
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/host-keys/"+one.ID+"/"+unreportedID+"/accept", url.Values{},
		"X-Test-User", "ada"), http.StatusConflict, "That host key is no longer waiting")
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/host-keys/"+one.ID+"/nope/dismiss", url.Values{},
		"X-Test-User", "ada"), http.StatusNotFound, "That item is no longer on the list")

	// The page shows a part of the machines when more wait.
	for i := range hostkeys.ListLimit + 1 {
		id := fmt.Sprint("copy", i)
		if _, err := s.Store.DB().Exec(`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at)
			VALUES (?, ?, 'p', 'agentless', 'active', 'u', ?, ?)`, id, id, s.Clock.Now(), s.Clock.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Store.DB().Exec(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint,
			source, state, seen_at) VALUES (?, 'host', ?, 'ssh-ed25519', 'key', 'SHA256:one-image', 'first_use', 'pending', ?)`, fmt.Sprint("k", i), id,
			s.Clock.Now()); err != nil {
			t.Fatal(err)
		}
	}
	w = s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, `data-keys-count>(101)</span>`, "Showing 100 of 101 servers and hosts, changed keys first.", "; and 95 more.")
	if n := w.Body.Len(); n > 600<<10 {
		t.Errorf("the page has %d bytes", n)
	}

	// A page whose keys can't be read says so.
	if _, err := s.Store.DB().Exec(`ALTER TABLE host_keys RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if w := s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"); w.Code != http.StatusInternalServerError {
		t.Errorf("GET without the table = %d", w.Code)
	}
}

// TestNeedsAttentionRegisteredHosts: the keys of registered hosts wait on
// the page too, with the other machines they are known for and what that
// means (§7.11.7).
func TestNeedsAttentionRegisteredHosts(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	if _, err := s.Store.DB().Exec(`INSERT INTO host_profiles (id, name, current_version, created_at, updated_at) VALUES ('p', 'web', 1, ?1, ?1);
		INSERT INTO host_profile_versions (profile_id, version, spec, published_by, published_at) VALUES ('p', 1, '{}', 'u1', ?1)`, s.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	host := func(id, mode string) pki.Identity {
		t.Helper()
		if _, err := s.Store.DB().Exec(`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at,
			enrolled_by_admin) VALUES (?, 'name-' || ?, 'p', ?, 'active', (SELECT id FROM users WHERE username = 'bob'), ?, ?, 1)`, id, id, mode,
			s.Clock.Now(), s.Clock.Now()); err != nil {
			t.Fatal(err)
		}
		return pki.Identity{Kind: pki.KindHost, ID: id}
	}
	keyOf := func(who pki.Identity) string {
		t.Helper()
		ks, err := s.keys.List(s.Ctx, who.Kind, who.ID)
		if err != nil || len(ks) != 1 {
			t.Fatalf("keys of %s = %+v, %v", who, ks, err)
		}
		return ks[0].ID
	}
	page := func(want ...string) string {
		t.Helper()
		w := s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada")
		expectPage(t, w, http.StatusOK, want...)
		return w.Body.String()
	}
	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		return s.send(http.MethodPost, "/admin/needs-attention/hosts/"+path, form, "X-Test-User", "ada")
	}

	// An agentless host registered without a key.
	bare := host("bare", "agentless")
	_, shown := uiHostKey(t)
	_ = s.keys.Check(s.Ctx, bare, shown)
	body := page("host key to accept", `<a href="/hosts/bare">name-bare</a>`, "registered host, registered by bob",
		"No key was pasted for it, so nobody can connect until you accept one", ">Accept</button>",
		`action="/admin/needs-attention/hosts/bare/host-keys/`+keyOf(bare)+`/accept"`, `action="/admin/needs-attention/hosts/bare/deregister"`)
	if strings.Contains(body, "data-agent-behind") || strings.Contains(body, "data-known") {
		t.Error("an agentless host's key has a hint about an agent or another machine")
	}
	expectPage(t, post("bare/host-keys/"+keyOf(bare)+"/accept", url.Values{}), http.StatusConflict, "The host&#39;s keys changed since the page was loaded. Nothing was accepted.")
	// seen is the form the page has for the host's keys.
	seen := func(who pki.Identity) url.Values {
		t.Helper()
		ds, err := s.keys.Decisions(s.Ctx, who.ID)
		if err != nil || len(ds) != 1 {
			t.Fatalf("decisions about %s = %+v, %v", who, ds, err)
		}
		form := url.Values{}
		want := []string{}
		for _, k := range ds[0].Keys {
			form.Add("fingerprint", k.Fingerprint)
			want = append(want, `<input type="hidden" name="fingerprint" value="`+strings.ReplaceAll(k.Fingerprint, "+", "&#43;")+`">`)
		}
		if ds[0].Sharing != "" {
			form.Set("sharing", ds[0].Sharing)
			want = append(want, `<input type="hidden" name="sharing" value="`+ds[0].Sharing+`">`)
		}
		page(want...)
		return form
	}
	expectRedirect(t, post("bare/host-keys/"+keyOf(bare)+"/accept", seen(bare)), "/admin/needs-attention?done=accepted")

	// Two hosts whose agents report one key: both wait and name the
	// other, which either can be accepted for.
	x, y := host("x", "agent"), host("y", "agent")
	line, _ := uiHostKey(t)
	for _, id := range []pki.Identity{x, y} {
		if err := s.keys.Report(s.Ctx, id, []string{line}); err != nil {
			t.Fatal(err)
		}
	}
	page(`data-keys-count>(2)</span>`, "host key held back", "Its agent reported this key:", "Also on host <strong>name-y</strong>, enrolled by bob (waits there too)",
		"someone is passing one machine off as the other", "Accept for this host", "Nothing is pinned, so nobody can connect",
		"the original still needs an accept", "name-y also has or had a key of these: whoever is root on one of the hosts can then reach the other")
	form := seen(x)
	expectPage(t, post("x/host-keys/"+keyOf(x)+"/accept", url.Values{"fingerprint": form["fingerprint"]}), http.StatusConflict,
		"The other machines with these keys aren&#39;t those the page showed. They are now name-y. Nothing was accepted.")
	expectRedirect(t, post("y/host-keys/"+keyOf(y)+"/accept", seen(y)), "/admin/needs-attention?done=accepted")
	page("name-y</strong>, enrolled by bob (pinned there)")
	expectRedirect(t, post("x/host-keys/"+keyOf(x)+"/accept", form), "/admin/needs-attention?done=accepted")

	// A third, and a server's key that a user's host reports.
	z := host("z", "agent")
	if err := s.keys.Report(s.Ctx, z, []string{line}); err != nil {
		t.Fatal(err)
	}
	expectRedirect(t, post("z/host-keys/"+keyOf(z)+"/dismiss", seen(z)), "/admin/needs-attention?done=dismissed")
	vm := s.create("bob", "one")
	s.running(vm)
	was, _ := uiHostKey(t)
	now, _ := uiHostKey(t)
	for _, l := range []string{was, now} {
		if err := s.keys.Report(s.Ctx, pki.Identity{Kind: pki.KindVM, ID: vm.ID}, []string{l}); err != nil {
			t.Fatal(err)
		}
		s.Clock.Advance(2 * hostkeys.ReportInterval)
	}
	u := host("u", "agent")
	if _, err := s.Store.DB().Exec(`UPDATE hosts SET enrolled_by_admin = 0 WHERE id = 'u'`); err != nil {
		t.Fatal(err)
	}
	if err := s.keys.Report(s.Ctx, u, []string{was, now}); err != nil {
		t.Fatal(err)
	}
	page("server <strong>one</strong>, owned by bob")
	if err := s.keys.Report(s.Ctx, u, []string{was}); err != nil {
		t.Fatal(err)
	}
	s.Clock.Advance(2 * hostkeys.ReportInterval)
	if err := s.keys.Report(s.Ctx, u, []string{was}); err != nil {
		t.Fatal(err)
	}
	page("(replaced or dismissed there)")

	// Without the server, what was confirmed no longer holds.
	form = seen(u)
	if _, err := s.Store.DB().Exec(`UPDATE vms SET terminated_at = ?`, s.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	expectPage(t, post("u/host-keys/"+keyOf(u)+"/accept", form), http.StatusConflict, "The other machines that had these keys changed since the page was loaded.")

	// Nobody could log in to a closed host that is deregistered.
	if _, err := s.Store.DB().Exec(`UPDATE hosts SET gateway_only = 1 WHERE id = 'u'`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, post("u/deregister", url.Values{}), http.StatusConflict, "The gateway is the only way in to this host")
	if _, err := s.Store.DB().Exec(`UPDATE hosts SET gateway_only = 0 WHERE id = 'u'`); err != nil {
		t.Fatal(err)
	}

	// Deregistering takes the host off the list.
	expectRedirect(t, post("u/deregister", url.Values{}), "/admin/needs-attention?done=gone")
	page(`data-keys-count>(0)</span>`)
	expectPage(t, post("u/deregister", url.Values{}), http.StatusNotFound, "That item is no longer on the list")
	expectPage(t, post("nope/deregister", url.Values{}), http.StatusNotFound, "That item is no longer on the list")
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention?done=gone", nil, "X-Test-User", "ada"), http.StatusOK, "The host is deregistered,")

	// The key of one that an admin had enrolled still waits when another host
	// reports it. An admin who dismissed one before is told why others wait.
	if _, err := s.Store.DB().Exec(`UPDATE hosts SET enrolled_by_admin = 1 WHERE id = 'u'`); err != nil {
		t.Fatal(err)
	}
	v := host("v", "agent")
	if err := s.keys.Report(s.Ctx, v, []string{was}); err != nil {
		t.Fatal(err)
	}
	page("Also on deregistered host <strong>name-u</strong>")
	expectRedirect(t, post("v/host-keys/"+keyOf(v)+"/dismiss", seen(v)), "/admin/needs-attention?done=dismissed")
	s.Clock.Advance(2 * hostkeys.ReportInterval)
	more, _ := uiHostKey(t)
	if err := s.keys.Report(s.Ctx, v, []string{was, more}); err != nil {
		t.Fatal(err)
	}
	page("An admin dismissed a key its agent reported before, so what the agent reports waits.")
}

// htmlFP is the key's fingerprint as the page escapes it.
func htmlFP(key ssh.PublicKey) string {
	return strings.ReplaceAll(hostkeys.Fingerprint(key), "+", "&#43;")
}
