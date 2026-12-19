package ui

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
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
		`data-keys-count>(2)</span>`, "host key to accept", "its agent hasn't reported its keys", "host key changed",
		`pinned: <code class="fingerprint">`+htmlFP(pinnedKey)+`</code>`,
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
	expectRedirect(t, s.send(http.MethodPost, "/admin/needs-attention/host-keys/"+one.ID+"/"+unreportedID+"/dismiss", url.Values{},
		"X-Test-User", "ada"), "/admin/needs-attention?done=dismissed")
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention?done=dismissed", nil, "X-Test-User", "ada"), http.StatusOK,
		"The host key is dismissed.", `data-keys-count>(0)</span>`)

	// A key decided on already, or that isn't there, says so.
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/host-keys/"+one.ID+"/"+unreportedID+"/accept", url.Values{},
		"X-Test-User", "ada"), http.StatusConflict, "That host key is no longer waiting")
	expectPage(t, s.send(http.MethodPost, "/admin/needs-attention/host-keys/"+one.ID+"/nope/dismiss", url.Values{},
		"X-Test-User", "ada"), http.StatusNotFound, "That item is no longer on the list")

	// The page shows the oldest keys when more wait.
	for i := range hostkeys.ListLimit + 1 {
		if _, err := s.Store.DB().Exec(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint,
			source, state, seen_at) VALUES (?, 'vm', ?, 'ssh-ed25519', ?, ?, 'first_use', 'pending', ?)`, fmt.Sprint("k", i), one.ID,
			fmt.Sprint("key", i), fmt.Sprint("SHA256:k", i), s.Clock.Now()); err != nil {
			t.Fatal(err)
		}
	}
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		`data-keys-count>(501)</span>`, "Showing the oldest 500 of 501.")

	// A page whose keys can't be read says so.
	if _, err := s.Store.DB().Exec(`ALTER TABLE host_keys RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if w := s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"); w.Code != http.StatusInternalServerError {
		t.Errorf("GET without the table = %d", w.Code)
	}
}

// htmlFP is the key's fingerprint as the page escapes it.
func htmlFP(key ssh.PublicKey) string {
	return strings.ReplaceAll(hostkeys.Fingerprint(key), "+", "&#43;")
}
