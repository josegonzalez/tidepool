package ui

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/runs"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// hiding is a command with characters that can't be seen, and shown is how
// a page has it.
const (
	hiding = "set -e\n\trm a\u202egpj.x b\u200bc \x1b[2K  \\u202e می\u200cخواهم 👩\u200d💻"
	shown  = "set -e\n\trm a\\u202egpj.x b\\u200bc \\u001b[2K  \\u005cu202e می\u200cخواهم 👩\u200d💻<"
)

// TestHiddenCharacters: the pages show what can't be seen in a command, a
// file's name and what the host said of it, and a search finds the command as
// it was sent and shows it in the same way.
func TestHiddenCharacters(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.addSession("s1", vmstest.Bob, v.ID, time.Minute, "", false)
	s.exec(`UPDATE sessions SET kind = 'exec', command = ?, transfer = 'sftp' WHERE id = 's1'`, hiding)
	s.exec(`INSERT INTO session_files (session_id, seq, path, direction, size_bytes, transferred_bytes, outcome, error)
		VALUES ('s1', 1, ?, 'upload', 1, 1, 'failed', ?)`, "/srv/a\u202egpj.exe", "no\u200b such file")
	for _, p := range []string{"/vms/" + v.ID, "/sessions", "/sessions/s1"} {
		expectPage(t, s.send(http.MethodGet, p, nil), http.StatusOK, shown)
	}
	expectPage(t, s.send(http.MethodGet, "/sessions/s1", nil), http.StatusOK, `/srv/a\u202egpj.exe<`, `no\u200b such file<`)

	s.indexSession("s2", vmstest.Bob, v.ID, `[1, "i", "deploy a\u202eb\\u202e now\r"]`+"\n"+`[2, "o", "output a\u202eb\r\n"]`+"\n")
	w := s.send(http.MethodGet, "/sessions?q="+url.QueryEscape("cmd:deploy OR cmd:u202e OR output"), nil)
	expectPage(t, w, http.StatusOK, `<mark>deploy</mark> a\u202eb\u005c<mark>u202e</mark> now`, "<mark>output</mark> a\u202eb")
}

// TestReviewShowsHiddenCharacters: a break-glass review shows what can't be
// seen in the reason and the commands, and the question before breaking the
// glass sends the reason on as it was typed.
func TestReviewShowsHiddenCharacters(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	db := s.host(`{"breakglass": true}`, false)
	s.setPerms(mayAsk("root"), nil)
	f := one(db, "root")
	f.Set("reason", "INC-9\u200b")
	expectPage(t, s.askFor("/access/break-glass", f), http.StatusOK, `data-reason>INC-9\u200b</q>`, "name=\"reason\" value=\"INC-9\u200b\"")
	f.Set("host_id", db)
	f.Set("shown_for", db+"||root|0")
	goesTo(t, s.askFor("/access/break-glass", f), "/access")
	var grant, reason string
	if err := s.Store.DB().QueryRow(`SELECT g.id, r.reason FROM access_grants g JOIN breakglass_reviews r ON r.grant_id = g.id`).Scan(&grant, &reason); err != nil || reason != "INC-9\u200b" {
		t.Fatalf("stored %+q, %v", reason, err)
	}
	s.exec(`INSERT INTO sessions (id, seq, path, user_id, target_kind, target_id, grant_id, kind, login, command, started_at)
		VALUES ('r1', 1000, 'gateway', ?, 'host', ?, ?, 'exec', 'root', ?, ?)`, vmstest.Bob, db, grant, hiding, s.Clock.Now())
	expectPage(t, s.send(http.MethodGet, "/access/reviews/"+grant, nil, asAdmin...), http.StatusOK, `data-reason>INC-9\u200b<`, shown)
}

// TestHoldShowsItsReason: the question before a hold by search, and the
// session's card after it, show the reason, and it is stored as typed.
func TestHoldShowsItsReason(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.addSession("s1", vmstest.Bob, v.ID, time.Minute, recording.StateLocal, false)
	f := url.Values{"q": {"kind:ssh"}, "action": {"place"}, "reason": {"case\u202e 1  2"}}
	expectPage(t, s.send(http.MethodPost, "/sessions/holds", f, asAdmin...), http.StatusOK, `saying <q class="as-sent">case\u202e 1  2</q>`,
		"name=\"reason\" value=\"case\u202e 1  2\"")
	f.Set("expected_count", "1")
	if w := s.send(http.MethodPost, "/sessions/holds", f, asAdmin...); w.Code != http.StatusSeeOther {
		t.Fatalf("hold = %d", w.Code)
	}
	expectPage(t, s.send(http.MethodGet, "/sessions/s1", nil, asAdmin...), http.StatusOK, `<span class="as-sent">case\u202e 1  2</span>`)
}

// TestJobShowsHiddenCharacters: the list cuts a long command before it
// escapes it, and the job's page has all of it, its artifact path too.
func TestJobShowsHiddenCharacters(t *testing.T) {
	t.Parallel()
	s := newJobSite(t)
	j := s.Start(runs.StartRequest{Command: "make\t  a\u2028b " + strings.Repeat("x", 190) + "\u202e end", ArtifactPath: "out\u200b"})
	w := s.page("bob", "/jobs", http.StatusOK, "make\t  a\\u2028b "+strings.Repeat("x", 187)+"</code> <span class=\"muted small\" data-shortened>shortened</span>")
	lacks(t, w, `\u202e`)
	s.page("bob", "/jobs/"+j.ID, http.StatusOK, "make\t  a\\u2028b "+strings.Repeat("x", 190)+`\u202e end</code>`, `out\u200b`)
}

func TestShownSummary(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ target, in, want string }{
		{"job", "started: make\t\u202e \\u202e", "started: make\t" + `\u202e \u005cu202e`},
		{"access_grant", "broke the glass: \"a\\u202e\"\u200b", `broke the glass: "a\u202e"\u200b`},
	} {
		if got := shownSummary(activity.Entry{TargetType: c.target, Summary: c.in}); got != c.want {
			t.Errorf("%s: %q, want %q", c.target, got, c.want)
		}
	}
}

// TestShownNames: the account menu and the notices show a name's hidden
// characters, and the field to change it has the name itself.
func TestShownNames(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := signedInAdmin(t, s)
	expectPage(t, v.send(http.MethodPost, "/account", url.Values{"display_name": {"\u202eAda"}}), http.StatusOK,
		`aria-hidden="true">A</span>\u202eAda`, "value=\"\u202eAda\"")
	const p = "/account/tokens"
	expectPage(t, v.send(http.MethodPost, p, url.Values{"form_id": {formID(t, v.send(http.MethodGet, p, nil))}, "name": {"lap\u200btop"}, "scope": {auth.ScopeRead}, "expires_in_days": {"7"}}), http.StatusOK,
		`Made the token lap\u200btop.`, `Revoke the token lap\u200btop`)
}

// TestShortenedJobs: a command that ends in dots doesn't look like one that
// the list shortened.
func TestShortenedJobs(t *testing.T) {
	t.Parallel()
	s := newJobSite(t)
	start := strings.Repeat("x", 197)
	s.Start(runs.StartRequest{Command: start + "👩 end"})
	s.Start(runs.StartRequest{Command: start + "..."})
	w := s.page("bob", "/jobs", http.StatusOK, start+"</code> <span class=\"muted small\" data-shortened>shortened</span></td>", start+"...</code></td>")
	if n := strings.Count(w.Body.String(), "data-shortened"); n != 1 {
		t.Errorf("%d commands are said to be shortened, want 1", n)
	}
}

// TestSecretsAreShown: a store's audience and where a secret is written show
// what can't be seen in them.
func TestSecretsAreShown(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	if _, err := s.stores.CreateStore(t.Context(), secrets.Store{Name: "vault", Type: secrets.TypeVault, Audience: "aud\u202eabc",
		Address: "https://vault.example.com", Role: "r", UserRefs: true}, nil); err != nil {
		t.Fatal(err)
	}
	expectRedirect(t, admin.send(http.MethodPost, secretsPath, url.Values{"name": {"npm"}, "store": {"vault"}, "path": {"users/npm"}, "file": {"a\u200bb"}}),
		secretsPath+"?done=added")
	w := admin.send(http.MethodGet, adminStoresPage, nil)
	expectPage(t, w, http.StatusOK, `<code>aud\u202eabc</code>`)
	lacks(t, w, "aud\u202eabc")
	expectPage(t, admin.send(http.MethodGet, secretsPath, nil), http.StatusOK, `~/a\u200bb</span>`, "value=\"a\u200bb\"")
}

// TestAuditDetailsAreShown: an event's details stay the same document, with
// no more blank space in a command than elsewhere.
func TestAuditDetailsAreShown(t *testing.T) {
	t.Parallel()
	command := "make \\\"" + strings.Repeat(" ", 80) + "test"
	doc, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	got := eventOf(audit.Event{Details: string(doc)}).Det
	var back map[string]string
	if err := json.Unmarshal([]byte(got), &back); err != nil || back["command"] != command {
		t.Errorf("another document: %q, %v", back, err)
	}
	if want := strings.Repeat(" ", 16) + strings.Repeat(`\u0020`, 64) + "test"; !strings.Contains(got, want) {
		t.Errorf("details = %s, want %s in it", got, want)
	}
	row := eventOf(audit.Event{Target: audit.Target{Name: "a\u202e"}, Details: `{"reason":"x\u202e \\u202e"}`})
	if row.Det != "{\n  \"reason\": \"x\\u202e \\\\u202e\"\n}" {
		t.Errorf("details = %s", row.Det)
	}
}

// TestScriptLabelsAreShown: the choice of a provider's script shows what
// can't be seen in a file's name, and sends the name itself.
func TestScriptLabelsAreShown(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	const script = "aw\u200bs.sh"
	var b strings.Builder
	if err := s.u.pages.render(&b, "admin-provider", pageData{Page: providerView{Script: script, Scripts: scriptOptions([]string{script}, script)}}); err != nil {
		t.Fatal(err)
	}
	if want := `<option value="` + script + `" selected>aw\u200bs.sh</option>`; !strings.Contains(b.String(), want) {
		t.Errorf("no %+q", want)
	}
}

// TestNamesWithSpaces: groups and permission sets whose names differ in
// spaces alone don't look the same, and the fields to change them have the
// names themselves.
func TestNamesWithSpaces(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	const name, seen = "ops   team", `ops \u0020\u0020team`
	for _, kind := range []string{"groups", "permission-sets"} {
		list := "/admin/" + kind
		var page string
		for _, n := range []string{"ops team", name} {
			w := admin.send(http.MethodPost, list, url.Values{"name": {n}})
			if w.Code != http.StatusSeeOther {
				t.Fatalf("making the %s %q = %d", kind, n, w.Code)
			}
			page, _, _ = strings.Cut(w.Header().Get("Location"), "?")
		}
		expectPage(t, admin.send(http.MethodGet, list, nil), http.StatusOK, ">ops team</a>", ">"+seen+"</a>")
		w := admin.send(http.MethodGet, page, nil)
		expectPage(t, w, http.StatusOK, "<title>"+seen, "<h1>"+seen+"</h1>", " "+seen, `value="`+name+`"`)
		if kind == "permission-sets" {
			expectPage(t, w, http.StatusOK, ">"+seen+"</option>")
			if w := admin.send(http.MethodPost, page, url.Values{"name": {name}, "grantable": {name}}); w.Code != http.StatusSeeOther {
				t.Fatalf("a set that grants itself = %d", w.Code)
			}
			expectPage(t, admin.send(http.MethodGet, list, nil), http.StatusOK, "Grantable sets:</span> "+seen)
		}
		lacks(t, w, ">"+name+"<")
	}
}

// TestAssignedSetsAndKeys: permission sets assigned to a user, and a key in
// the account's list, show the same names as elsewhere.
func TestAssignedSetsAndKeys(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	user := adminUsersPage + "/" + s.user("admin").ID
	for _, name := range []string{"ops team", "ops   team"} {
		w := admin.send(http.MethodPost, adminSetsPage, url.Values{"name": {name}})
		set, _, _ := strings.Cut(strings.TrimPrefix(w.Header().Get("Location"), adminSetsPage+"/"), "?")
		if w := admin.send(http.MethodPost, user+"/permission-sets", url.Values{"set_id": {set}}); w.Code != http.StatusSeeOther {
			t.Fatalf("assigning %q = %d", name, w.Code)
		}
	}
	w := admin.send(http.MethodGet, user, nil)
	expectPage(t, w, http.StatusOK, ">ops team</a>", `aria-label="Unassign ops team"`, `>ops \u0020\u0020team</a>`, `aria-label="Unassign ops \u0020\u0020team"`)
	lacks(t, w, "ops   team")

	key, _ := publicKey(t, "ada@laptop")
	if w := admin.send(http.MethodPost, keysPage, url.Values{"public_key": {key}, "name": {"lap\u200btop   1"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("adding a key = %d", w.Code)
	}
	expectPage(t, admin.send(http.MethodGet, keysPage, nil), http.StatusOK, `data-label="Name">lap\u200btop \u0020\u00201</td>`, `Delete the key lap\u200btop \u0020\u00201?`)
}
