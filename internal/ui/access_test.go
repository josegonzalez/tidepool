package ui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// mayAsk may ask for the logins on hosts with env=prod, and break the glass
// for them.
func mayAsk(logins ...string) permissions.Permissions {
	return permissions.Permissions{RequestAccess: onProd(logins...).HostLogins, BreakGlass: true}
}

var asAdmin = []string{"X-Test-User", "ada"}

// askFor sends the form that asks for access, or breaks the glass, as bob.
func (s *vmSite) askFor(path string, f url.Values) *httptest.ResponseRecorder {
	s.t.Helper()
	if f.Get("form_id") == "" {
		f.Set("form_id", formID(s.t, s.send(http.MethodGet, path, nil)))
	}
	return s.send(http.MethodPost, path, f)
}

// goesTo checks a redirect and returns where it goes, without the query.
func goesTo(t *testing.T, w *httptest.ResponseRecorder, prefix string) string {
	t.Helper()
	to := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(to, prefix) {
		t.Fatalf("%d to %q, want %q: %s", w.Code, to, prefix, w.Body)
	}
	path, _, _ := strings.Cut(to, "?")
	return path
}

func one(host, login string) url.Values {
	return url.Values{"target": {"host"}, "host": {host}, "login": {login}, "duration": {"1h"}, "reason": {"INC-1"}}
}

// TestAccessRequests follows requests for one host and for labels from the
// form to the decision and the end of the access.
func TestAccessRequests(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	db := s.host("{}", false)
	s.setPerms(permissions.Permissions{}, nil)
	w := s.send(http.MethodGet, "/access", nil)
	expectPage(t, w, http.StatusOK, "Nothing yet", "To decide")
	lacks(t, w, `id="request-access"`, `id="break-glass"`, "Break-glass reviews", "Running for others")
	expectPage(t, s.send(http.MethodGet, "/access/request", nil), http.StatusOK, "Nothing to ask for")
	expectPage(t, s.send(http.MethodGet, "/access?tab=decide", nil), http.StatusOK, "Nobody waits for you")
	// A tab that isn't theirs is their own access.
	expectPage(t, s.send(http.MethodGet, "/access?tab=reviews", nil), http.StatusOK, "Nothing yet")

	s.setPerms(mayAsk("deploy", "root", permissions.Self), nil)
	w = s.send(http.MethodGet, "/access", nil)
	expectPage(t, w, http.StatusOK, `id="request-access"`)
	lacks(t, w, `id="break-glass"`)
	w = s.send(http.MethodGet, "/access/request?host="+db, nil)
	expectPage(t, w, http.StatusOK, `<option value="`+db+`" selected>db-1</option>`, `value="deploy">`, "At most", "Needs 1 approval, from admins")
	lacks(t, w, "Break glass", `name="other_login"`)
	// A host they can't ask for isn't replaced by another.
	expectPage(t, s.send(http.MethodGet, "/access/request?host=nope", nil), http.StatusOK, "Pick a host</option>")

	// What is missing or wrong is said, and what was typed stays.
	for want, change := range map[string][2]string{
		"pick the account": {"login", ""}, "host: pick one": {"host", ""}, "a time such as": {"duration", "soon"},
		"You can&#39;t ask for that login there": {"login", "postgres"}, "reason": {"reason", ""},
	} {
		f := one(db, "deploy")
		f.Set(change[0], change[1])
		w := s.askFor("/access/request", f)
		if w.Code < 400 {
			t.Errorf("%s: %d", want, w.Code)
		}
		has(t, w.Body.String(), want, `role="alert"`)
	}
	f := one(db, "deploy")
	f.Set("refresh", "1")
	expectPage(t, s.askFor("/access/request", f), http.StatusOK, `value="deploy" checked`, `value="INC-1"`)

	// A reason is untrusted.
	f = one(db, "deploy")
	f.Set("reason", "ok <b>hurry</b> approved")
	w = s.askFor("/access/request", f)
	page := goesTo(t, w, "/access/requests/")
	if w := s.send(http.MethodPost, "/access/request", f); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "already sent") {
		t.Errorf("sent twice: %d", w.Code)
	}
	w = s.send(http.MethodGet, page+"?done=sent", nil)
	expectPage(t, w, http.StatusOK, "Your request for access to 1 host", "The request is sent.", "ok &lt;b&gt;hurry&lt;/b&gt; approved<", "0 of 1", "Cancel the request")
	lacks(t, w, "/approve")
	expectPage(t, s.send(http.MethodGet, "/access", nil), http.StatusOK, "deploy on db-1", ">pending<", "0 of 1 approval, expires in", ">Cancel<")
	// They don't decide on it themselves.
	if w := s.send(http.MethodPost, page+"/approve", url.Values{"host_id": {db}}); w.Code != http.StatusForbidden {
		t.Errorf("own approval = %d", w.Code)
	}

	// The admin's tab opens on what waits for them.
	w = s.send(http.MethodGet, "/access", nil, asAdmin...)
	expectPage(t, w, http.StatusOK, "bob asks for access to 1 host", "Approve for db-1</button>", `name="host_id" value="`+db+`"`, "Deny this request?", "env=prod",
		`aria-current="page">To decide <span class="chip chip-warn">1</span>`)
	// An approval is only for hosts the page showed.
	w = s.send(http.MethodPost, page+"/approve", url.Values{}, asAdmin...)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "nothing was approved") {
		t.Errorf("no host shown: %d", w.Code)
	}
	goesTo(t, s.send(http.MethodPost, page+"/approve", url.Values{"host_id": {db}}, asAdmin...), page)
	expectPage(t, s.send(http.MethodGet, page+"?done=approved", nil, asAdmin...), http.StatusOK, "The request is approved.", "ada approved it")
	if w := s.send(http.MethodPost, page+"/deny", url.Values{"reason": {"no"}}, asAdmin...); w.Code != http.StatusConflict {
		t.Errorf("deny after approval = %d", w.Code)
	}

	// It runs, for them and the admin, who can both end it.
	w = s.send(http.MethodGet, "/access", nil)
	expectPage(t, w, http.StatusOK, ">active<", "End it", `data-confirm="End deploy on db-1? Its connections close."><input type="hidden" name="tab" value="mine">`)
	w = s.send(http.MethodGet, "/access?tab=running", nil, asAdmin...)
	expectPage(t, w, http.StatusOK, "<strong>bob</strong>", "deploy on db-1", "approved request")
	var grant string
	if err := s.Store.DB().QueryRow(`SELECT id FROM access_grants`).Scan(&grant); err != nil {
		t.Fatal(err)
	}
	if to := s.send(http.MethodPost, "/access/grants/"+grant+"/end", url.Values{}, asAdmin...).Header().Get("Location"); to != "/access?tab=running&done=ended&id="+grant {
		t.Errorf("ended to %q", to)
	}
	w = s.send(http.MethodPost, "/access/grants/"+grant+"/end", url.Values{"tab": {"running"}}, asAdmin...)
	expectPage(t, w, http.StatusConflict, "already ended", `aria-current="page">Running for others`)
	w = s.send(http.MethodPost, "/access/grants/"+grant+"/end", url.Values{"tab": {"mine"}}, asAdmin...)
	expectPage(t, w, http.StatusConflict, "already ended", `aria-current="page">My access`)
	// Only whoever ended it reads so.
	expectPage(t, s.send(http.MethodGet, "/access?done=ended&id="+grant, nil, asAdmin...), http.StatusOK, "The access is ended")
	for _, q := range []string{"ended&id=" + grant, "cancelled&id=" + strings.TrimPrefix(page, "/access/requests/"), "cancelled&id=x", "glass&id=" + grant, "approved"} {
		lacks(t, s.send(http.MethodGet, "/access?done="+q, nil), `role="status"`)
	}
	lacks(t, s.send(http.MethodGet, page+"?done=denied", nil), `role="status"`)
	expectPage(t, s.send(http.MethodPost, "/access/grants/nope/end", url.Values{}), http.StatusNotFound, "Nothing here")
	expectPage(t, s.send(http.MethodGet, "/access?tab=running", nil, asAdmin...), http.StatusOK, "No grant runs.")
	expectPage(t, s.send(http.MethodGet, "/access", nil), http.StatusOK, ">ended<", "approved by ada")

	// For labels, the hosts are shown first, and only those are asked for.
	web := s.more("web-1", map[string]string{"env": "prod", "role": "web"})
	s.more("dev-1", map[string]string{"env": "dev"})
	f = one("", "root")
	f.Set("target", "labels")
	expectPage(t, s.askFor("/access/request", f), http.StatusBadRequest, "name at least one")
	f.Set("labels", "nonsense")
	expectPage(t, s.askFor("/access/request", f), http.StatusBadRequest, "must be written key=value")
	f.Set("labels", "env=prod")
	w = s.askFor("/access/request", f)
	expectPage(t, w, http.StatusOK, "Send request for db-1 and web-1", `name="host_id" value="`+web+`"`, "1 approval<")
	late := s.more("late-1", map[string]string{"env": "prod"})
	f["host_id"], f["shown_for"] = []string{db, web}, []string{"|env=prod|root|0"}
	// Another login shows them again.
	f.Set("login", "deploy")
	expectPage(t, s.askFor("/access/request", f), http.StatusOK, "Send request for", late)
	f.Set("login", "root")
	// So does one host picked instead, as the button names the others.
	f.Set("target", "host")
	f.Set("host", web)
	expectPage(t, s.askFor("/access/request", f), http.StatusOK, "Send request for web-1</button>", `name="shown_for" value="`+web+`||root|0"`)
	f.Set("target", "labels")
	page = goesTo(t, s.askFor("/access/request", f), "/access/requests/")
	w = s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "access to 2 hosts", "<code>env=prod</code>")
	lacks(t, w, "late-1")

	// Denied with a reason, which it needs, quoted for the requester.
	expectPage(t, s.send(http.MethodPost, page+"/deny", url.Values{}, asAdmin...), http.StatusBadRequest, "reason")
	goesTo(t, s.send(http.MethodPost, page+"/deny", url.Values{"reason": {"use <i>the</i> runbook"}}, asAdmin...), page)
	expectPage(t, s.send(http.MethodGet, "/access", nil), http.StatusOK, ">denied<", "by ada", "use &lt;i&gt;the&lt;/i&gt; runbook")
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, "ada denied it")

	// Cancelled.
	page = goesTo(t, s.askFor("/access/request", one(db, "root")), "/access/requests/")
	w = s.send(http.MethodPost, page+"/cancel", url.Values{})
	goesTo(t, w, "/access")
	expectPage(t, s.send(http.MethodGet, w.Header().Get("Location"), nil), http.StatusOK, "The request is cancelled.")
	expectPage(t, s.send(http.MethodPost, page+"/cancel", url.Values{}), http.StatusConflict, "decided, cancelled or expired meanwhile")
	expectPage(t, s.send(http.MethodGet, "/access/requests/nope", nil), http.StatusNotFound, "Nothing here")
}

// TestAccessApprovals checks a request that needs several approvals, for
// more hosts than the list shows, by whoever may approve for some.
func TestAccessApprovals(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	s.host(`{"approvals_required": 2, "approvers": ["admins", "label_approvers"]}`, false)
	for i := range decideHostsShown {
		s.more(fmt.Sprintf("web-%02d", i), map[string]string{"env": "prod"})
	}
	s.setPerms(mayAsk("deploy"), nil)
	f := one("", "deploy")
	f.Set("target", "labels")
	f.Set("labels", "env=prod")
	w := s.askFor("/access/request", f)
	expectPage(t, w, http.StatusOK, "Send request for db-1, web-00, web-01 and 8 more", "2 approvals")
	hs, err := s.u.hosts.Hosts(s.Ctx, hosts.Caller{UserID: vmstest.Ada, Admin: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		f.Add("host_id", h.ID)
	}
	f.Set("shown_for", "|env=prod|deploy|0")
	page := goesTo(t, s.askFor("/access/request", f), "/access/requests/")
	w = s.send(http.MethodGet, "/access", nil, asAdmin...)
	expectPage(t, w, http.StatusOK, "access to 11 hosts", "See its hosts and reason to decide")
	lacks(t, w, "/approve")
	goesTo(t, s.send(http.MethodPost, page+"/approve", f, asAdmin...), page)
	w = s.send(http.MethodGet, page+"?done=approval", nil, asAdmin...)
	expectPage(t, w, http.StatusOK, "The request needs more approvals.", "1 of 2", "Approve again for", ">pending<")
	w = s.send(http.MethodGet, "/access", nil, asAdmin...)
	expectPage(t, w, http.StatusOK, "Nothing yet")
	expectPage(t, s.send(http.MethodGet, "/access?tab=decide", nil, asAdmin...), http.StatusOK, "you approved it")
}

// TestBreakGlass follows breaking the glass from the form over the question
// to the review.
func TestBreakGlass(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	db := s.host(`{"breakglass": true}`, false)
	s.setPerms(permissions.Permissions{RequestAccess: onProd("root").HostLogins}, nil)
	w := s.send(http.MethodGet, "/access/break-glass", nil)
	expectPage(t, w, http.StatusOK, "No host allows it")
	s.setPerms(mayAsk("root"), nil)
	expectPage(t, s.send(http.MethodGet, "/access", nil), http.StatusOK, `id="break-glass"`)
	expectPage(t, s.send(http.MethodGet, "/access/request", nil), http.StatusOK, "Can't wait for an approval?")
	expectPage(t, s.send(http.MethodGet, "/hosts/"+db, nil), http.StatusOK, `href="/access/break-glass?host=`+db)

	const path = "/access/break-glass"
	bad := one(db, "postgres")
	expectPage(t, s.askFor(path, bad), http.StatusForbidden, "You can&#39;t break the glass", "Nobody was alerted.")
	f := one(db, "root")
	f.Set("reason", "INC-9 <script>x</script>")
	// It always asks again, also with hosts that the page didn't show.
	f.Set("host_id", db)
	w = s.askFor(path, f)
	expectPage(t, w, http.StatusOK, "Break the glass?", "Break glass on db-1</button>", "INC-9 &lt;script&gt;", "<strong>root</strong> for 1h, now, on:", "Admins see it")
	uses, err := s.u.hosts.BreakGlassUses(s.Ctx, hosts.Caller{UserID: vmstest.Bob, Perms: mayAsk("root")})
	if err != nil || len(uses) != 0 {
		t.Fatalf("broken without the question: %v %v", uses, err)
	}
	f.Set("shown_for", db+"||root|0")
	w = s.askFor(path, f)
	goesTo(t, w, "/access")
	done := w.Header().Get("Location")
	// Not sent again by reloading.
	if w := s.send(http.MethodPost, path, f); w.Code != http.StatusConflict {
		t.Errorf("sent twice: %d", w.Code)
	}
	expectPage(t, s.send(http.MethodGet, done, nil), http.StatusOK, "You broke the glass.", ">active<", "break-glass</span>", "reviews it once it is over")

	// The admin sees it running, on the tabs and in needs attention, and
	// can't review it yet.
	w = s.send(http.MethodGet, "/access?tab=running", nil, asAdmin...)
	expectPage(t, w, http.StatusOK, `<span class="chip chip-danger">break-glass</span>`)
	w = s.send(http.MethodGet, "/access?tab=reviews", nil, asAdmin...)
	expectPage(t, w, http.StatusOK, "root on db-1", "runs for another", "INC-9 &lt;script&gt;")
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, asAdmin...), http.StatusOK, "data-glass-reviews", "root on db-1")
	var grant string
	if err := s.Store.DB().QueryRow(`SELECT id FROM access_grants`).Scan(&grant); err != nil {
		t.Fatal(err)
	}
	page := "/access/reviews/" + grant
	w = s.send(http.MethodGet, page, nil, asAdmin...)
	expectPage(t, w, http.StatusOK, "bob broke the glass", "It can be reviewed once it is over.", "End it now", "No session was made with it.")
	lacks(t, w, "review-notes")
	if w := s.send(http.MethodPost, page, url.Values{"outcome": {"justified"}}, asAdmin...); w.Code != http.StatusConflict {
		t.Errorf("reviewed while it runs: %d", w.Code)
	}
	// Reviews are for admins.
	if w := s.send(http.MethodGet, page, nil); w.Code != http.StatusForbidden {
		t.Errorf("review for bob = %d", w.Code)
	}
	if w := s.send(http.MethodPost, page, url.Values{"outcome": {"justified"}}); w.Code != http.StatusForbidden {
		t.Errorf("reviewed by bob = %d", w.Code)
	}
	if to := s.send(http.MethodPost, "/access/grants/"+grant+"/end", url.Values{}).Header().Get("Location"); to != "/access?tab=mine&done=ended&id="+grant {
		t.Errorf("ended to %q", to)
	}
	expectPage(t, s.send(http.MethodGet, "/access", nil), http.StatusOK, "an admin has to review it")

	// Its sessions, with how many of each kind aren't on the page.
	at := s.Clock.Now()
	for i := range 130 {
		transfer := ""
		if i >= 40 {
			transfer = "sftp"
		}
		s.exec(`INSERT INTO sessions (id, seq, path, user_id, target_kind, target_id, grant_id, kind, login, command, transfer, started_at, ended_at)
			VALUES (?1, 1000 + ?2, 'gateway', ?3, 'host', ?4, ?5, 'exec', 'root', ?6, nullif(?7, ''), ?8, ?9)`, fmt.Sprintf("s%03d", i), i, vmstest.Bob, db, grant, "ls <x>", transfer, at, at.Add(time.Minute))
	}
	w = s.send(http.MethodGet, page, nil, asAdmin...)
	expectPage(t, w, http.StatusOK, "to review", "ended early", "(130)", "Not shown here: 30 file transfers.", "ls &lt;x&gt;", "Next sessions", "doesn't show all")
	lacks(t, w, "data-may-miss")
	_, rest, _ := strings.Cut(w.Body.String(), page+"?after=")
	after, _, _ := strings.Cut(rest, `"`)
	s.exec(`UPDATE sessions SET ended_at = NULL WHERE id = 's000'`)
	expectPage(t, s.send(http.MethodGet, page, nil, asAdmin...), http.StatusOK, "1 of its sessions still runs.", "While its sessions run, one can be missing")
	s.exec(`UPDATE sessions SET ended_at = ? WHERE id = 's000'`, at.Add(time.Minute))
	w = s.send(http.MethodGet, page+"?after="+after, nil, asAdmin...)
	expectPage(t, w, http.StatusOK, "First sessions", "doesn't show all of its sessions", "file transfer (sftp)", "to the host")
	lacks(t, w, "Next sessions")
	if n := strings.Count(w.Body.String(), "<li data-session"); n != 30 {
		t.Errorf("%d sessions on the next page", n)
	}
	if w := s.send(http.MethodGet, page+"?after=bogus", nil, asAdmin...); w.Code != http.StatusBadRequest {
		t.Errorf("bogus cursor = %d", w.Code)
	}

	w = s.send(http.MethodPost, page, url.Values{"outcome": {"not_justified"}}, asAdmin...)
	expectPage(t, w, http.StatusBadRequest, "notes")
	goesTo(t, s.send(http.MethodPost, page, url.Values{"outcome": {"not_justified"}, "notes": {"ask <me> first\r\n\r\n\r\nthen\u200b go"}}, asAdmin...), page)
	expectPage(t, s.send(http.MethodGet, page+"?done=reviewed", nil, asAdmin...), http.StatusOK, "ada found it not justified", "ask &lt;me&gt; first\n\n\nthen\\u200b go</blockquote>", "The review is completed.")
	// Another admin's notes don't pass for those saved, and it says that
	// sessions still run.
	s.exec(`UPDATE sessions SET ended_at = NULL WHERE id = 's000'`)
	w = s.send(http.MethodPost, page, url.Values{"outcome": {"justified"}, "notes": {"it was fine"}}, asAdmin...)
	expectPage(t, w, http.StatusConflict, "completed already", "data-notes>ask &lt;me&gt; first", "Your notes, not saved:", "data-unsaved>it was fine<", "1 of its sessions still runs.")
	lacks(t, w, `role="status"`)
	expectPage(t, s.send(http.MethodGet, "/access?tab=reviews", nil, asAdmin...), http.StatusOK, "No open reviews")
	expectPage(t, s.send(http.MethodGet, "/access?tab=reviews&completed=1", nil, asAdmin...), http.StatusOK, "Completed reviews", "not justified")
	expectPage(t, s.send(http.MethodGet, "/access", nil), http.StatusOK, "found not justified")
	hasNot(t, s.asAda("/admin/needs-attention"), "data-glass-reviews")
	expectPage(t, s.send(http.MethodGet, "/access/reviews/nope", nil, asAdmin...), http.StatusNotFound, "Nothing here")
}

// TestAccessFails checks what the pages say when the hosts can't be read,
// and that forms that can't be read do nothing.
func TestAccessFails(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	db := s.host(`{"breakglass": true}`, false)
	s.setPerms(mayAsk("root"), nil)
	page := goesTo(t, s.askFor("/access/request", one(db, "root")), "/access/requests/")
	big := url.Values{"reason": {strings.Repeat("x", maxFormBody+1)}, "host_id": {db}}
	for _, p := range []string{page + "/approve", "/access/grants/x/end", "/access/request"} {
		if w := s.send(http.MethodPost, p, big, asAdmin...); w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s with a big form = %d", p, w.Code)
		}
	}
	// A form without its id is stale.
	f := one(db, "root")
	if w := s.send(http.MethodPost, "/access/request", f); w.Code != http.StatusSeeOther && w.Code < 400 {
		t.Errorf("without an id = %d", w.Code)
	}
	s.setPerms(permissions.Permissions{}, errors.New("db down"))
	for _, get := range []string{"/access", "/access/request", "/access/break-glass", page, "/access/reviews/x"} {
		if w := s.send(http.MethodGet, get, nil); w.Code != http.StatusInternalServerError {
			t.Errorf("%s = %d", get, w.Code)
		}
	}
	for _, post := range []string{"/access/request", page + "/cancel", "/access/grants/x/end", "/access/reviews/x"} {
		if w := s.send(http.MethodPost, post, url.Values{}); w.Code != http.StatusInternalServerError {
			t.Errorf("post %s = %d", post, w.Code)
		}
	}
	s.setPerms(mayAsk("root"), nil)
	for _, table := range []string{"access_approval_hosts", "access_grants", "access_requests"} {
		s.exec(`ALTER TABLE ` + table + ` RENAME TO gone_` + table)
		for _, who := range [][]string{nil, asAdmin} {
			if w := s.send(http.MethodGet, "/access", nil, who...); w.Code != http.StatusInternalServerError {
				t.Errorf("without %s = %d", table, w.Code)
			}
		}
	}
}

// TestAccessBusy checks that a user finds their own access, however many
// asked since, and that the page says what it leaves out.
func TestAccessBusy(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	db := s.host(`{"breakglass": true, "standing_access": false}`, false)
	web := s.more("web-1", map[string]string{"env": "prod"})
	s.setPerms(mayAsk("root"), nil)
	f := one("", "root")
	f.Set("target", "labels")
	f.Set("labels", "env=prod")
	f.Set("shown_for", "|env=prod|root|0")
	f["host_id"] = []string{db, web}
	// web-1 drops out between the question and the answer.
	s.exec(`DELETE FROM host_labels WHERE host_id = ?`, web)
	s.setPerms(permissions.Permissions{RequestAccess: append(onProd("root").HostLogins, permissions.HostLogin{Logins: []string{"other"}}), BreakGlass: true}, nil)
	w := s.askFor("/access/break-glass", f)
	goesTo(t, w, "/access")
	to := w.Header().Get("Location")
	expectPage(t, s.send(http.MethodGet, to, nil), http.StatusOK, "You broke the glass.", "It isn&#39;t for web-1, where you can&#39;t have it any more.", "root on db-1")

	many := func(user, state string, n int) {
		s.exec(`WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < ?)
			INSERT INTO access_requests (id, user_id, login, reason, duration_seconds, state, created_at, expires_at)
			SELECT ? || n, ?, 'root', 'x', 3600, ?, ?, ? FROM c`, n, user+state, user, state, s.Clock.Now().Add(time.Minute), s.Clock.Now().Add(time.Hour))
		s.exec(`INSERT OR IGNORE INTO access_request_hosts (request_id, host_id) SELECT id, ? FROM access_requests`, db)
	}
	many(vmstest.Bob, "pending", hosts.MaxRequests+90)
	w = s.send(http.MethodGet, "/access?tab=decide", nil, asAdmin...)
	expectPage(t, w, http.StatusOK, `To decide <span class="chip chip-warn">290</span>`, "90 more aren't shown")

	// Neither do their own newer ones hide what runs: an approved request,
	// and a use of break-glass, too old for the lists.
	s.exec(`UPDATE access_requests SET state = 'denied'`)
	s.exec(`INSERT INTO access_requests (id, user_id, login, reason, duration_seconds, state, created_at, expires_at, grant_id) SELECT 'old', user_id, login, 'x', 3600, 'approved', ?1, ?1, id FROM access_grants`,
		s.Clock.Now().Add(-time.Hour))
	s.exec(`UPDATE access_grants SET source = 'jit', request_id = 'old'`)
	s.exec(`DELETE FROM breakglass_reviews`)
	w = s.send(http.MethodGet, "/access", nil)
	expectPage(t, w, http.StatusOK, `<a href="/access/requests/old">root on db-1</a>`, ">active<", "End it", "Only the newest requests")
	lacks(t, s.send(http.MethodGet, to, nil), `role="status"`)
}

func TestAccessWords(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	for want, got := range map[string]string{
		"no host":                           namesText(nil, 0),
		"1 host you can't see":              namesText(nil, 1),
		"2 hosts you can't see":             namesText(nil, 2),
		"a":                                 namesText([]string{"a"}, 0),
		"a and 2 more":                      namesText([]string{"a"}, 2),
		"a, b, c and 3 more":                namesText([]string{"a", "b", "c", "d"}, 2),
		"root":                              loginWords("root", false, true),
		"your own account with sudo":        loginWords(permissions.Self, true, true),
		"your own account":                  loginWords(permissions.Self, false, true),
		"their own account with sudo":       loginWords(permissions.Self, true, false),
		"their own account":                 loginWords(permissions.Self, false, false),
		"admins":                            approverText([]string{"admins"}),
		"":                                  notShownText(hosts.SessionCounts{}),
		"1 shell or command, 1 forward":     notShownText(hosts.SessionCounts{Sessions: 1, Forwards: 1}),
		"2 shells and commands, 3 forwards": notShownText(hosts.SessionCounts{Sessions: 2, Forwards: 3}),
		"whoever may approve for the host's labels":           approverText([]string{"label_approvers"}),
		"admins or whoever may approve for the host's labels": approverText([]string{"label_approvers", "admins"}),
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	rows := reviewSessionRows([]hosts.ReviewSession{
		{ID: "1", Kind: "ssh", StartedAt: now, CommandBytes: 9000, RecordingID: "r"},
		{ID: "2", Kind: "odd", StartedAt: now, EnvVars: 1, CommandBytes: 9000},
	}, nil, now)
	if rows[0].Cut != "cut, 9000 bytes in all; the recording has it whole" || rows[0].Took != "still runs" || !rows[0].Recorded ||
		rows[1].Kind != "odd" || rows[1].Vars != "came with 1 environment variable, which aren't recorded" {
		t.Errorf("rows %+v", rows)
	}
	v := viewRequest(hosts.Request{ID: "r", UserID: "a", State: hosts.RequestPending, CanDecide: true, ExpiresAt: now, CreatedAt: now,
		Hosts:     []hosts.RequestHost{{Host: hosts.Host{ID: "1", Name: "x"}, Lapsed: "gone", CanDecide: true}, {Host: hosts.Host{ID: "2", Name: "y"}}},
		Decisions: []hosts.Decision{{Decision: hosts.DecisionApprove}}}, hosts.Caller{UserID: "b"}, now)
	if len(v.On) != 0 || v.Hosts[0].Lapsed != "gone" || !v.Hosts[1].NotYours || v.User != "a deleted user" || !strings.Contains(v.Decisions[0].Did, "no longer counts") {
		t.Errorf("request %+v", v)
	}
	for _, e := range []error{&hosts.TooOftenError{What: "asked for access", Most: 30, Wait: time.Minute}, hosts.ErrOwnReview, hosts.ErrReviewDone, hosts.ErrHaveAccess} {
		if status, msg := accessError(fmt.Errorf("x: %w", e)); status < 400 || msg == "" {
			t.Errorf("%v: %d %q", e, status, msg)
		}
	}
}

// TestAccessRules checks who the pages are for.
func TestAccessRules(t *testing.T) {
	t.Parallel()
	for route, r := range auth.DefaultRules {
		method, path, _ := strings.Cut(route, " ")
		if !strings.HasPrefix(path, "/access") {
			continue
		}
		if r.Session != (method == http.MethodPost) || r.Admin != strings.HasPrefix(path, "/access/reviews") {
			t.Errorf("%s has the rule %+v", route, r)
		}
	}
	// A token limited to servers sees none of it.
	s := newVMSite(t)
	r := httptest.NewRequest(http.MethodGet, "/access", nil)
	p := &auth.Principal{User: auth.User{ID: vmstest.Bob}, Method: auth.MethodToken, Servers: []string{"a"}}
	r = r.WithContext(auth.WithPrincipal(context.Background(), p))
	if notice, err := s.u.accessNotice(httptest.NewRequest(http.MethodGet, "/access?done=ended&id=x", nil).WithContext(r.Context()), hosts.Caller{UserID: vmstest.Bob}); notice != "" || err != nil {
		t.Errorf("limited: %q, %v", notice, err)
	}
	d, err := s.u.loadAccess(r, hosts.Caller{UserID: vmstest.Bob})
	if err != nil || len(d.Tabs) != 1 || d.CanAsk {
		t.Errorf("limited: %+v, %v", d, err)
	}
	if !slices.Contains(sheetOrder, "pages/access.css") {
		t.Error("access.css has no place")
	}
}
