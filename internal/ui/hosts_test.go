package ui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func (s *vmSite) exec(q string, args ...any) {
	s.t.Helper()
	if _, err := s.Store.DB().Exec(q, args...); err != nil {
		s.t.Fatal(err)
	}
}

// more registers another host on the profile of the first.
func (s *vmSite) more(name string, labels map[string]string) string {
	s.t.Helper()
	ps, err := s.u.hosts.Profiles(s.Ctx)
	if err != nil || len(ps) == 0 {
		s.t.Fatal(ps, err)
	}
	h, err := s.u.hosts.Register(s.Ctx, hosts.Caller{UserID: vmstest.Ada, Admin: true}, hosts.NewHost{Name: name, Address: "192.0.2.11",
		Profile: ps[0].ID, Labels: labels})
	if err != nil {
		s.t.Fatal(err)
	}
	return h.ID
}

// asAda gets the page as an admin.
func (s *vmSite) asAda(target string) string {
	s.t.Helper()
	w := s.send(http.MethodGet, target, nil, "X-Test-User", "ada")
	expectPage(s.t, w, http.StatusOK)
	return w.Body.String()
}

func has(t *testing.T, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}

func hasNot(t *testing.T, body string, unwanted ...string) {
	t.Helper()
	for _, u := range unwanted {
		if strings.Contains(body, u) {
			t.Errorf("the page has %q", u)
		}
	}
}

func TestHostsList(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	has(t, s.asAda("/hosts"), "No hosts", "Register host", "Enroll host")
	w := s.send(http.MethodGet, "/hosts", nil)
	expectPage(t, w, http.StatusOK, "No permission set gives you a host yet.")
	lacks(t, w, "Register host", "Enroll host")

	db := s.host("{}", false)
	web := s.more("web-1", map[string]string{"env": "dev", "role": "web", "team": "a", "zone": "z"})
	s.exec(`INSERT INTO host_labels (host_id, key, value, source) VALUES (?, 'agent.os', 'linux', 'agent')`, db)

	// An admin sees them all, with every account of them.
	body := s.asAda("/hosts")
	has(t, body, "2 hosts", `<a class="host-name" href="/hosts/`+db+`">db-1</a>`, `<a class="host-name" href="/hosts/`+web+`">web-1</a>`,
		`href="/hosts/`+db+`/terminal"`, "any login", `<summary class="chip">+1<span`, `<span class="host-labels"><a class="chip host-label" href="/hosts?label=zone%3Dz"`,
		`class="chip host-label host-label-reported" href="/hosts?label=agent.os%3Dlinux"`, `class="chip host-label" href="/hosts?label=env%3Dprod"`)
	hasNot(t, body, "data-attention", "192.0.2.10")

	// The filters combine.
	for q, want := range map[string][2]string{
		"q=WEB":                             {"web-1", "db-1"},
		"q=env%3Dprod+db":                   {"db-1", "web-1"},
		"label=env%3Dprod":                  {"db-1", "web-1"},
		"label=role%3Dweb&label=env%3Ddev":  {"web-1", "db-1"},
		"label=env%3Dpro":                   {"No host matches", "db-1"},
		"q=web+prod":                        {"No host matches", "web-1<"},
		"health=ok":                         {"No host matches", "db-1"},
		"health=bogus&q=db":                 {"db-1", "web-1"},
		"health=attention":                  {"Clear the filters", "db-1"},
		"label=env%3Dprod&label=env%3Dprod": {"1 host<", "web-1"},
	} {
		body := s.asAda("/hosts?" + q)
		has(t, body, want[0])
		hasNot(t, body, want[1])
	}
	has(t, s.asAda("/hosts?label=env%3Dprod&health=unknown&q=db&all=1"), `href="/hosts?all=1&amp;health=unknown&amp;q=db" aria-label="Remove env=prod"`,
		`<option value="unknown" selected>`, `value="db"`)
	// A label picked is added to them.
	has(t, s.asAda("/hosts?label=env%3Dprod&health=unknown&q=db"), `href="/hosts?health=unknown&amp;label=env%3Dprod&amp;label=agent.os%3Dlinux&amp;q=db"`,
		`href="/hosts?health=unknown&amp;label=env%3Dprod&amp;q=db" title`)
	w = s.send(http.MethodGet, "/hosts?q=%3Cscript%3Ealert(1)", nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, "&lt;script&gt;alert(1)")
	lacks(t, w, "<script>alert")

	// A user sees only theirs, with their logins, and never a label's
	// host they have none on.
	s.setPerms(onProd("deploy"), nil)
	w = s.send(http.MethodGet, "/hosts", nil)
	expectPage(t, w, http.StatusOK, "db-1", ">deploy</span>", "1 host<")
	lacks(t, w, "web-1", "any login", "Register host", "Enroll host")
	// What they may only ask for has no Connect.
	s.setPerms(permissions.Permissions{RequestAccess: onProd("deploy").HostLogins}, nil)
	w = s.send(http.MethodGet, "/hosts", nil)
	expectPage(t, w, http.StatusOK, `href="/access/request?host=`+db+`">Request<`)
	lacks(t, w, "/terminal")
	// And a host they only approve for says neither.
	s.setPerms(permissions.Permissions{ApproveAccess: []permissions.ApproveAccess{{Labels: permissions.Labels{"env": "prod"}}}}, nil)
	w = s.send(http.MethodGet, "/hosts", nil)
	expectPage(t, w, http.StatusOK, `<span class="muted">-</span>`)
	lacks(t, w, "/terminal", "/access/request")

	// Unhealthy hosts, and those whose key waits.
	s.exec(`UPDATE hosts SET health = 'unreachable', health_error = 'dial tcp: refused', health_changed_at = ? WHERE id = ?`, s.Clock.Now().Add(-41*time.Minute), web)
	_, shown := uiHostKey(t)
	_ = s.keys.Check(s.Ctx, pki.Identity{Kind: pki.KindHost, ID: db}, shown)
	body = s.asAda("/hosts?health=attention")
	has(t, body, "db-1", "web-1", "unreachable", "for 41m", "waits for you", `1 host waits for a decision on its SSH key.`, `<a href="/hosts?health=attention">Show them</a>`)
	hasNot(t, body, "dial tcp", `href="/hosts/`+db+`/terminal"`)
	s.setPerms(onProd("deploy"), nil)
	w = s.send(http.MethodGet, "/hosts", nil)
	expectPage(t, w, http.StatusOK, "waits for an admin")
	lacks(t, w, "data-attention", "/terminal")

	// A token limited to servers reaches none, and an admin's read token
	// acts with the admin's permission sets.
	expectPage(t, s.send(http.MethodGet, "/hosts", nil, "X-Test-Servers", "x"), http.StatusOK, "No permission set")
	w = s.send(http.MethodGet, "/hosts", nil, "X-Test-User", "ada", "X-Test-Scope", auth.ScopeRead)
	lacks(t, w, "web-1", "Register host")

	// What can't be read is said on the page.
	s.setPerms(permissions.Permissions{}, context.DeadlineExceeded)
	expectPage(t, s.send(http.MethodGet, "/hosts?q=x", nil), http.StatusInternalServerError, "can't be read right now", `<a href="/hosts?q=x">Try again</a>`)
	s.exec(`ALTER TABLE host_profile_versions RENAME TO away`)
	expectPage(t, s.send(http.MethodGet, "/hosts", nil, "X-Test-User", "ada"), http.StatusInternalServerError, "Try again")
}

func TestHostsListShowsMore(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	s.host("{}", false)
	for i := range hostsShown + 1 {
		s.more(fmt.Sprintf("web-%02d", i), nil)
	}
	body := s.asAda("/hosts?q=web")
	has(t, body, "21 hosts", "web-19", "Show 1 more", `href="/hosts?all=1&amp;q=web"`)
	hasNot(t, body, "web-20<")
	body = s.asAda("/hosts?all=1&q=web")
	has(t, body, "web-20<")
	hasNot(t, body, "more</a>")
}

func TestHostPage(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	id := s.host(`{"recording": "output"}`, false)
	page := "/hosts/" + id
	body := s.asAda(page)
	has(t, body, "<title>db-1 · Tidepool</title>", "agentless", `<a id="host-connect" class="btn btn-primary" href="`+page+`/terminal">Connect</a>`,
		`href="`+page+`/edit"`, "192.0.2.10:22", "set by its operator", "Its sshd", "tidepool:host:"+id, "ssh -p 2222 LOGIN&#43;db-1@ssh.example.com",
		"any account", "No sessions yet", "env=prod")
	hasNot(t, body, "data-host-asks", "data-host-warning", "data-host-key", "data-host-confirm", "form-error")
	has(t, s.asAda(page+"?done=labels"), "The labels are saved.")
	hasNot(t, s.asAda(page+"?done=%3Cb%3E"), "<b>", `role="status"`)

	// A user's own logins, without what is for admins.
	s.setPerms(onProd("deploy"), nil)
	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, `data-login="deploy"`, "ssh -p 2222 deploy&#43;db-1@ssh.example.com", page+`/terminal?login=deploy`, "standing")
	lacks(t, w, "192.0.2.10", "Its sshd", "/edit", "LOGIN")
	// A host whose name a user picked is named by its id.
	s.exec(`UPDATE hosts SET named_by_admin = 0`)
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, "deploy&#43;"+id+"@ssh.example.com")
	s.exec(`UPDATE hosts SET named_by_admin = 1`)

	// What they may ask for, and why they have no login.
	s.setPerms(permissions.Permissions{RequestAccess: append(onProd("deploy").HostLogins, onProd(permissions.Self).HostLogins...)}, nil)
	w = s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "You have no login on this host right now.", "You can ask for", "Request access</a>", ">deploy</span>")
	lacks(t, w, "/terminal")

	// Unreachable: the reason is the admins', on one line and quoted.
	s.exec(`UPDATE hosts SET health = 'unreachable', health_error = 'dial' || char(10) || ' tcp:' || char(8238) || ' <b>refused', health_changed_at = ?`, s.Clock.Now().Add(-time.Hour))
	has(t, s.asAda(page), "hasn&#39;t been able to reach this host for 1h", "You can still try to connect.", `<q class="as-sent">dial`+"\n"+` tcp:\u202e &lt;b&gt;refused</q>`)
	s.setPerms(onProd("deploy"), nil)
	w = s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "You can still try to connect.")
	lacks(t, w, "refused")
	s.exec(`UPDATE hosts SET health_changed_at = NULL`)
	has(t, s.asAda(page), "can&#39;t reach this host.")

	// A profile with problems lets nobody in.
	s.exec(`UPDATE host_profile_versions SET spec = '{"recording": "nope"}'`)
	w = s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "Its profile has problems", "data-host-refused")
	lacks(t, w, "<dt class=\"muted\">Recording")
	s.exec(`UPDATE host_profile_versions SET spec = '{}'`)

	// Gone hosts are the admins' to see, and offer nothing.
	s.exec(`UPDATE hosts SET state = 'deregistered', deregistered_at = ?`, s.Clock.Now())
	body = s.asAda(page)
	has(t, body, "deregistered on")
	hasNot(t, body, "/terminal", "/edit", "Your access")
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusNotFound, "No such host")
	expectPage(t, s.send(http.MethodGet, "/hosts/none", nil, "X-Test-User", "ada"), http.StatusNotFound, "No such host", `<a href="/hosts">`)
	s.setPerms(permissions.Permissions{}, context.DeadlineExceeded)
	if w := s.send(http.MethodGet, page, nil); w.Code != http.StatusInternalServerError {
		t.Errorf("unreadable permissions = %d", w.Code)
	}
}

// TestHostPageOwnAccount checks the viewer's own account and logins for a
// limited time, and that its command names the host by its id when they
// have a server of the host's name.
func TestHostPageOwnAccount(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	id := s.host(`{"login_mode": "both", "sudo": true}`, true)
	page := "/hosts/" + id
	s.setPerms(onProd(permissions.Self, "deploy"), nil)
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `data-login="bob"`, "your account", " bob&#43;db-1@")
	expectPage(t, s.send(http.MethodGet, "/hosts", nil), http.StatusOK, ">your account</span>")
	s.create("bob", "db-1")
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, " bob&#43;"+id+"@", " deploy&#43;db-1@")
	// So does a login that is mapped to their username, and an admin's
	// command, whose login they fill in.
	s.setPerms(onProd("bob", "deploy"), nil)
	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, " bob&#43;"+id+"@", " deploy&#43;db-1@")
	lacks(t, w, "bob&#43;db-1@")
	has(t, s.asAda(page), " LOGIN&#43;db-1@")
	s.create("ada", "db-1")
	has(t, s.asAda(page), " LOGIN&#43;"+id+"@")

	// A login they were given for two hours says how long is left.
	s.setPerms(permissions.Permissions{RequestAccess: onProd("deploy").HostLogins}, nil)
	bob, _, _ := s.hostCaller(s.Ctx, vmstest.Bob)
	r, err := s.u.hosts.RequestAccess(s.Ctx, bob, hosts.NewRequest{Host: id, Login: "deploy", Duration: 2 * time.Hour, Reason: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.u.hosts.Decide(s.Ctx, hosts.Caller{UserID: vmstest.Ada, Admin: true}, r.ID, "approve", "", []string{id}); err != nil {
		t.Fatal(err)
	}
	s.Clock.Advance(30 * time.Minute)
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `data-login="deploy"`, "chip chip-warn", " left</span>")
	expectPage(t, s.send(http.MethodGet, "/hosts", nil), http.StatusOK, `chip-warn">deploy 1h`)
}

func TestHostPageAgent(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	id := s.host("{}", true)
	page := "/hosts/" + id
	who := pki.Identity{Kind: pki.KindHost, ID: id}
	line, key := uiHostKey(t)
	if err := s.keys.Report(s.Ctx, who, []string{line}); err != nil {
		t.Fatal(err)
	}
	seen := func() url.Values {
		ds, err := s.keys.Decisions(s.Ctx, id)
		if err != nil || len(ds) == 0 {
			t.Fatalf("decisions = %+v, %v", ds, err)
		}
		f := url.Values{"sharing": {ds[0].Sharing}}
		for _, k := range ds[0].Keys {
			f.Add("fingerprint", k.Fingerprint)
		}
		return f
	}
	seenID := func() string {
		ds, err := s.keys.Decisions(s.Ctx, id)
		if err != nil || len(ds) == 0 {
			t.Fatalf("decisions = %+v, %v", ds, err)
		}
		return ds[0].Keys[0].ID
	}
	// What the agent reported is wrong is shown to admins alone.
	s.exec(`UPDATE hosts SET trust_error = 'no <b>line', trust_match_ca = '/etc/ca', sshd_warning = 'two sshds', names_error = 'old sshd', agent_last_seen_at = ?`, s.Clock.Now())
	body := s.asAda(page)
	has(t, body, ">no &lt;b&gt;line</q>", ">/etc/ca</q>", ">two sshds</q>", ">old sshd</q>", "Agent seen", "Other ways in are still open",
		"backups, deploys, Ansible and git over SSH", "still open; ", `name="fingerprint"`)
	hasNot(t, body, "Its sshd</h2>", "data-host-key=")
	s.setPerms(onProd("deploy"), nil)
	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "still open")
	lacks(t, w, "two sshds", "data-host-confirm", "data-host-warning")
	has(t, s.asAda("/hosts"), "1 host waits for its gateway-only confirmation.")

	// Only an admin confirms, and only for the keys the page showed.
	confirm := func(f url.Values, headers ...string) (int, string) {
		w := s.send(http.MethodPost, page+"/confirm-gateway-only", f, headers...)
		return w.Code, w.Body.String()
	}
	if code, body := confirm(seen()); code != http.StatusForbidden || !strings.Contains(body, "You may not do that.") {
		t.Errorf("a user's = %d %s", code, body)
	}
	if code, body := confirm(url.Values{"fingerprint": {"SHA256:x"}}, "X-Test-User", "ada"); code != http.StatusConflict || !strings.Contains(body, "form-error") {
		t.Errorf("other keys' = %d", code)
	}
	expectRedirect(t, s.send(http.MethodPost, page+"/confirm-gateway-only", seen(), "X-Test-User", "ada"), page+"?done=confirmed")
	hasNot(t, s.asAda(page), "data-host-confirm")

	// Confirmed in advance, its keys still wait to be accepted; enrolled
	// again, it waits for a new confirmation.
	s.exec(`UPDATE host_keys SET decided_by = 'agent'`)
	has(t, s.asAda(page), "No admin has accepted its SSH host keys", "Accept the keys")
	// Accepting them isn't a confirmation, should the host have been enrolled
	// again since the page was shown.
	accept := page + "/host-keys/" + seenID() + "/accept"
	has(t, s.asAda(page), `action="`+accept+`"`)
	s.exec(`UPDATE hosts SET enforce_confirmed_at = NULL, gateway_only = 1`)
	expectRedirect(t, s.send(http.MethodPost, accept, seen(), "X-Test-User", "ada"), page+"?done=accepted")
	has(t, s.asAda(page), "without a confirmation")

	// Another key it presents is decided here.
	_, other := uiHostKey(t)
	_ = s.keys.Check(s.Ctx, who, other)
	body = s.asAda(page)
	has(t, body, "SSH host key changed", `action="`+page+`/host-keys/`+s.hostKeyID(id, "changed")+`/accept"`, "until you decide on the key")
	w = s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "Nobody can connect: its SSH host key waits for an admin.", "until an admin decides")
	lacks(t, w, "SHA256:", "/terminal")
	path := page + "/host-keys/" + s.hostKeyID(id, "changed")
	if w := s.send(http.MethodPost, path+"/accept", url.Values{}); w.Code != http.StatusForbidden {
		t.Errorf("a user's accept = %d", w.Code)
	}
	expectPage(t, s.send(http.MethodPost, path+"/accept", url.Values{"fingerprint": {"SHA256:x"}}, "X-Test-User", "ada"), http.StatusConflict, "form-error", "SSH host key changed")
	expectPage(t, s.send(http.MethodPost, path+"/dismiss", url.Values{"fingerprint": {"SHA256:x"}}, "X-Test-User", "ada"), http.StatusConflict, "form-error", "SSH host key changed")
	expectRedirect(t, s.send(http.MethodPost, path+"/dismiss", url.Values{"fingerprint": {hostkeys.Fingerprint(other)}}, "X-Test-User", "ada"), page+"?done=dismissed")
	_, again := uiHostKey(t)
	_ = s.keys.Check(s.Ctx, who, again)
	expectRedirect(t, s.send(http.MethodPost, page+"/host-keys/"+s.hostKeyID(id, "changed")+"/accept",
		url.Values{"fingerprint": {hostkeys.Fingerprint(again)}}, "X-Test-User", "ada"), page+"?done=accepted")
	if err := s.keys.Check(s.Ctx, who, key); err == nil {
		t.Error("the replaced key still passes")
	}

	// A form that can't be read, one for a host that is gone, and the
	// database failing.
	big := url.Values{"x": {strings.Repeat("a", maxFormBody+1)}}
	expectPage(t, s.send(http.MethodPost, page+"/confirm-gateway-only", big, "X-Test-User", "ada"), http.StatusRequestEntityTooLarge, "form-error")
	expectPage(t, s.send(http.MethodPost, "/hosts/none/confirm-gateway-only", url.Values{}, "X-Test-User", "ada"), http.StatusNotFound, "No such host")
	s.exec(`UPDATE hosts SET state = 'deregistered', deregistered_at = ?`, s.Clock.Now())
	expectPage(t, s.send(http.MethodPost, page+"/confirm-gateway-only", url.Values{}, "X-Test-User", "ada"), http.StatusConflict, "The host is deregistered.")
	s.exec(`UPDATE hosts SET state = 'active', deregistered_at = NULL`)
	s.exec(`ALTER TABLE host_keys RENAME TO away`)
	if w := s.send(http.MethodGet, page, nil, "X-Test-User", "ada"); w.Code != http.StatusInternalServerError {
		t.Errorf("without the keys = %d", w.Code)
	}
}

// hostKeyID is the id of the host's key in the state.
func (s *vmSite) hostKeyID(host, state string) string {
	s.t.Helper()
	var id string
	if err := s.Store.DB().QueryRow(`SELECT id FROM host_keys WHERE target_id = ? AND state = ?`, host, state).Scan(&id); err != nil {
		s.t.Fatal(err)
	}
	return id
}

func TestEditHost(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	id := s.host("{}", false)
	page := "/hosts/" + id
	s.exec(`INSERT INTO host_labels (host_id, key, value, source) VALUES (?, 'agent.os', 'linux', 'agent')`, id)
	body := s.asAda(page + "/edit")
	has(t, body, "Edit db-1", "env=prod\n</textarea>", "agent.os=linux", `value="192.0.2.10"`, `name="was_labels" value="env=prod`, `value="host"`)

	labels := func(was, now string, headers ...string) int {
		w := s.send(http.MethodPost, page+"/labels", url.Values{"was_labels": {was}, "labels": {now}}, headers...)
		return w.Code
	}
	ada := []string{"X-Test-User", "ada"}
	// Only the changes are saved: a label someone else added meanwhile stays.
	s.exec(`INSERT INTO host_labels (host_id, key, value, source) VALUES (?, 'team', 'a', 'ui')`, id)
	if code := labels("env=prod\nold=x", "env=prod\nrole=db", ada...); code != http.StatusSeeOther {
		t.Fatalf("labels = %d", code)
	}
	h, err := s.u.hosts.Host(s.Ctx, hosts.Caller{UserID: vmstest.Ada, Admin: true}, id)
	if err != nil {
		t.Fatal(err)
	}
	if m := h.LabelMap(); m["env"] != "prod" || m["role"] != "db" || m["team"] != "a" {
		t.Errorf("labels = %v", m)
	}
	for _, bad := range []string{"env", "=x", "env=a env=b", "agent.os=bsd"} {
		w := s.send(http.MethodPost, page+"/labels", url.Values{"was_labels": {"env=prod"}, "labels": {bad}}, ada...)
		expectPage(t, w, http.StatusBadRequest, "That can&#39;t be saved.", bad)
	}
	if code := labels("env", "", ada...); code != http.StatusBadRequest {
		t.Errorf("a bad was_labels = %d", code)
	}

	// A host that was deregistered meanwhile says so.
	s.exec(`UPDATE hosts SET state = 'deregistered', deregistered_at = ?`, s.Clock.Now())
	expectPage(t, s.send(http.MethodGet, page+"/edit", nil, ada...), http.StatusConflict, "The host is deregistered.")
	expectPage(t, s.send(http.MethodPost, page+"/labels", url.Values{"labels": {"env=dev"}}, ada...), http.StatusConflict, "The host is deregistered.")
	s.exec(`UPDATE hosts SET state = 'active', deregistered_at = NULL`)

	// Whoever may enroll the host edits its labels, and nothing else.
	expectForbidden := func(method, target string, f url.Values) {
		t.Helper()
		if w := s.send(method, target, f); w.Code != http.StatusForbidden {
			t.Errorf("%s %s = %d", method, target, w.Code)
		}
	}
	s.setPerms(onProd("deploy"), nil)
	expectForbidden(http.MethodGet, page+"/edit", nil)
	expectForbidden(http.MethodPost, page+"/labels", url.Values{"labels": {"env=dev"}})
	p := onProd("deploy")
	p.EnrollHosts = []permissions.EnrollHosts{{Profiles: []string{permissions.Any}, Labels: permissions.Labels{"env": permissions.Any, "team": permissions.Any, "role": permissions.Any, "agent.os": permissions.Any}}}
	s.setPerms(p, nil)
	w := s.send(http.MethodGet, page+"/edit", nil)
	if w.Code == http.StatusOK {
		lacks(t, w, "/settings", "192.0.2.10")
	}
	expectForbidden(http.MethodPost, page+"/settings", url.Values{"address": {"192.0.2.99"}})

	// Settings: only what was changed is sent.
	settings := func(f url.Values) int {
		return s.send(http.MethodPost, page+"/settings", f, ada...).Code
	}
	if code := settings(url.Values{"address": {"192.0.2.99"}, "was_address": {"192.0.2.10"}, "port": {"2022"}, "was_port": {"22"},
		"profile": {h.ProfileID}, "was_profile": {h.ProfileID}, "certificate_names": {"login"}, "was_certificate_names": {"host"}}); code != http.StatusSeeOther {
		t.Fatalf("settings = %d", code)
	}
	has(t, s.asAda(page), "192.0.2.99:2022", "also good for other hosts")
	w = s.send(http.MethodPost, page+"/settings", url.Values{"port": {"x"}, "was_port": {"22"}, "profile": {h.ProfileID}, "address": {"kept"},
		"was_profile": {"p-was"}, "was_address": {"a-was"}, "was_certificate_names": {"n-was"}}, ada...)
	// The next save still compares with what the first page showed, so it
	// doesn't undo what another admin changed meanwhile.
	expectPage(t, w, http.StatusBadRequest, "port: must be 1-65535", `value="kept"`, `name="was_profile" value="p-was"`,
		`name="was_address" value="a-was"`, `name="was_port" value="22"`, `name="was_certificate_names" value="n-was"`)
	expectPage(t, s.send(http.MethodPost, page+"/labels", url.Values{"x": {strings.Repeat("a", maxFormBody+1)}}, ada...), http.StatusRequestEntityTooLarge, "form-error")
	expectPage(t, s.send(http.MethodPost, "/hosts/none/labels", url.Values{}, ada...), http.StatusNotFound, "No such host")
	expectPage(t, s.send(http.MethodGet, "/hosts/none/edit", nil, ada...), http.StatusNotFound, "No such host")
	s.exec(`ALTER TABLE host_profiles RENAME TO away`)
	if w := s.send(http.MethodGet, page+"/edit", nil, ada...); w.Code != http.StatusInternalServerError {
		t.Errorf("without profiles = %d", w.Code)
	}
}

func TestRegisterHost(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	ada := []string{"X-Test-User", "ada"}
	has(t, s.asAda("/hosts/register"), "No host profile")
	id := s.host("{}", false)
	h, _ := s.u.hosts.Host(s.Ctx, hosts.Caller{UserID: vmstest.Ada, Admin: true}, id)
	has(t, s.asAda("/hosts/register"), `value="22"`, ">web</option>", "ssh_host_ed25519_key.pub")
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		if w := s.send(m, "/hosts/register", url.Values{}); w.Code != http.StatusForbidden {
			t.Errorf("a user's %s = %d", m, w.Code)
		}
	}
	line, _ := uiHostKey(t)
	form := func(name string) url.Values {
		return url.Values{"name": {name}, "address": {"192.0.2.20"}, "port": {"22"}, "profile": {h.ProfileID}, "labels": {"env=dev"}, "host_key": {line}}
	}
	w := s.send(http.MethodPost, "/hosts/register", form("db-2"), ada...)
	if w.Code != http.StatusSeeOther || !strings.HasSuffix(w.Header().Get("Location"), "?done=registered") {
		t.Fatalf("register = %d %s", w.Code, w.Body)
	}
	has(t, s.asAda(w.Header().Get("Location")), "The host is registered.", "db-2", "env=dev")

	// The same key again names the other host and takes a confirmation.
	w = s.send(http.MethodPost, "/hosts/register", form("db-3"), ada...)
	expectPage(t, w, http.StatusConflict, "Nothing was registered.", "db-2 has or had this key too", `value="db-3"`, `name="sharing"`)
	body := w.Body.String()
	_, code, _ := strings.Cut(body, `name="sharing" value="`)
	code, _, _ = strings.Cut(code, `"`)
	f := form("db-3")
	f.Set("sharing", code)
	if w := s.send(http.MethodPost, "/hosts/register", f, ada...); w.Code != http.StatusSeeOther {
		t.Errorf("confirmed = %d %s", w.Code, w.Body)
	}

	for field, bad := range map[string][2]string{"port": {"0", "port: must be"}, "labels": {"x", "key=value"}, "name": {"db-2", "Another host has that name."},
		"address": {"a b", "That can&#39;t be saved."}} {
		f := form("db-4")
		f.Del("host_key")
		f.Set(field, bad[0])
		w := s.send(http.MethodPost, "/hosts/register", f, ada...)
		if w.Code != http.StatusBadRequest && w.Code != http.StatusConflict {
			t.Errorf("a bad %s = %d", field, w.Code)
		}
		has(t, w.Body.String(), bad[1])
	}
	expectPage(t, s.send(http.MethodPost, "/hosts/register", url.Values{"x": {strings.Repeat("a", maxFormBody+1)}}, ada...), http.StatusRequestEntityTooLarge, "form-error")
	s.exec(`ALTER TABLE host_profiles RENAME TO away`)
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		if w := s.send(m, "/hosts/register", url.Values{}, ada...); w.Code != http.StatusInternalServerError {
			t.Errorf("%s without profiles = %d", m, w.Code)
		}
	}
}

func TestEnrollHost(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	ada := []string{"X-Test-User", "ada"}
	has(t, s.asAda("/hosts/enroll"), "No host profile to enroll with", `href="/admin/host-profiles/new"`)
	id := s.host("{}", false)
	h, _ := s.u.hosts.Host(s.Ctx, hosts.Caller{UserID: vmstest.Ada, Admin: true}, id)
	w := s.send(http.MethodGet, "/hosts/enroll", nil, ada...)
	expectPage(t, w, http.StatusOK, `name="confirm"`, `name="name"`)
	f := url.Values{"form_id": {formID(t, w)}, "profile": {h.ProfileID}, "labels": {"env=dev, role=web"}, "name": {"web-9"}, "confirm": {"1"}}
	w = s.send(http.MethodPost, "/hosts/enroll", f, ada...)
	expectPage(t, w, http.StatusOK, `id="join-token"`, "CA PEM", "tidepool agent enroll --agent-url https://agents.example.com:8443 --ca-file tidepool-ca.pem",
		"with the profile web", "every login with a key or password stops working")
	if cc := w.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("Cache-Control %q", cc)
	}
	// Sent again, as by a reload, it makes no other.
	w = s.send(http.MethodPost, "/hosts/enroll", f, ada...)
	expectPage(t, w, http.StatusConflict, "This form was already sent")
	lacks(t, w, "join-token")
	f.Del("form_id")
	expectPage(t, s.send(http.MethodPost, "/hosts/enroll", f, ada...), http.StatusBadRequest, "out of date")
	// One refused can be sent again once it is right.
	f.Set("form_id", "again")
	f.Set("profile", "nope")
	expectPage(t, s.send(http.MethodPost, "/hosts/enroll", f, ada...), http.StatusBadRequest, "form-error", `value="web-9"`, "env=dev, role=web", " checked>")
	f.Set("profile", h.ProfileID)
	expectPage(t, s.send(http.MethodPost, "/hosts/enroll", f, ada...), http.StatusOK, `id="join-token"`)
	f.Set("labels", "x")
	expectPage(t, s.send(http.MethodPost, "/hosts/enroll", f, ada...), http.StatusBadRequest, "key=value")
	expectPage(t, s.send(http.MethodPost, "/hosts/enroll", url.Values{"x": {strings.Repeat("a", maxFormBody+1)}}, ada...), http.StatusRequestEntityTooLarge, "form-error")

	// Without the permission there is no page and no token.
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		if w := s.send(m, "/hosts/enroll", f); w.Code != http.StatusForbidden {
			t.Errorf("a user's %s = %d", m, w.Code)
		}
	}
	// With it, only its profiles with its labels, and nothing of admins'.
	s.setPerms(permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{
		{Profiles: []string{h.ProfileID}, Labels: permissions.Labels{"env": "dev", "role": permissions.Any}}, {Profiles: []string{"gone"}}}}, nil)
	w = s.send(http.MethodGet, "/hosts/enroll", nil)
	expectPage(t, w, http.StatusOK, "What you may enroll", "env=dev role=&lt;any value&gt;")
	lacks(t, w, `name="confirm"`, `name="name"`, ">none<")
	expectPage(t, s.send(http.MethodGet, "/hosts", nil), http.StatusOK, "Enroll host")
	mine := func(extra ...string) int {
		f := url.Values{"form_id": {strings.Join(extra, "")}, "profile": {h.ProfileID}, "labels": {"env=dev role=x"}}
		for i := 0; i+1 < len(extra); i += 2 {
			f.Set(extra[i], extra[i+1])
		}
		return s.send(http.MethodPost, "/hosts/enroll", f).Code
	}
	for _, tc := range []struct {
		extra []string
		want  int
	}{{[]string{"a", "b"}, http.StatusOK}, {[]string{"labels", "env=prod role=x"}, http.StatusForbidden},
		{[]string{"confirm", "1"}, http.StatusForbidden}, {[]string{"name", "x"}, http.StatusForbidden}} {
		if got := mine(tc.extra...); got != tc.want {
			t.Errorf("a user's token with %v = %d, want %d", tc.extra, got, tc.want)
		}
	}
	s.exec(`ALTER TABLE host_profiles RENAME TO away`)
	if w := s.send(http.MethodGet, "/hosts/enroll", nil, ada...); w.Code != http.StatusInternalServerError {
		t.Errorf("without profiles = %d", w.Code)
	}
}

func TestHostError(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]int{hosts.ErrForbidden: 403, hosts.ErrDeregistered: 409, hosts.ErrNameTaken: 409, hosts.ErrNamesApplied: 409,
		enroll.ErrTooManyTokens: 409, errFormSent: 409, errFormStale: 400, &hosts.InvalidError{Problems: []string{"x"}}: 400, errors.New("x"): 0} {
		if got, msg := hostError(err); got != want || (got != 0) != (msg != "") {
			t.Errorf("hostError(%v) = %d %q", err, got, msg)
		}
	}
}

func TestWaysIn(t *testing.T) {
	t.Parallel()
	agent := hosts.Host{Mode: hosts.ModeAgent}
	at := time.Now()
	for _, tc := range []struct {
		h    hosts.Host
		e    hosts.Enforcement
		want string
	}{
		{hosts.Host{Mode: hosts.ModeAgentless}, hosts.Enforcement{}, "set by its operator"},
		{agent, hosts.Enforcement{Policy: hosts.EnforceGatewayOnly, InForce: true, ReportedAt: at}, "gateway only"},
		{agent, hosts.Enforcement{InForce: true, Problem: hosts.ProblemProfile, ReportedAt: at, Stale: true}, "gateway only (as its agent last said)"},
		{agent, hosts.Enforcement{InForce: true, Problem: hosts.ProblemUnconfirmed}, "gateway only; waits for an admin to confirm it"},
		{agent, hosts.Enforcement{Policy: hosts.EnforceDirectAllowed}, "its own keys and passwords too, which Tidepool doesn't record"},
		{agent, hosts.Enforcement{Problem: hosts.ProblemProfile}, "still open"},
		{agent, hosts.Enforcement{Policy: hosts.EnforceGatewayOnly, Problem: hosts.ProblemFailed}, "still open; its agent couldn't change it"},
	} {
		if got := waysIn(tc.h, tc.e); got != tc.want {
			t.Errorf("waysIn(%+v) = %q, want %q", tc.e, got, tc.want)
		}
	}
	if ws := hostWarnings(agent, hosts.Enforcement{Problem: hosts.ProblemFailed, Error: "x\ny"}, hostView{}, true); len(ws) != 1 || ws[0].Said != "x\ny" {
		t.Errorf("warnings = %+v", ws)
	}
	beside := hosts.Enforcement{Problem: hosts.ProblemUnconfirmed, Closed: true, Error: "wasn't reloaded"}
	if ws := hostWarnings(agent, beside, hostView{}, true); len(ws) != 1 || ws[0].Said != "wasn't reloaded" {
		t.Errorf("warnings beside another problem = %+v", ws)
	}
	if ws := hostWarnings(agent, beside, hostView{}, false); len(ws) != 0 {
		t.Errorf("a user's warnings = %+v", ws)
	}
}

// TestHostDirect sets where users reach a host themselves.
func TestHostDirect(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	id := s.host(`{"enforcement": "direct_allowed"}`, true)
	page := "/hosts/" + id
	hasNot(t, s.asAda(page), "Direct logins")
	has(t, s.asAda(page+"/edit"), `name="direct_address" value=""`, `name="direct_port" value="22"`)
	save := func(address, port string) *httptest.ResponseRecorder {
		return s.send(http.MethodPost, page+"/settings", url.Values{"profile": {"p"}, "was_profile": {"p"}, "direct_address": {address}, "was_direct_address": {""},
			"direct_port": {port}, "was_direct_port": {"22"}}, asAdmin...)
	}
	expectPage(t, save("127.0.0.1", "22"), http.StatusBadRequest, "direct_address", `name="direct_address" value="127.0.0.1"`, `name="was_direct_port" value="22"`)
	expectPage(t, save("web1.example.com", "0"), http.StatusBadRequest, "direct_port: must be 1-65535")
	expectRedirect(t, save("web1.example.com", "2022"), page+"?done=settings")
	has(t, s.asAda(page), "Direct logins", "none at web1.example.com:2022: this Tidepool issues no certificates for them")
	has(t, s.asAda(page+"/edit"), `value="web1.example.com"`, `value="2022"`)

	h := hosts.Host{Mode: hosts.ModeAgent, DirectAddress: "web1.example.com", DirectPort: 2022}
	for reason, want := range map[string]string{
		"":                  "at web1.example.com:2022, with the entry tidepool ssh-config writes. The host itself records them, and whoever logs in with a shell can avoid that.",
		hosts.DirectWaiting: "none at web1.example.com:2022: its agent hasn't said that its sshd takes them; it may not be connected, or be too old",
		hosts.DirectProfile: "none at web1.example.com:2022: its profile allows logins only through the gateway",
	} {
		if got := directText(h, hosts.Direct{Reason: reason}); got != want {
			t.Errorf("directText(%q) = %q, want %q", reason, got, want)
		}
	}
	for reason, want := range map[string]string{hosts.DirectNoAddress: "none: no admin has set an address for them", hosts.DirectProfile: "", hosts.DirectAgentless: "", hosts.DirectOff: ""} {
		if got := directText(hosts.Host{}, hosts.Direct{Reason: reason}); got != want {
			t.Errorf("without an address, directText(%q) = %q, want %q", reason, got, want)
		}
	}

	// Another admin took the address away: a new port says so, and is saved
	// with the address the second time.
	f := url.Values{"direct_address": {"web1.example.com"}, "was_direct_address": {"web1.example.com"}, "direct_port": {"2023"}, "was_direct_port": {"2022"},
		"profile": {"p"}, "was_profile": {"p"}}
	s.exec(`UPDATE hosts SET direct_address = '', direct_port = 22`)
	expectPage(t, s.send(http.MethodPost, page+"/settings", f, asAdmin...), http.StatusConflict, "another admin took the direct address away",
		`name="was_direct_address" value=""`, `name="was_direct_port" value="22"`, `value="web1.example.com"`, `value="2023"`)
	f.Set("was_direct_address", "")
	f.Set("was_direct_port", "22")
	expectRedirect(t, s.send(http.MethodPost, page+"/settings", f, asAdmin...), page+"?done=settings")
	has(t, s.asAda(page), "none at web1.example.com:2023")
	// Without an address the port doesn't matter.
	f = url.Values{"direct_address": {""}, "was_direct_address": {"web1.example.com"}, "direct_port": {""}, "was_direct_port": {"2023"}}
	expectRedirect(t, s.send(http.MethodPost, page+"/settings", f, asAdmin...), page+"?done=settings")
	has(t, s.asAda(page+"/edit"), `name="direct_address" value=""`, `name="direct_port" value="22"`)
	// A new port alone isn't dropped unsaid.
	f = url.Values{"direct_address": {""}, "was_direct_address": {""}, "direct_port": {"2600"}, "was_direct_port": {"22"},
		"profile": {"p"}, "was_profile": {"p"}}
	expectPage(t, s.send(http.MethodPost, page+"/settings", f, asAdmin...), http.StatusBadRequest, "direct_port: needs a direct_address", `value="2600"`)
	f.Set("direct_port", "")
	expectRedirect(t, s.send(http.MethodPost, page+"/settings", f, asAdmin...), page+"?done=settings")

	failed := hosts.Enforcement{Direct: hosts.Direct{Reason: hosts.DirectFailed, Error: "old\nsshd"}}
	if ws := hostWarnings(h, failed, hostView{}, true); len(ws) != 1 || ws[0].Said != "old\nsshd" {
		t.Errorf("warnings = %+v", ws)
	}
}

func TestSinceText(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	for d, want := range map[time.Duration]string{0: "since just now", 3 * time.Hour: "for 3h", 90 * 24 * time.Hour: "since "} {
		if got := sinceText(now.Add(-d), now); !strings.HasPrefix(got, want) && !strings.HasPrefix(got, "for ") {
			t.Errorf("sinceText(%s) = %q, want %q", d, got, want)
		}
	}
}

// TestHostsNeedsABrowser checks that no API token changes a host through
// the pages, and that admins' actions are theirs.
func TestHostsNeedsABrowser(t *testing.T) {
	t.Parallel()
	for route, r := range auth.DefaultRules {
		if strings.HasPrefix(route, "POST /hosts") && !r.Session {
			t.Errorf("%s takes a token: %+v", route, r)
		}
	}
}

// TestSessionHostLink checks that a session links to its host only for
// those who have a page for it.
func TestSessionHostLink(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	id := s.host("{}", false)
	s.setPerms(onProd("deploy"), nil)
	s.exec(`INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, login, kind, path, command, pty, started_at, ended_at, end_reason, exit_status, bytes_in, bytes_out)
		VALUES ('s1', 1, 'host', ?, 'db-1', ?, 'deploy', 'ssh', 'gateway', '', 1, ?, ?, 'exit', 0, 0, 0)`, id, vmstest.Bob, vmstest.Start, vmstest.Start.Add(time.Minute))
	link := `<a href="/hosts/` + id + `">db-1</a>`
	expectPage(t, s.send(http.MethodGet, "/sessions/s1", nil), http.StatusOK, link)
	s.exec(`UPDATE hosts SET state = 'deregistered', deregistered_at = ?`, s.Clock.Now())
	w := s.send(http.MethodGet, "/sessions/s1", nil)
	expectPage(t, w, http.StatusOK, "db-1")
	lacks(t, w, link)
	has(t, s.asAda("/sessions/s1"), link)
}
