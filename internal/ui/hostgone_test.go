package ui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// mayEnroll lets its holder enroll any host of the profile web.
func mayEnroll() permissions.Permissions {
	return permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{"*"}, Labels: permissions.Labels{"env": "*"}}}}
}

// TestDeregisterHost deregisters a host with an agent from its page, and
// follows its clean-up.
func TestDeregisterHost(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	s.u.formKey = func() []byte { return []byte("key") }
	id := s.host("{}", true)
	page := "/hosts/" + id
	form := page + "/deregister"

	// Only whoever may enroll the host is offered it, and may.
	s.setPerms(onProd("deploy"), nil)
	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK)
	lacks(t, w, "host-deregister")
	expectPage(t, s.send(http.MethodGet, form, nil), http.StatusForbidden, "You may not do that.")
	expectPage(t, s.send(http.MethodPost, form, url.Values{}), http.StatusForbidden, "You may not do that.")
	s.setPerms(permissions.Permissions{}, nil)
	expectPage(t, s.send(http.MethodPost, form, url.Values{}), http.StatusNotFound, "No such host")

	has(t, s.asAda(page), `href="`+form+`"`)
	has(t, s.asAda(form), "Deregister db-1?", `name="remove_homes"`, "removes the accounts it made")
	s.setPerms(mayEnroll(), nil)
	w = s.send(http.MethodGet, form, nil)
	expectPage(t, w, http.StatusOK, "Deregister db-1?", "homes of these accounts stay", "log in to it directly")
	lacks(t, w, `name="remove_homes"`)
	expectPage(t, s.send(http.MethodPost, form, url.Values{"remove_homes": {"1"}}), http.StatusForbidden, "Only admins can have the homes")
	expectPage(t, s.send(http.MethodPost, form, url.Values{"closed": {strings.Repeat("x", maxFormBody+1)}}, asAdmin...), http.StatusRequestEntityTooLarge)

	// A closed host is asked about first, and one with a connected agent is
	// for admins alone.
	s.exec(`UPDATE hosts SET gateway_only = 1, agent_last_seen_at = ?`, s.Clock.Now())
	w = s.send(http.MethodPost, form, url.Values{})
	expectPage(t, w, http.StatusForbidden, "only an admin can deregister it now")
	lacks(t, w, `name="closed"`)
	expectPage(t, s.send(http.MethodPost, form, url.Values{}, asAdmin...), http.StatusConflict, "Nothing was changed.", `name="closed"`, "all the same")
	expectPage(t, s.send(http.MethodPost, form, url.Values{"closed": {"1"}}), http.StatusForbidden, "only an admin can deregister it now")

	// So is one whose machine is registered twice, though the first was
	// answered.
	line, _ := uiHostKey(t)
	h, err := s.u.hosts.Host(s.Ctx, hosts.Caller{Admin: true}, id)
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.u.hosts.Register(s.Ctx, hosts.Caller{UserID: vmstest.Ada, Admin: true}, hosts.NewHost{Name: "db-1-old", Address: "192.0.2.11",
		Profile: h.ProfileID, Labels: map[string]string{"env": "prod"}, HostKey: line})
	if err != nil {
		t.Fatal(err)
	}
	other := old.ID
	if err := s.keys.Report(s.Ctx, pki.Identity{Kind: pki.KindHost, ID: id}, []string{line}); err != nil {
		t.Fatal(err)
	}
	s.exec(`UPDATE host_keys SET state = 'pinned'`)
	f := url.Values{"closed": {"1"}, "remove_homes": {"1"}}
	w = s.send(http.MethodPost, form, f, asAdmin...)
	expectPage(t, w, http.StatusConflict, "also registered as db-1-old", `name="closed"`, `name="other_hosts"`, `value="1" checked`)
	seen := func(w *httptest.ResponseRecorder) string {
		m := regexp.MustCompile(`name="other_hosts" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
		if m == nil {
			t.Fatal("the form confirms no other hosts")
		}
		return m[1]
	}
	first := seen(w)
	f.Set("other_hosts", first)
	// The host closed after the others were confirmed: both are kept.
	f.Del("closed")
	expectPage(t, s.send(http.MethodPost, form, f, asAdmin...), http.StatusConflict, "The gateway is the only way in", `name="closed"`, `name="other_hosts" value="`+first+`"`)
	f.Set("closed", "1")
	// Another host with the key, registered meanwhile, is asked about again.
	third := s.more("db-1-new", map[string]string{"env": "prod"})
	s.exec(`UPDATE host_keys SET target_id = ? WHERE target_id = ?`, third, other)
	w = s.send(http.MethodPost, form, f, asAdmin...)
	expectPage(t, w, http.StatusConflict, "also registered as db-1-new")
	if again := seen(w); again == first {
		t.Error("another host has the same code")
	} else {
		f.Set("other_hosts", again)
	}
	expectRedirect(t, s.send(http.MethodPost, form, f, asAdmin...), page+"?done=deregistered")
	expectPage(t, s.send(http.MethodPost, form, f, asAdmin...), http.StatusConflict, "The host is deregistered.")

	s.exec(`INSERT INTO host_accounts (host_id, user_id, login, uid, gid, created_at, made_at) VALUES (?, 'bob', 'bob', 70001, 70001, ?, ?)`, id, s.Clock.Now(), s.Clock.Now())
	body := s.asAda(page + "?done=deregistered")
	has(t, body, "its name can be used again", "hasn't said yet", "homes of its accounts are to go too", `<li class="mono">bob</li>`)
	hasNot(t, body, "host-deregister", "host-edit")
	s.exec(`UPDATE hosts SET cleanup = 'partial', cleanup_at = ?, cleanup_removed = '["account <b>bob</b>"]', cleanup_left = '["/etc/ca\nhas the key"]' WHERE id = ?`, s.Clock.Now(), id)
	has(t, s.asAda(page), "that it removed:", `<q class="as-sent">account &lt;b&gt;bob&lt;/b&gt;</q>`, "It left, for you to look at", `<q class="as-sent">/etc/ca`+"\nhas the key</q>")
	s.exec(`UPDATE hosts SET cleanup_removed = '[]' WHERE id = ?`, id)
	body = s.asAda(page)
	has(t, body, "that it removed nothing.")
	hasNot(t, body, "found nothing to remove")
	s.exec(`UPDATE hosts SET cleanup = 'done', cleanup_removed = '[]', cleanup_left = '[]' WHERE id = ?`, id)
	has(t, s.asAda(page), "found nothing to remove")

	// An enroller, who doesn't see it any more, lands on the list, and the
	// lines of a host without an agent are shown before.
	form = "/hosts/" + other + "/deregister"
	expectPage(t, s.send(http.MethodGet, form, nil), http.StatusOK, "TrustedUserCAKeys", hosts.PrincipalsLines(other)[1])
	expectRedirect(t, s.send(http.MethodPost, form, url.Values{}), "/hosts?done=deregistered")
	expectRedirect(t, s.send(http.MethodPost, "/hosts/"+third+"/deregister", url.Values{}, asAdmin...), "/hosts/"+third+"?done=deregistered")
	expectPage(t, s.send(http.MethodGet, "/hosts?done=deregistered", nil), http.StatusOK, "No hosts", "its name can be used again")
	has(t, s.asAda("/hosts/"+other), "until you take these lines out")
}
