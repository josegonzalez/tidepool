package hostsapi

import (
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// TestAccessRequests asks for access, decides on it and ends the grant.
func TestAccessRequests(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	prod := permissions.Labels{"env": "prod"}
	h.perms["bob"] = permissions.Permissions{RequestAccess: []permissions.HostLogin{{Labels: prod, Logins: []string{"deploy", "root"}}}}
	h.perms["ann"] = permissions.Permissions{ApproveAccess: []permissions.ApproveAccess{{Labels: prod}}}
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles", `{"name":"web","spec":{"login_mode":"both"}}`, http.StatusCreated)
	var reg gen.HostRegistered
	h.expect("ada", http.MethodPost, "/api/hosts", `{"name":"nas","address":"10.0.0.5","profile":"web","labels":{"env":"prod"}}`, http.StatusCreated).JSON(t, &reg)
	const all = "/api/access-requests"
	ask := `{"host":"nas","login":"deploy","duration_seconds":3600,"reason":"INC-412"}`

	for _, tc := range []struct {
		who, body string
		status    int
		code      string
	}{
		{"bob", `{`, http.StatusBadRequest, ""},
		{"bob", `{"host":"nas","login":"deploy","duration_seconds":9223372036854775807,"reason":"x"}`, http.StatusBadRequest, "bad_request"},
		{"bob", `{"host":"nas","login":"@self","sudo":true,"duration_seconds":60,"reason":"x"}`, http.StatusForbidden, "cant_request"},
		{"vera", ask, http.StatusForbidden, "cant_request"},
		{"bob/limited", ask, http.StatusForbidden, "forbidden"},
		{"bob/others", ask, http.StatusForbidden, "forbidden"},
	} {
		if c := code(t, h.expect(tc.who, http.MethodPost, all, tc.body, tc.status)); tc.code != "" && c != tc.code {
			t.Errorf("%s asking %s = %s", tc.who, tc.body, c)
		}
	}
	var q gen.AccessRequest
	h.expect("bob", http.MethodPost, all, ask, http.StatusCreated).JSON(t, &q)
	if q.State != "pending" || q.CanDecide || len(q.Hosts) != 1 || q.Hosts[0].Labels["env"] != "prod" || q.Hosts[0].ApprovalsRequired != 1 || q.Labels != nil {
		t.Fatalf("request = %+v", q)
	}
	if c := code(t, h.expect("bob", http.MethodPost, all, ask, http.StatusConflict)); c != "same_request" {
		t.Errorf("the same again = %s", c)
	}
	one := all + "/" + q.Id
	var list gen.AccessRequestList
	for who, n := range map[string]int{"bob": 1, "ann": 1, "ada": 1, "vera": 0, "bob/limited": 0} {
		h.expect(who, http.MethodGet, all, "", http.StatusOK).JSON(t, &list)
		status := map[int]int{0: http.StatusNotFound, 1: http.StatusOK}[n]
		if len(list.Items) != n {
			t.Errorf("%s lists %d", who, len(list.Items))
		}
		h.expect(who, http.MethodGet, one, "", status)
	}
	h.expect("ann", http.MethodPost, one+"/approve", `{`, http.StatusBadRequest)
	h.expect("ann/others", http.MethodPost, one+"/approve", `{}`, http.StatusForbidden)
	h.expect("vera", http.MethodPost, one+"/approve", `{}`, http.StatusNotFound)
	if c := code(t, h.expect("bob", http.MethodPost, one+"/approve", `{}`, http.StatusForbidden)); c != "own_request" {
		t.Errorf("approving one's own = %s", c)
	}
	h.expect("ann", http.MethodPost, one+"/deny", `{}`, http.StatusBadRequest)
	if c := code(t, h.expect("ann", http.MethodPost, one+"/approve", `{"host_ids":["other"]}`, http.StatusConflict)); c != "request_changed" {
		t.Errorf("approving for another host = %s", c)
	}
	h.expect("ann", http.MethodPost, one+"/approve", `{"reason":"ok","host_ids":["`+q.Hosts[0].Id+`"]}`, http.StatusOK).JSON(t, &q)
	if q.State != "approved" || q.GrantId == nil || q.DecidedAt == nil || len(q.Decisions) != 1 || !q.Decisions[0].Counts || *q.Decisions[0].Reason != "ok" {
		t.Fatalf("approved = %+v", q)
	}
	if c := code(t, h.expect("ann", http.MethodPost, one+"/deny", `{"reason":"no"}`, http.StatusConflict)); c != "request_over" {
		t.Errorf("deciding again = %s", c)
	}

	// The host says what the caller may use and ask for.
	var seen gen.Host
	h.expect("bob", http.MethodGet, "/api/hosts/"+reg.Host.Id, "", http.StatusOK).JSON(t, &seen)
	if a := seen.Access; a == nil || len(a.Logins) != 1 || a.Logins[0].Login != "deploy" || a.Logins[0].EndsAt == nil || len(a.CanRequest) != 2 || a.AnyLogin || a.CanRequestAny {
		t.Errorf("bob's access = %+v", a)
	}

	// The grant.
	var gs gen.AccessGrantList
	for who, n := range map[string]int{"bob": 1, "ann": 1, "ada": 1, "vera": 0, "bob/limited": 0} {
		h.expect(who, http.MethodGet, "/api/access-grants", "", http.StatusOK).JSON(t, &gs)
		if len(gs.Items) != n || n == 1 && (gs.Items[0].Id != *q.GrantId || len(gs.Items[0].Hosts) != 1 || !gs.Items[0].Hosts[0].EndsAt.Equal(gs.Items[0].ExpiresAt)) {
			t.Errorf("%s's grants = %+v", who, gs)
		}
	}
	grant := "/api/access-grants/" + *q.GrantId
	h.expect("vera", http.MethodDelete, grant, "", http.StatusNotFound)
	h.expect("bob", http.MethodDelete, grant, "", http.StatusNoContent)
	if c := code(t, h.expect("ada", http.MethodDelete, grant, "", http.StatusConflict)); c != "grant_over" {
		t.Errorf("ending it again = %s", c)
	}

	// One for labels that is cancelled, and one whose login is taken away.
	h.expect("bob", http.MethodPost, all, `{"labels":{"env":"prod"},"login":"deploy","sudo":false,"duration_seconds":60,"reason":"x"}`, http.StatusCreated).JSON(t, &q)
	if q.Labels == nil || (*q.Labels)["env"] != "prod" {
		t.Errorf("labels = %v", q.Labels)
	}
	h.expect("bob", http.MethodPost, all+"/"+q.Id+"/cancel", "", http.StatusOK).JSON(t, &q)
	if q.State != "cancelled" {
		t.Errorf("cancelled = %+v", q)
	}
	h.expect("bob", http.MethodPost, all, `{"host":"nas","login":"root","duration_seconds":60,"reason":"x"}`, http.StatusCreated).JSON(t, &q)
	h.perms["bob"] = permissions.Permissions{}
	if c := code(t, h.expect("ann", http.MethodPost, all+"/"+q.Id+"/approve", `{}`, http.StatusConflict)); c != "request_lapsed" {
		t.Errorf("approving what can't be had = %s", c)
	}
	// Asking without end.
	h.perms["bob"] = permissions.Permissions{RequestAccess: []permissions.HostLogin{{Labels: prod, Logins: []string{"deploy"}}}}
	for asked := 0; ; asked++ {
		res := h.do("bob", http.MethodPost, all, ask)
		if res.StatusCode == http.StatusTooManyRequests {
			if wait := res.Header.Get("Retry-After"); wait == "" || wait == "0" || code(t, res) != "rate_limited" {
				t.Errorf("Retry-After = %q", wait)
			}
			break
		}
		if asked > 30 {
			t.Fatal("no limit on asking")
		}
		res.JSON(t, &q)
		h.expect("bob", http.MethodPost, all+"/"+q.Id+"/cancel", "", http.StatusOK)
	}
	h.expect("broken", http.MethodGet, all, "", http.StatusInternalServerError)
	h.expect("broken", http.MethodGet, "/api/access-grants", "", http.StatusInternalServerError)
}
