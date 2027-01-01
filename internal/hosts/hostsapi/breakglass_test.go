package hostsapi

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/recording"
)

// TestBreakGlass breaks glass and has it reviewed.
func TestBreakGlass(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if _, err := h.st.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at) VALUES ('bob', 'bob', 'developer', 'builtin', 0, 10001, 10001, ?)`, start); err != nil {
		t.Fatal(err)
	}
	prod := permissions.Labels{"env": "prod"}
	h.perms["bob"] = permissions.Permissions{BreakGlass: true, RequestAccess: []permissions.HostLogin{{Labels: prod, Logins: []string{"root"}}}}
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles", `{"name":"web","spec":{"login_mode":"both","breakglass":true}}`, http.StatusCreated)
	h.expect("ada", http.MethodPost, "/api/hosts", `{"name":"nas","address":"10.0.0.5","profile":"web","labels":{"env":"prod"}}`, http.StatusCreated)
	const all, reviews = "/api/breakglass", "/api/admin/breakglass-reviews"
	ask := `{"host":"nas","login":"root","duration_seconds":3600,"reason":"INC-412"}`
	for _, tc := range []struct {
		who, body string
		status    int
		code      string
	}{
		{"bob", `{`, http.StatusBadRequest, ""},
		{"vera", ask, http.StatusForbidden, "cant_break_glass"},
		{"broken", ask, http.StatusInternalServerError, ""},
		{"ada", ask, http.StatusConflict, "already_have_access"},
		{"bob/limited", ask, http.StatusForbidden, "forbidden"},
		{"bob/others", ask, http.StatusForbidden, "forbidden"},
	} {
		if c := code(t, h.expect(tc.who, http.MethodPost, all, tc.body, tc.status)); tc.code != "" && c != tc.code {
			t.Errorf("%s with %s = %s", tc.who, tc.body, c)
		}
		// The check says the same.
		if c := code(t, h.expect(tc.who, http.MethodPost, all+"/check", tc.body, tc.status)); tc.code != "" && c != tc.code {
			t.Errorf("checking %s with %s = %s", tc.who, tc.body, c)
		}
	}
	var hosts gen.HostList
	h.expect("bob", http.MethodGet, "/api/hosts", "", http.StatusOK).JSON(t, &hosts)
	if len(hosts.Items) != 1 || !hosts.Items[0].Access.CanBreakGlass {
		t.Errorf("hosts = %+v", hosts)
	}
	var check gen.BreakGlassCheck
	h.expect("bob", http.MethodPost, all+"/check", ask, http.StatusOK).JSON(t, &check)
	if len(check.Hosts) != 1 || check.Hosts[0].Name != "nas" || check.Hosts[0].HaveAlready {
		t.Errorf("check = %+v", check)
	}
	var u gen.BreakGlassUse
	h.expect("bob", http.MethodPost, all, ask, http.StatusCreated).JSON(t, &u)
	if u.Login != "root" || len(u.Hosts) != 1 || u.Hosts[0].Name != "nas" || u.EndedAt != nil || u.Outcome != nil {
		t.Fatalf("use = %+v", u)
	}
	for range 9 {
		h.expect("bob", http.MethodPost, all, ask, http.StatusCreated)
	}
	if resp := h.expect("bob", http.MethodPost, all, ask, http.StatusTooManyRequests); !strings.Contains(string(resp.Body), "You broke glass 10 times") {
		t.Errorf("one more = %s", resp.Body)
	}

	one := reviews + "/" + u.Id
	for _, path := range []string{reviews, one} {
		h.expect("bob", http.MethodGet, path, "", http.StatusForbidden)
	}
	h.expect("ada", http.MethodGet, reviews+"?state=x", "", http.StatusBadRequest)
	h.expect("ada", http.MethodGet, reviews+"/gone", "", http.StatusNotFound)
	var list gen.BreakGlassReviewList
	h.expect("ada", http.MethodGet, reviews, "", http.StatusOK).JSON(t, &list)
	if list.Total != 10 || len(list.Items) != 10 || list.Items[0].Username != "bob" || list.Items[0].Sessions != nil || list.Items[0].SessionCount != nil {
		t.Errorf("reviews = %+v", list)
	}
	const fine = `{"outcome":"justified","notes":"ok"}`
	h.expect("ada", http.MethodPost, one, `{`, http.StatusBadRequest)
	h.expect("ada", http.MethodPost, one, `{"outcome":"justified","notes":1}`, http.StatusBadRequest)
	h.expect("ada/others", http.MethodPost, one, fine, http.StatusForbidden)
	h.expect("bob", http.MethodPost, one, fine, http.StatusForbidden)
	if c := code(t, h.expect("ada", http.MethodPost, one, fine, http.StatusConflict)); c != "grant_runs" {
		t.Errorf("while it runs = %s", c)
	}
	h.expect("bob", http.MethodDelete, "/api/access-grants/"+u.Id, "", http.StatusNoContent)
	if _, err := h.st.DB().Exec(`INSERT INTO sessions (id, seq, target_kind, target_id, user_id, login, kind, path, started_at, ended_at, transfer, command, command_bytes, bytes_in, bytes_out, env_vars)
		VALUES ('s1', 1, 'host', ?, 'bob', 'root', 'exec', 'gateway', ?, ?, 'rsync', 'rsync', 5000, 7, 8, 2), ('s2', 2, 'host', ?, 'bob', 'root', 'ssh', 'gateway', ?, NULL, NULL, NULL, NULL, 0, 0, NULL)`,
		u.Hosts[0].Id, start, start.Add(time.Minute), u.Hosts[0].Id, start); err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.DB().Exec(`INSERT INTO audit_events (at, actor_kind, actor_id, actor_name, action, outcome, target_id, target_name, details)
		VALUES (?, 'user', 'ada', 'ada', 'user.disable', 'success', 'cy', 'cy', '{"admin_lost":true}')`, start); err != nil {
		t.Fatal(err)
	}
	var r gen.BreakGlassReview
	h.expect("ada", http.MethodPost, one, fine, http.StatusOK).JSON(t, &r)
	if r.Outcome == nil || *r.Outcome != "justified" || *r.Notes != "ok" || *r.ReviewerName != "ada" || *r.OwnReview || len(*r.Sessions) != 2 || *r.SessionCount != 2 || *r.OpenSessions != 1 ||
		len(*r.AdminsLost) != 1 || (*r.AdminsLost)[0].How != "disabled" || (*r.AdminsLost)[0].ByName != "ada" {
		t.Errorf("review = %+v", r)
	}
	if x := (*r.Sessions)[1]; *x.Transfer != "rsync" || *x.CommandBytes != 5000 || *x.BytesIn != 7 || *x.BytesOut != 8 || *x.EnvVars != 2 {
		t.Errorf("a file transfer = %+v", x)
	}
	if x := (*r.Sessions)[0]; x.Transfer != nil || x.CommandBytes != nil || x.BytesIn != nil || x.BytesOut != nil || x.EnvVars != nil {
		t.Errorf("a shell that runs = %+v", x)
	}
	if n := r.SessionsNotShown; r.SessionsNextCursor != nil || n == nil || *n != (gen.BreakGlassSessionCounts{}) {
		t.Errorf("not shown = %+v", n)
	}
	if _, err := h.st.DB().Exec(`INSERT INTO sessions (id, seq, target_kind, target_id, user_id, login, kind, path, command, started_at, ended_at, forward_answer, forward_port)
		VALUES ('fwd', 3, 'host', ?, 'bob', 'root', 'forward', 'gateway', 'tcpip-forward :0', ?, ?, 'granted', 40123)`, u.Hosts[0].Id, start, start); err != nil {
		t.Fatal(err)
	}
	var fwd gen.BreakGlassReview
	h.expect("ada", http.MethodGet, one, "", http.StatusOK).JSON(t, &fwd)
	if x := (*fwd.Sessions)[2].RemoteForward; x == nil || x.Answer != gen.RemoteForwardGranted || *x.Port != 40123 || (*fwd.Sessions)[0].RemoteForward != nil || *fwd.OpenSessions != 1 {
		t.Errorf("a remote forward = %+v", x)
	}
	if _, err := h.st.DB().Exec(`DELETE FROM sessions WHERE id = 'fwd'`); err != nil {
		t.Fatal(err)
	}
	// Forwards made first don't hide the shell.
	if _, err := h.st.DB().Exec(`UPDATE sessions SET seq = seq + 1000`); err != nil {
		t.Fatal(err)
	}
	for i := range 101 {
		if _, err := h.st.DB().Exec(`INSERT INTO sessions (id, seq, target_kind, target_id, user_id, login, kind, path, started_at) VALUES (?, ?, 'host', ?, 'bob', 'root', ?, 'gateway', ?)`,
			fmt.Sprintf("f%d", i), i+1, u.Hosts[0].Id, []string{recording.KindForward, recording.KindAgent}[i%2], start); err != nil {
			t.Fatal(err)
		}
	}
	h.expect("ada", http.MethodGet, one, "", http.StatusOK).JSON(t, &r)
	if x := *r.Sessions; len(x) != 100 || x[0].Id != "s2" || x[1].Id != "s1" || *r.SessionCount != 103 || r.SessionsNextCursor == nil ||
		*r.SessionsNotShown != (gen.BreakGlassSessionCounts{Forwards: 3}) {
		t.Fatalf("with forwards = %+v", r)
	}
	var page gen.BreakGlassSessionPage
	h.expect("ada", http.MethodGet, one+"/sessions?limit=2&cursor="+*r.SessionsNextCursor, "", http.StatusOK).JSON(t, &page)
	if len(page.Items) != 2 || page.NextCursor == nil || page.Items[0].Kind != recording.KindForward {
		t.Fatalf("a page = %+v", page)
	}
	page = gen.BreakGlassSessionPage{}
	h.expect("ada", http.MethodGet, one+"/sessions", "", http.StatusOK).JSON(t, &page)
	if len(page.Items) != 50 || page.Items[0].Id != "s2" {
		t.Errorf("the first page = %+v", page)
	}
	h.expect("bob", http.MethodGet, one+"/sessions", "", http.StatusForbidden)
	h.expect("ada", http.MethodGet, reviews+"/gone/sessions", "", http.StatusNotFound)
	for _, q := range []string{"limit=0", "limit=201", "limit=x", "cursor=x"} {
		if c := code(t, h.expect("ada", http.MethodGet, one+"/sessions?"+q, "", http.StatusBadRequest)); c != "bad_request" {
			t.Errorf("%s = %s", q, c)
		}
	}
	if c := code(t, h.expect("ada", http.MethodPost, one, fine, http.StatusConflict)); c != "review_completed" {
		t.Errorf("again = %s", c)
	}
	h.expect("ada", http.MethodGet, reviews+"?state=completed", "", http.StatusOK).JSON(t, &list)
	if list.Total != 1 || list.Items[0].Id != u.Id {
		t.Errorf("completed = %+v", list)
	}

	// Its user reads the outcome, and nothing of the reviewer.
	var mine gen.BreakGlassUseList
	resp := h.expect("bob", http.MethodGet, all, "", http.StatusOK)
	resp.JSON(t, &mine)
	if len(mine.Items) != 10 {
		t.Errorf("bob's = %s", resp.Body)
	}
	var raw struct{ Items []map[string]any }
	resp.JSON(t, &raw)
	for _, x := range raw.Items {
		for k, v := range x {
			if k == "notes" || strings.HasPrefix(k, "reviewer") || v == "ada" {
				t.Errorf("bob sees %s = %v", k, v)
			}
		}
	}
	h.expect("bob/limited", http.MethodGet, all, "", http.StatusOK).JSON(t, &mine)
	if len(mine.Items) != 0 {
		t.Errorf("with a token limited to servers = %+v", mine)
	}
	if _, err := h.st.DB().Exec(`DROP TABLE breakglass_reviews`); err != nil {
		t.Fatal(err)
	}
	h.expect("bob", http.MethodGet, all, "", http.StatusInternalServerError)
	h.expect("ada", http.MethodGet, reviews, "", http.StatusInternalServerError)
}
