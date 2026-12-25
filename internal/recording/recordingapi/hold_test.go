package recordingapi_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// sendJSON sends a request with a JSON body ("" for none).
func (h *harness) sendJSON(method, user, target, body string) apitest.Response {
	h.t.Helper()
	req := httptest.NewRequest(method, target, http.NoBody)
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Test-User", user)
	return h.v.Serve(h.t, h.h, req)
}

func errorCode(t *testing.T, resp apitest.Response) string {
	t.Helper()
	var e gen.Error
	resp.JSON(t, &e)
	return e.Error.Code
}

func TestHoldAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	h.exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES (?, 'ada', 'admin', 'builtin', 0, 10000, 10000, ?)`, ada, start)
	resp := h.sendJSON(http.MethodPut, ada, "/api/recordings/r-s1/hold", `{"reason":"case 42"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("hold = %d: %s", resp.StatusCode, resp.Body)
	}
	var rec gen.Recording
	resp.JSON(t, &rec)
	if rec.LegalHold == nil || rec.LegalHold.Reason != "case 42" || deref(rec.LegalHold.By) != "ada" ||
		deref(rec.LegalHold.ById) != ada || !rec.LegalHold.At.Equal(start) {
		t.Fatalf("legal_hold = %+v", rec.LegalHold)
	}
	// The session shows it too, to admins and those who export all
	// recordings, and to no one else, whose search can't name it.
	var s gen.Session
	h.do(ada, "/api/sessions/s1").JSON(t, &s)
	if s.Recording.LegalHold == nil {
		t.Error("the session's recording shows no hold")
	}
	s = gen.Session{}
	h.do(bob, "/api/sessions/s1").JSON(t, &s)
	if s.Recording.LegalHold != nil || s.Recording.DeleteAt != nil || s.Recording.LocalDeleteAt != nil {
		t.Errorf("the session user's recording shows %+v", s.Recording)
	}
	if resp := h.do(bob, "/api/sessions?q=held:true"); resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(string(resp.Body), "held field") {
		t.Errorf("held: for the session user = %d: %s", resp.StatusCode, resp.Body)
	}
	h.exportAll[bob] = true
	h.do(bob, "/api/sessions/s1").JSON(t, &s)
	if s.Recording.LegalHold == nil {
		t.Error("the recording shows no hold to who exports all recordings")
	}
	h.do(bob, "/api/sessions?q=held:true").JSON(t, new(gen.SessionPage))
	delete(h.exportAll, bob)
	for _, tc := range []struct {
		method, path, body string
		status             int
		code               string
	}{
		{http.MethodPut, "/api/recordings/r-s1/hold", `{"reason":""}`, http.StatusBadRequest, "bad_request"},
		{http.MethodPut, "/api/recordings/r-s1/hold", `{"reason":"   "}`, http.StatusBadRequest, "bad_request"},
		{http.MethodPut, "/api/recordings/nope/hold", `{"reason":"x"}`, http.StatusNotFound, "not_found"},
		{http.MethodDelete, "/api/recordings/nope/hold", `{"reason":"x"}`, http.StatusNotFound, "not_found"},
		{http.MethodDelete, "/api/recordings/r-s1/hold", `{"reason":" "}`, http.StatusBadRequest, "bad_request"},
		{http.MethodDelete, "/api/recordings/r-s1/hold", `{"reason":"` + strings.Repeat("x", 501) + `"}`, http.StatusBadRequest,
			"bad_request"},
	} {
		resp := h.sendJSON(tc.method, ada, tc.path, tc.body)
		if resp.StatusCode != tc.status || errorCode(t, resp) != tc.code {
			t.Errorf("%s %s %s = %d: %s", tc.method, tc.path, tc.body[:min(len(tc.body), 20)], resp.StatusCode, resp.Body)
		}
	}
	resp = h.sendJSON(http.MethodDelete, ada, "/api/recordings/r-s1/hold", `{"reason":"settled"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("release = %d: %s", resp.StatusCode, resp.Body)
	}
	rec = gen.Recording{}
	resp.JSON(t, &rec)
	if rec.LegalHold != nil {
		t.Errorf("released recording = %+v", rec.LegalHold)
	}
	resp = h.sendJSON(http.MethodDelete, ada, "/api/recordings/r-s1/hold", `{"reason":"settled"}`)
	if resp.StatusCode != http.StatusConflict || errorCode(t, resp) != "not_held" {
		t.Errorf("release again = %d: %s", resp.StatusCode, resp.Body)
	}
	// Deleted, and being deleted.
	h.session("s2", bob, "vm-b", "deleted")
	h.session("s3", bob, "vm-b", "archived")
	h.exec(`UPDATE recordings SET deleting_at = ? WHERE id = 'r-s3'`, start)
	for id, code := range map[string]string{"r-s2": "recording_deleted", "r-s3": "recording_deleting"} {
		resp := h.sendJSON(http.MethodPut, ada, "/api/recordings/"+id+"/hold", `{"reason":"x"}`)
		if resp.StatusCode != http.StatusConflict || errorCode(t, resp) != code {
			t.Errorf("hold %s = %d: %s", id, resp.StatusCode, resp.Body)
		}
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func TestHoldsAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	h.session("s2", cat, "vm-c", "local")
	h.session("s3", cat, "vm-c", "local")
	h.session("s4", cat, "vm-c", "")
	result := func(resp apitest.Response) gen.RecordingHoldsResult {
		t.Helper()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("holds = %d: %s", resp.StatusCode, resp.Body)
		}
		var res gen.RecordingHoldsResult
		resp.JSON(t, &res)
		return res
	}
	res := result(h.sendJSON(http.MethodPost, ada, "/api/recordings/holds", `{"hold":true,"q":"server:vm-c","dry_run":true}`))
	if res != (gen.RecordingHoldsResult{Matched: 2, DryRun: true}) {
		t.Fatalf("dry run = %+v", res)
	}
	resp := h.sendJSON(http.MethodPost, ada, "/api/recordings/holds", `{"hold":true,"q":"server:vm-c","reason":"c","expected_count":3}`)
	if resp.StatusCode != http.StatusConflict || errorCode(t, resp) != "count_mismatch" {
		t.Fatalf("mismatch = %d: %s", resp.StatusCode, resp.Body)
	}
	res = result(h.sendJSON(http.MethodPost, ada, "/api/recordings/holds", `{"hold":true,"q":"server:vm-c","reason":"c","expected_count":2}`))
	if res != (gen.RecordingHoldsResult{Matched: 2, Changed: 2}) {
		t.Fatalf("hold = %+v", res)
	}
	var page gen.SessionPage
	h.do(ada, "/api/sessions?q=held:true").JSON(t, &page)
	if len(page.Items) != 2 {
		t.Errorf("held:true found %d sessions, want 2", len(page.Items))
	}
	h.do(ada, "/api/sessions?q=held:no").JSON(t, &page)
	if len(page.Items) != 1 || page.Items[0].Id != "s1" {
		t.Errorf("held:no found %+v", page.Items)
	}
	res = result(h.sendJSON(http.MethodPost, ada, "/api/recordings/holds",
		`{"hold":false,"from":"2026-01-01T00:00:00Z","to":"2027-01-01T00:00:00Z","reason":"settled","expected_count":2}`))
	if res != (gen.RecordingHoldsResult{Matched: 2, Changed: 2}) {
		t.Fatalf("release = %+v", res)
	}
	for _, tc := range []struct {
		body   string
		status int
		code   string
	}{
		{`{"hold":true,"reason":"x","expected_count":1}`, http.StatusBadRequest, "bad_request"},
		{`{"hold":true,"q":"server:vm-c","reason":"x"}`, http.StatusBadRequest, "bad_request"},
		{`{"hold":true,"q":"(","reason":"x","dry_run":true}`, http.StatusBadRequest, "bad_request"},
		{`{"hold":true,"q":"   ","reason":"x","dry_run":true}`, http.StatusBadRequest, "bad_request"},
		{`{"hold":true,"q":"()","reason":"x","dry_run":true}`, http.StatusBadRequest, "bad_request"},
		{`{"hold":true,"q":"server:vm-c","dry_run":true}`, http.StatusOK, ""},
		{`{"hold":true,"q":"server:vm-c","expected_count":2}`, http.StatusBadRequest, "bad_request"},
		{`{"hold":true,"q":"server:vm-c","reason":"x","expected_count":2,"extra":1}`, http.StatusBadRequest, "bad_request"},
	} {
		resp := h.sendJSON(http.MethodPost, ada, "/api/recordings/holds", tc.body)
		if resp.StatusCode != tc.status || (tc.code != "" && errorCode(t, resp) != tc.code) {
			t.Errorf("%s = %d: %s", tc.body, resp.StatusCode, resp.Body)
		}
	}
}

func TestHoldAPIRefusals(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	for _, tc := range []struct {
		method, path, body string
		headers            []string
		status             int
	}{
		{http.MethodPut, "/api/recordings/r-s1/hold", `{"reason":`, nil, http.StatusBadRequest},
		{http.MethodDelete, "/api/recordings/r-s1/hold", `{"reason":`, nil, http.StatusBadRequest},
		{http.MethodPost, "/api/recordings/holds", `{"hold":`, nil, http.StatusBadRequest},
		// A token limited to other servers doesn't reach the recording.
		{http.MethodPut, "/api/recordings/r-s1/hold", `{"reason":"x"}`, []string{"X-Test-Servers", "vm-c"}, http.StatusNotFound},
		{http.MethodDelete, "/api/recordings/r-s1/hold", `{"reason":"x"}`, []string{"X-Test-Servers", "vm-c"}, http.StatusNotFound},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test-User", ada)
		for i := 0; i+1 < len(tc.headers); i += 2 {
			req.Header.Set(tc.headers[i], tc.headers[i+1])
		}
		if resp := h.v.Serve(t, h.h, req); resp.StatusCode != tc.status {
			t.Errorf("%s %s %s = %d: %s", tc.method, tc.path, tc.body, resp.StatusCode, resp.Body)
		}
	}
	// More than 10,000 recordings to change.
	h.exec(`WITH RECURSIVE n(v) AS (SELECT 1 UNION ALL SELECT v + 1 FROM n WHERE v < 10000)
		INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, kind, path, pty, started_at)
		SELECT 'b' || v, 100 + v, 'vm', 'vm-b', 'vm-b', ?, 'ssh', 'gateway', 1, ? FROM n`, bob, start)
	h.exec(`WITH RECURSIVE n(v) AS (SELECT 1 UNION ALL SELECT v + 1 FROM n WHERE v < 10000)
		INSERT INTO recordings (id, session_id, policy, state) SELECT 'rb' || v, 'b' || v, 'output', 'local' FROM n`)
	resp := h.sendJSON(http.MethodPost, ada, "/api/recordings/holds", `{"hold":true,"q":"server:vm-b","dry_run":true}`)
	if resp.StatusCode != http.StatusConflict || errorCode(t, resp) != "too_many" {
		t.Errorf("too many = %d: %s", resp.StatusCode, resp.Body)
	}
}
