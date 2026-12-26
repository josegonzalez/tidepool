package ui

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
)

func TestServerSecretsRefresh(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	// A server that isn't running offers nothing.
	lacks(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), "Refresh secrets")
	s.running(v)
	expectPage(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), http.StatusOK, "Refresh secrets",
		`action="/vms/`+v.ID+`/secrets/refresh"`, `href="/account/secrets"`, "running ones keep theirs")
	// Another's server offers nothing, even to an admin.
	path := "/vms/" + v.ID + "/secrets/refresh"
	lacks(t, s.send(http.MethodGet, "/vms/"+v.ID, nil, "X-Test-User", "ada"), "Refresh secrets")
	if w := s.send(http.MethodPost, path, url.Values{}, "X-Test-User", "ada"); w.Code != http.StatusForbidden {
		t.Errorf("admin = %d", w.Code)
	}
	// Without a tunnel it says why.
	expectPage(t, s.send(http.MethodPost, path, url.Values{}), http.StatusConflict, "<title>Secrets on brave-otter · Tidepool</title>",
		"data-secrets-error", "The secrets can&#39;t be refreshed", `href="/vms/`+v.ID+`"`)
	var run int64
	answer := vms.DotfilesStarted
	var failure error
	s.SecretsRefresh = func(_ context.Context, _ string, id int64) (vms.AgentAnswer, error) {
		if id == 0 {
			return vms.AgentAnswer{State: vms.DotfilesTaken}, nil
		}
		run = id
		return vms.AgentAnswer{State: answer}, failure
	}
	// A refresh that starts goes back to the server's page, whose
	// progress log shows it.
	expectRedirect(t, s.send(http.MethodPost, path, url.Values{}), "/vms/"+v.ID+"#progress-heading")
	expectPage(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), http.StatusOK, "secrets started: the owner asked to fetch the server&#39;s secrets again")
	expectPage(t, s.send(http.MethodPost, path, url.Values{}), http.StatusConflict, "A secrets refresh is under way on this server")
	if err := s.Service.ReportSecrets(t.Context(), v.ID, vms.SecretsReport{Run: run, Status: vms.StatusSucceeded,
		Detail: "fetched 1 secrets: 1 environment variables, 0 files written\nnpm (store vault)"}); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), http.StatusOK, "secrets succeeded: fetched 1 secrets")
	// Unknown servers and unread forms.
	if w := s.send(http.MethodPost, "/vms/nope/secrets/refresh", url.Values{}); w.Code != http.StatusNotFound {
		t.Errorf("unknown = %d", w.Code)
	}
	if w := s.send(http.MethodPost, path, nil); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("no form = %d", w.Code)
	}
	// The agent's failure says why; past the minute's cap is refused.
	failure = errors.New("its version can't refresh secrets; upgrade it")
	expectPage(t, s.send(http.MethodPost, path, url.Values{}), http.StatusConflict, "upgrade it")
	answer, failure = vms.DotfilesStarted, nil
	for range vms.MaxSecretsRefreshes {
		if w := s.send(http.MethodPost, path, url.Values{}); w.Code == http.StatusSeeOther {
			if err := s.Service.ReportSecrets(t.Context(), v.ID, vms.SecretsReport{Run: run, Status: vms.StatusSucceeded}); err != nil {
				t.Fatal(err)
			}
		}
	}
	expectPage(t, s.send(http.MethodPost, path, url.Values{}), http.StatusTooManyRequests, "too many secrets refreshes")
	// Another failure is the server's.
	s.Clock.Advance(2 * time.Minute)
	s.Store.DB().Exec(`DROP TABLE audit_events`) //nolint:errcheck
	if w := s.send(http.MethodPost, path, url.Values{}); w.Code != http.StatusInternalServerError {
		t.Errorf("broken = %d", w.Code)
	}
}

// TestServerSecretsHealth: the server's page says when its secrets were last
// fetched and how often they are, and warns after three failures in a row,
// as "Needs attention" does.
func TestServerSecretsHealth(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "stale")
	s.running(v)
	page := "/vms/" + v.ID
	lacks(t, s.send(http.MethodGet, page, nil), "data-secrets-fetched")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.Store.DB().Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE template_versions SET spec = json_set(spec, '$.secrets', json('{"refresh_interval":"6h"}'))`)
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, "data-secrets-fetched>not yet<", "every 6h, while the server runs")
	now := s.Clock.Now().UTC()
	exec(`UPDATE vms SET secrets_refreshed_at = ?, secrets_failures = 2, secrets_failing_since = ?, secrets_error = 'HTTP 503' WHERE id = ?`, now, now, v.ID)
	lacks(t, s.send(http.MethodGet, page, nil), "data-secrets-failing")
	lacks(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), "data-failing-secrets")
	exec(`UPDATE vms SET secrets_failures = 3 WHERE id = ?`, v.ID)
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, "data-secrets-failing", "The last 3 scheduled refreshes", "HTTP 503")
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		`data-failing-secrets-server="`+v.ID+`"`, "of bob", "HTTP 503", "3 in a row")
	exec(`UPDATE vms SET template_version = 99 WHERE id = ?`, v.ID)
	if w := s.send(http.MethodGet, page, nil); w.Code != http.StatusInternalServerError {
		t.Errorf("without its template = %d", w.Code)
	}
}
