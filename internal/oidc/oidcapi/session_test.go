package oidcapi_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/oidc/oidcapi"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/secretstores"
)

// session is the tests' stores with a stored credential: "legacy" for
// every server, "private-legacy" for vm1 only, "broken" whose
// credential can't be opened, "refusing" whose store refuses the login,
// "boom" whose lookup fails, and "aws" for vm1, which answers a set of
// AWS credentials.
func (e *env) session(_ context.Context, srv oidcapi.Server, name string) (secrets.StoreSession, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if want, ok := e.servers[srv.ID]; !ok || want.User != srv.User || want.Template != srv.Template {
		return secrets.StoreSession{}, errors.New("the session was given another server than the lookup found")
	}
	exp := e.clock.Now().Add(15 * time.Minute)
	switch {
	case name == "legacy" || (name == "private-legacy" && srv.ID == "vm1"):
		return secrets.StoreSession{Kind: secrets.SessionVault, Token: "vault-session-" + srv.User, ExpiresAt: exp}, nil
	case name == "aws-legacy" && srv.ID == "vm1":
		return secrets.StoreSession{Kind: secrets.SessionAWS, AccessKeyID: "ASIA", SecretAccessKey: "sk", SessionToken: "st", ExpiresAt: exp}, nil
	case name == "broken":
		return secrets.StoreSession{}, secretstores.ErrCredentialUnreadable
	case name == "refusing":
		return secrets.StoreSession{}, &secretstores.LoginError{Err: &secrets.Error{Op: "logging in to Vault with the AppRole", Status: 403}}
	case name == "unreachable":
		return secrets.StoreSession{}, &secretstores.LoginError{Err: errors.New("logging in to Vault with the AppRole: reaching vault.internal: connection refused")}
	case name == "boom":
		return secrets.StoreSession{}, errors.New("stores are gone")
	}
	return secrets.StoreSession{}, oidcapi.ErrUnknownStore
}

func (e *env) storeSession(t *testing.T, c *http.Client, body any) apitest.Response {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+"/agent/store-session", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	return e.api.Send(t, c, req)
}

func TestStoreSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true, true)
	agent := e.agent(t, "vm1")
	resp := e.storeSession(t, agent, map[string]string{"store": "legacy"})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("session = %d %s", resp.StatusCode, resp.Body)
	}
	var out gen.AgentStoreSession
	resp.JSON(t, &out)
	if out.Kind != gen.AgentStoreSessionKindVaultToken || out.Token == nil || *out.Token != "vault-session-jose" || out.AccessKeyId != nil ||
		!out.ExpiresAt.Equal(e.clock.Now().Add(15*time.Minute)) {
		t.Errorf("session = %+v", out)
	}
	resp = e.storeSession(t, agent, map[string]string{"store": "aws-legacy"})
	out = gen.AgentStoreSession{}
	resp.JSON(t, &out)
	if out.Kind != gen.AgentStoreSessionKindAWS || out.AccessKeyId == nil || *out.SessionToken != "st" || out.Token != nil {
		t.Errorf("aws session = %+v", out)
	}
	// Each session is audited with its store, user and expiry, never
	// the session.
	var n int
	var details string
	if err := e.st.ReadDB().QueryRowContext(t.Context(), `SELECT count(*), max(details) FROM audit_events
		WHERE action = ? AND outcome = 'success'`, oidcapi.SessionAction).Scan(&n, &details); err != nil {
		t.Fatal(err)
	}
	if n != 2 || !strings.Contains(details, `"user":"jose"`) || !strings.Contains(details, `"store"`) ||
		strings.Contains(details, "vault-session") || strings.Contains(details, `"sk"`) {
		t.Errorf("%d entries, details %s", n, details)
	}
}

func TestStoreSessionRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true, true)
	agent := e.agent(t, "vm1")
	e.servers["vm3"] = oidcapi.Server{User: "ann", Template: "t"}
	vm2 := e.agent(t, "vm2")
	for _, tc := range []struct {
		name string
		c    *http.Client
		body any
		code int
		err  string
	}{
		{"no store", agent, map[string]string{}, http.StatusBadRequest, "bad_request"},
		{"long store", agent, map[string]string{"store": strings.Repeat("a", 129)}, http.StatusBadRequest, "bad_request"},
		{"unknown field", agent, map[string]string{"store": "legacy", "audience": "x"}, http.StatusBadRequest, "bad_request"},
		{"unknown store", agent, map[string]string{"store": "gcp"}, http.StatusNotFound, "unknown_store"},
		// A federated store has no session, and reads as one that
		// doesn't exist.
		{"a federated store", agent, map[string]string{"store": "vault"}, http.StatusNotFound, "unknown_store"},
		{"another server's store", e.agent(t, "vm3"), map[string]string{"store": "private-legacy"}, http.StatusNotFound, "unknown_store"},
		{"unknown server, unknown store", vm2, map[string]string{"store": "gcp"}, http.StatusNotFound, "unknown_server"},
		{"a host", e.hostAgent(t, "h1"), map[string]string{"store": "legacy"}, http.StatusForbidden, "not_a_server"},
		{"unknown server", vm2, map[string]string{"store": "legacy"}, http.StatusNotFound, "unknown_server"},
		{"unreadable credential", agent, map[string]string{"store": "broken"}, http.StatusServiceUnavailable, "credential_unreadable"},
		{"refused login", agent, map[string]string{"store": "refusing"}, http.StatusBadGateway, "store_login_failed"},
	} {
		resp := e.storeSession(t, tc.c, tc.body)
		if resp.StatusCode != tc.code || code(t, resp) != tc.err {
			t.Errorf("%s: %d %s, want %d %s", tc.name, resp.StatusCode, resp.Body, tc.code, tc.err)
		}
	}
	// The refused login says what was asked and the status.
	resp := e.storeSession(t, agent, map[string]string{"store": "refusing"})
	if !bytes.Contains(resp.Body, []byte("AppRole: the store answered 403")) {
		t.Errorf("refused login = %s", resp.Body)
	}
	// Without a certificate the gate refuses.
	b, _ := json.Marshal(map[string]string{"store": "legacy"})
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+"/agent/store-session", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp = e.api.Send(t, &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.pki.CertPool(),
		MinVersion: tls.VersionTLS13}}}, req)
	if resp.StatusCode != http.StatusUnauthorized || code(t, resp) != "certificate_required" {
		t.Errorf("no certificate = %d %s", resp.StatusCode, resp.Body)
	}
	// Refusals are audited under the action, each once.
	e.rec.Flush()
	var n int
	if err := e.st.ReadDB().QueryRowContext(t.Context(), `SELECT coalesce(sum(repeat_count), 0) FROM audit_events WHERE action = ? AND outcome = 'failure'`,
		oidcapi.SessionAction).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 12 {
		t.Errorf("%d refusals audited, want 12", n)
	}
}

func TestStoreSessionFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true, true)
	agent := e.agent(t, "vm1")
	resp := e.storeSession(t, agent, map[string]string{"store": "boom"})
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(e.logs.String(), "stores are gone") {
		t.Errorf("session failure = %d %s", resp.StatusCode, resp.Body)
	}
	// A login that didn't get an answer tells the agent no more than
	// that; the server's log has the error.
	resp = e.storeSession(t, agent, map[string]string{"store": "unreachable"})
	if resp.StatusCode != http.StatusBadGateway || bytes.Contains(resp.Body, []byte("vault.internal")) ||
		!bytes.Contains(resp.Body, []byte("unreachable")) || !strings.Contains(e.logs.String(), "vault.internal: connection refused") {
		t.Errorf("unreachable = %d %s", resp.StatusCode, resp.Body)
	}
	e.mu.Lock()
	e.lookupErr = errors.New("database is gone")
	e.mu.Unlock()
	resp = e.storeSession(t, agent, map[string]string{"store": "legacy"})
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(e.logs.String(), "database is gone") {
		t.Errorf("lookup failure = %d %s", resp.StatusCode, resp.Body)
	}
}

func TestStoreSessionAuditFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true, true)
	agent := e.agent(t, "vm1")
	if _, err := e.st.DB().ExecContext(t.Context(), `CREATE TRIGGER no_session BEFORE INSERT ON audit_events
		WHEN NEW.action = 'secret_store.session' AND NEW.outcome = 'success' BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	resp := e.storeSession(t, agent, map[string]string{"store": "legacy"})
	if resp.StatusCode != http.StatusInternalServerError || bytes.Contains(resp.Body, []byte("vault-session")) {
		t.Errorf("audit failure = %d %s", resp.StatusCode, resp.Body)
	}
}

func TestStoreSessionWithoutLookups(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true, false)
	resp := e.storeSession(t, e.agent(t, "vm1"), map[string]string{"store": "legacy"})
	if resp.StatusCode != http.StatusNotFound || code(t, resp) != "unknown_store" {
		t.Errorf("store-session without stores = %d %s", resp.StatusCode, resp.Body)
	}
}

// TestStoreSessionRateLimit: sessions and identity tokens share an
// agent's allowance, and a login is counted before it is tried.
func TestStoreSessionRateLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true, true)
	agent := e.agent(t, "vm1")
	for i := range oidcapi.RateLimit / 2 {
		if resp := e.storeSession(t, agent, map[string]string{"store": "refusing"}); resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("session %d = %d %s", i, resp.StatusCode, resp.Body)
		}
	}
	for i := range oidcapi.RateLimit - oidcapi.RateLimit/2 {
		if resp := e.token(t, agent, map[string]string{"store": "vault"}); resp.StatusCode != http.StatusOK {
			t.Fatalf("token %d = %d %s", i, resp.StatusCode, resp.Body)
		}
	}
	e.clock.Advance(20 * time.Second)
	resp := e.storeSession(t, agent, map[string]string{"store": "legacy"})
	if resp.StatusCode != http.StatusTooManyRequests || code(t, resp) != "rate_limited" || resp.Header.Get("Retry-After") != "40" {
		t.Fatalf("over the limit = %d %s %v", resp.StatusCode, resp.Body, resp.Header)
	}
	e.clock.Advance(40 * time.Second)
	if resp := e.storeSession(t, agent, map[string]string{"store": "legacy"}); resp.StatusCode != http.StatusOK {
		t.Errorf("after the window = %d %s", resp.StatusCode, resp.Body)
	}
}
