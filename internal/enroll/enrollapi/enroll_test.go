package enrollapi_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// names enrolls each host under its own name, but "taken" and "-bad".
type names struct{}

func (names) EnrollHostTx(_ context.Context, _ *sql.Tx, _ enroll.Token, f enroll.HostFacts) (enroll.EnrolledHost, error) {
	switch f.Name {
	case "taken":
		return enroll.EnrolledHost{}, enroll.ErrHostNameTaken
	case "taken-token":
		return enroll.EnrolledHost{}, enroll.ErrTokenNameTaken
	case "-bad":
		return enroll.EnrolledHost{}, enroll.ErrHostName
	}
	return enroll.EnrolledHost{ID: f.Name, Name: f.Name}, nil
}

func TestEnroll(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.client(nil)
	k := newKey(t)
	tok := e.token(t, pki.KindHost, "")
	body := func(tok, name, csr string) gen.AgentEnrollRequest {
		return gen.AgentEnrollRequest{Token: tok, Csr: csr, Name: name, Os: "linux", Arch: "arm64", Hostname: name}
	}
	other := "h2"
	const maxAccounts = 2000
	many := make([]gen.AgentMadeAccount, maxAccounts+1)
	for _, tc := range []struct {
		body any
		code int
		err  string
	}{
		{body("tpj_nope", "web1", k.csr), http.StatusUnauthorized, "invalid_token"},
		{body(e.token(t, pki.KindVM, "vm1"), "web1", k.csr), http.StatusConflict, "token_kind"},
		{body(tok, "taken", k.csr), http.StatusConflict, "name_taken"},
		{body(tok, "taken-token", k.csr), http.StatusConflict, "token_name_taken"},
		{gen.AgentEnrollRequest{Token: tok, Csr: k.csr, Name: "web1", HostId: &other}, http.StatusConflict, "already_enrolled"},
		{body(tok, "-bad", k.csr), http.StatusBadRequest, "invalid_name"},
		{body(tok, "web1", "nope"), http.StatusBadRequest, "invalid_csr"},
		{gen.AgentEnrollRequest{Token: tok, Csr: k.csr, Name: "web1", Accounts: &many}, http.StatusBadRequest, "bad_request"},
		{map[string]any{"token": 1}, http.StatusBadRequest, "bad_request"},
	} {
		if resp := e.post(t, c, "/agent/enroll", tc.body); resp.StatusCode != tc.code || code(t, resp) != tc.err {
			t.Errorf("enroll %v = %d %s", tc.body, resp.StatusCode, resp.Body)
		}
	}
	// As many as there may be fit, at their longest.
	many = many[:maxAccounts]
	for i := range many {
		many[i] = gen.AgentMadeAccount{Login: strings.Repeat("a", 28) + strconv.Itoa(1000+i%9000), Uid: 2147483647}
	}
	enroll := body(tok, "web1", k.csr)
	enroll.Accounts = &many
	resp := e.post(t, c, "/agent/enroll", enroll)
	var cert gen.AgentCertificate
	if resp.StatusCode != http.StatusOK || json.Unmarshal(resp.Body, &cert) != nil || cert.Agent.Kind != "host" || cert.Agent.Id != "web1" || cert.Agent.Name == nil || *cert.Agent.Name != "web1" {
		t.Fatalf("enroll = %d %s", resp.StatusCode, resp.Body)
	}
	// The host's agent renews as a server's does.
	e.clock.Advance(pki.AgentCertLifetime / 2)
	k2 := newKey(t)
	if resp := e.post(t, e.client(k.tls(t, cert)), "/agent/renew", gen.AgentRenewRequest{Csr: k2.csr}); resp.StatusCode != http.StatusOK {
		t.Errorf("renew = %d %s", resp.StatusCode, resp.Body)
	}
	// Refused tokens count against the address, whichever route.
	limited := false
	for range 6 {
		resp := e.post(t, c, "/agent/enroll", body("tpj_nope", "web1", k.csr))
		limited = limited || resp.StatusCode == http.StatusTooManyRequests
	}
	if !limited {
		t.Error("refused tokens are never limited")
	}
	if resp := e.post(t, c, "/agent/join", map[string]string{"token": e.token(t, pki.KindVM, "vm1"), "csr": k.csr}); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("join after refused enrollments = %d", resp.StatusCode)
	}
}
