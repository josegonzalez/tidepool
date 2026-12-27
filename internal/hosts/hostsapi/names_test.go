package hostsapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// agentAPI enrolls a host with the profile web, and returns its id and what
// posts to the agents' routes as its agent.
func (h *harness) agentAPI() (string, func(path, body string, status int, want string)) {
	t := h.t
	t.Helper()
	ctx := audit.WithActor(t.Context(), audit.Actor{Kind: audit.KindUser, ID: "U1"})
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles", `{"name":"web","spec":{}}`, http.StatusCreated)
	joins := enroll.New(enroll.Options{Store: h.st, Recorder: audit.New(audit.Options{Store: h.st, Clock: clock.NewFake(start)}), PKI: h.pki,
		Clock: clock.NewFake(start), Hosts: h.svc})
	h.svc.SetTokens(joins)
	tok, err := h.svc.CreateJoinToken(ctx, hosts.Caller{UserID: "U1", Admin: true}, hosts.NewJoinToken{Profile: "web"})
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	csr, _ := x509.ParseCertificateRequest(der)
	in, err := joins.Enroll(ctx, tok.Value, csr, enroll.HostFacts{Name: "web1", OS: "linux", Arch: "arm64", Hostname: "web1"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(in.Cert.PEM)
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Request-Id", "r1")
			next.ServeHTTP(w, r)
		})
	})
	MountAgent(h.svc, slog.New(slog.DiscardHandler))(r)
	return in.Identity.ID, func(path, body string, status int, want string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req, err := enrollapi.Authenticator(joins)(req, leaf)
		if err != nil {
			t.Fatal(err)
		}
		if got := h.v.Serve(t, r, req); got.StatusCode != status || !strings.Contains(string(got.Body), want) {
			t.Errorf("%s = %d %s; want %d %s", body, got.StatusCode, got.Body, status, want)
		}
	}
}

func TestHostNames(t *testing.T) {
	t.Parallel()
	ok, terr := true, error(nil)
	h := newHarness(t, func(o *hosts.Options) {
		o.TryName = func(context.Context, hosts.Host, string) (bool, error) { return ok, terr }
	})
	id, postTo := h.agentAPI()
	post := func(body string, status int, want string) {
		t.Helper()
		postTo("/agent/host-names", body, status, want)
	}
	show := func(user string) (out gen.Host) {
		t.Helper()
		h.expect(user, http.MethodGet, "/api/hosts/"+id, "", http.StatusOK).JSON(t, &out)
		return out
	}
	post(`{"login":"root"}`, http.StatusOK, `"accepted":true`)
	if got := show("ada"); !*got.CertificateNamesApplied || *got.CertificateNames != gen.HostCertificateNamesLogin || got.CertificateNamesError != nil ||
		!slices.Equal(*got.PrincipalsLines, hosts.PrincipalsLines(got.Id)) {
		t.Errorf("applied = %+v", got)
	}
	terr = errors.New("turned away")
	post(`{"login":"root"}`, http.StatusBadGateway, "host_unanswered")
	terr, ok = nil, false
	post(`{"login":"root"}`, http.StatusOK, `"accepted":false`)
	post(`{}`, http.StatusOK, `"accepted":false`)
	post(`{"problem":"a Match block"}`, http.StatusOK, `"accepted":false`)
	h.perms["vera"] = permissions.Permissions{HostLogins: []permissions.HostLogin{{Labels: permissions.Labels{"os": "*"}, Logins: []string{"x"}}}}
	if a, v := show("ada"), show("vera"); *a.CertificateNamesApplied || *a.CertificateNamesError != "a Match block" || v.CertificateNamesError != nil {
		t.Errorf("not applied = %+v, %+v", a, v)
	}
	for _, body := range []string{`{"login":""}`, `{"login":"a\u0000b"}`, `{"login":"` + strings.Repeat("a", 257) + `"}`} {
		post(body, http.StatusBadRequest, "bad_request")
	}
	post(`[]`, http.StatusBadRequest, "")
	for want, mode := range map[string]string{"unknown_host": "agentless", "accepted": "agent"} {
		if _, err := h.st.DB().Exec(`UPDATE hosts SET mode = ? WHERE id = ?`, mode, id); err != nil {
			t.Fatal(err)
		}
		status := http.StatusOK
		if mode == "agentless" {
			status = http.StatusNotFound
		}
		post(`{"login":"root"}`, status, want)
	}
	if _, err := h.st.DB().Exec(`UPDATE hosts SET mode = 'agent' WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	// Names of its own add nothing to those the agent set.
	ok = true
	post(`{"login":"root"}`, http.StatusOK, `"accepted":true`)
	if got := h.expect("ada", http.MethodPatch, "/api/admin/hosts/"+id, `{"certificate_names":"host"}`, http.StatusConflict); !strings.Contains(string(got.Body), "names_applied") {
		t.Errorf("refused with %s", got.Body)
	}
	// An agent that asks without end is refused, but heard when its host
	// stops taking the name.
	for range 30 {
		_, _, _ = h.svc.NamesCall(t.Context(), id, false)
	}
	post(`{"login":"root"}`, http.StatusTooManyRequests, "rate_limited")
	if _, err := h.st.DB().Exec(`CREATE TRIGGER no BEFORE UPDATE ON hosts BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatal(err)
	}
	post(`{"problem":"x"}`, http.StatusInternalServerError, "internal_error")
}

// What an agentless host's certificates name is part of registering and
// changing it.
func TestCertificateNames(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles", `{"name":"web","spec":{}}`, http.StatusCreated)
	var a, b gen.HostRegistered
	h.expect("ada", http.MethodPost, "/api/hosts", `{"name":"a","address":"10.0.0.5","profile":"web"}`, http.StatusCreated).JSON(t, &a)
	h.expect("ada", http.MethodPost, "/api/hosts", `{"name":"b","address":"10.0.0.6","profile":"web","certificate_names":"login"}`, http.StatusCreated).JSON(t, &b)
	if *a.Host.CertificateNames != "host" || *b.Host.CertificateNames != "login" || a.Host.CertificateNamesApplied != nil ||
		!slices.Equal(*a.Host.PrincipalsLines, hosts.PrincipalsLines(a.Host.Id)) {
		t.Errorf("registered %+v, %+v", a.Host, b.Host)
	}
	var got gen.Host
	h.expect("ada", http.MethodPatch, "/api/admin/hosts/"+b.Host.Id, `{"certificate_names":"host"}`, http.StatusOK).JSON(t, &got)
	if *got.CertificateNames != "host" {
		t.Errorf("changed = %+v", got)
	}
}
