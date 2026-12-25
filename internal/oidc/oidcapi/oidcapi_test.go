package oidcapi_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/oidc"
	"github.com/josegonzalez/tidepool/internal/oidc/oidcapi"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

type env struct {
	st    *store.Store
	rec   *audit.Recorder
	clock *clock.Fake
	pki   *pki.PKI
	svc   *enroll.Service
	srv   *server.Server
	url   string
	api   *apitest.Validator
	logs  *logtest.Buffer

	mu        sync.Mutex
	publicURL string
	servers   map[string]oidcapi.Server
	lookupErr error
	storeErr  error
}

// stores are the secret stores the tests know, by name. Only vm1 uses
// "private".
var stores = map[string]string{"aws": "sts.amazonaws.com", "vault": "vault", "private": "private"}

func (e *env) store(_ context.Context, srv oidcapi.Server, name string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.storeErr != nil {
		return "", e.storeErr
	}
	if want, ok := e.servers[srv.ID]; !ok || want.User != srv.User || want.Template != srv.Template {
		return "", errors.New("the store lookup was given another server than the lookup found")
	}
	a, ok := stores[name]
	if !ok || (name == "private" && srv.ID != "vm1") {
		return "", oidcapi.ErrUnknownStore
	}
	return a, nil
}

func (e *env) issuerURL() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.publicURL
}

func (e *env) setPublicURL(u string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.publicURL = u
}

func (e *env) lookup(_ context.Context, id string) (oidcapi.Server, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lookupErr != nil {
		return oidcapi.Server{}, e.lookupErr
	}
	s, ok := e.servers[id]
	if !ok {
		return oidcapi.Server{}, oidcapi.ErrUnknownServer
	}
	return s, nil
}

// newEnv wires the routes as commands/server.go does: the documents on
// the main router behind sign-in's middleware, and the token on the
// agent listener behind the audit log and the agent gate, served over
// real TLS. The clock starts now, since the client checks the
// listener's certificate against the real time.
func newEnv(t *testing.T, servers, withStores bool) *env {
	t.Helper()
	e := &env{st: storetest.New(t), clock: clock.NewFake(time.Now().Truncate(time.Second)), api: apitest.New(t),
		logs: &logtest.Buffer{}, publicURL: "https://tidepool.example.com",
		servers: map[string]oidcapi.Server{"vm1": {User: "jose", Template: "go-dev"}}}
	logger := slog.New(slog.NewJSONHandler(e.logs, nil))
	e.rec = audit.New(audit.Options{Store: e.st, Clock: e.clock, Logger: logger})
	var err error
	e.pki, err = pki.Load(t.Context(), pki.Options{Source: pkitest.Keys(t), Store: e.st, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = enroll.New(enroll.Options{Store: e.st, Recorder: e.rec, PKI: e.pki, Clock: e.clock, Logger: logger})
	iss, err := oidc.New(oidc.Options{Key: e.pki.OIDCSigner(), Issuer: e.issuerURL, Recorder: e.rec, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	opts := oidcapi.Options{Issuer: iss, Logger: logger, Clock: e.clock}
	if servers {
		opts.Lookup = e.lookup
	}
	if withStores {
		opts.Stores, opts.Sessions, opts.Recorder = e.store, e.session, e.rec
	}
	cfg := config.Default()
	authSvc, err := auth.New(t.Context(), auth.Options{Store: e.st, Recorder: e.rec, Config: func() *config.Config { return cfg },
		Clock: e.clock, Logger: logger, HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	e.srv = server.New(server.Options{Config: func() *config.Config { return cfg }, Logger: logger, Clock: e.clock,
		Registry:   prometheus.NewRegistry(),
		Middleware: []func(http.Handler) http.Handler{authSvc.Middleware},
		Mount:      oidcapi.Mount(opts),
		AgentMiddleware: []func(http.Handler) http.Handler{
			e.rec.Middleware(audit.MiddlewareOptions{
				ClientIP:  func(r *http.Request) string { return server.ClientIP(r, config.AuthProxy{}) },
				RequestID: server.RequestID,
			}),
			authSvc.AgentGate(enrollapi.Authenticator(e.svc)),
		},
		MountAgent: func(r chi.Router) {
			enrollapi.Mount(enrollapi.Options{Service: e.svc, Logger: logger, Clock: e.clock})(r)
			oidcapi.MountAgent(opts)(r)
		},
	})
	ts := httptest.NewUnstartedServer(e.srv.AgentHandler())
	tlsCfg, err := e.pki.AgentTLSConfig("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ts.Listener = tls.NewListener(ts.Listener, tlsCfg)
	ts.Start()
	t.Cleanup(ts.Close)
	e.url = strings.Replace(ts.URL, "http://", "https://", 1)
	return e
}

func (e *env) get(t *testing.T, path string) apitest.Response {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
	return e.api.Serve(t, e.srv.Handler(), req)
}

// agent joins as the server id and returns a client presenting its
// certificate.
func (e *env) agent(t *testing.T, id string) *http.Client {
	t.Helper()
	v, _, err := e.svc.CreateToken(audit.WithActor(context.Background(), audit.System), enroll.NewToken{Kind: pki.KindVM, TargetID: id})
	if err != nil {
		t.Fatal(err)
	}
	k, csr := newCSR(t)
	en, err := e.svc.Join(t.Context(), v, csr)
	if err != nil {
		t.Fatal(err)
	}
	return e.client(k, en.Cert.PEM)
}

// hostAgent returns a client presenting a host's certificate, made as
// host enrollment (M11.1) will.
func (e *env) hostAgent(t *testing.T, id string) *http.Client {
	t.Helper()
	k, csr := newCSR(t)
	c, err := e.pki.IssueAgent(pki.Identity{Kind: pki.KindHost, ID: id}, csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().ExecContext(t.Context(), `INSERT INTO agent_certs (serial, agent_kind, agent_id, not_before, not_after,
		issued_at) VALUES (?, 'host', ?, ?, ?, ?)`, c.Serial, id, c.NotBefore, c.NotAfter, e.clock.Now()); err != nil {
		t.Fatal(err)
	}
	return e.client(k, c.PEM)
}

func newCSR(t *testing.T) (*ecdsa.PrivateKey, *x509.CertificateRequest) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return k, csr
}

func (e *env) client(k *ecdsa.PrivateKey, certPEM []byte) *http.Client {
	b, _ := pem.Decode(certPEM)
	cfg := &tls.Config{RootCAs: e.pki.CertPool(), MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{b.Bytes}, PrivateKey: k}}}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}

func (e *env) token(t *testing.T, c *http.Client, body any) apitest.Response {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+"/agent/identity-token", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	return e.api.Send(t, c, req)
}

func code(t *testing.T, r apitest.Response) string {
	t.Helper()
	var e gen.Error
	r.JSON(t, &e)
	return e.Error.Code
}

// TestTokenVerifiesAgainstPublishedKeys is the secret store's view:
// fetch the discovery document, follow jwks_uri, and verify the token
// the agent got with the key its kid names.
func TestTokenVerifiesAgainstPublishedKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true, true)
	resp := e.token(t, e.agent(t, "vm1"), map[string]string{"store": "aws"})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("identity-token = %d %s", resp.StatusCode, resp.Body)
	}
	var tok gen.AgentIdentityToken
	resp.JSON(t, &tok)
	if !tok.ExpiresAt.Equal(e.clock.Now().Add(oidc.TokenLifetime)) {
		t.Errorf("expires_at = %v", tok.ExpiresAt)
	}

	resp = e.get(t, oidc.DiscoveryPath)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != oidcapi.CacheControl {
		t.Fatalf("discovery = %d %v", resp.StatusCode, resp.Header)
	}
	var d gen.OIDCDiscovery
	resp.JSON(t, &d)
	if d.Issuer != "https://tidepool.example.com" || d.JwksUri != "https://tidepool.example.com/oidc/jwks" {
		t.Errorf("discovery = %+v", d)
	}
	resp = e.get(t, strings.TrimPrefix(d.JwksUri, d.Issuer))
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != oidcapi.CacheControl {
		t.Fatalf("jwks = %d", resp.StatusCode)
	}
	var set oidc.JWKS
	resp.JSON(t, &set)
	// The kid is the key's fingerprint, as pki_keys records it.
	var fp string
	if err := e.st.ReadDB().QueryRowContext(t.Context(), `SELECT fingerprint FROM pki_keys WHERE name = ?`, pki.OIDCKey).Scan(&fp); err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 1 || set.Keys[0].Kid != fp {
		t.Errorf("keys = %+v, want the kid %s", set.Keys, fp)
	}
	claims, err := oidc.Verify(set, tok.Token, e.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	// A verifier that shares no code with the issuer agrees.
	if byHand := verifyByHand(t, resp.Body, tok.Token); byHand["jti"] != claims["jti"] || byHand["sub"] != "vm:vm1" {
		t.Errorf("verified by hand: %v", byHand)
	}
	for k, v := range map[string]string{"iss": d.Issuer, "sub": "vm:vm1", "aud": "sts.amazonaws.com",
		"user": "jose", "template": "go-dev", "vm": "vm1", "store": "aws"} {
		if claims[k] != v {
			t.Errorf("claim %s = %v, want %s", k, claims[k], v)
		}
	}

	// AWS reads the user and the template as session tags (§7.19.3).
	tags, _ := json.Marshal(claims[oidc.ClaimAWSTags])
	if string(tags) != `{"principal_tags":{"template":["go-dev"],"user":["jose"]},"transitive_tag_keys":["template","user"]}` {
		t.Errorf("session tags = %s", tags)
	}

	// The issuance is audited as the agent, without the token.
	e.rec.Flush()
	var action, outcome, actor, target, details string
	if err := e.st.ReadDB().QueryRowContext(t.Context(), `SELECT action, outcome, actor_name, target_type || '/' || target_id,
		coalesce(details, '') FROM audit_events WHERE action = ?`, oidc.IssueAction).Scan(&action, &outcome, &actor, &target, &details); err != nil {
		t.Fatal(err)
	}
	if outcome != "success" || actor != "vm:vm1" || target != "vm/vm1" || !strings.Contains(details, claims["jti"].(string)) || !strings.Contains(details, `"store":"aws"`) {
		t.Errorf("entry = %s %s by %s on %s: %s", action, outcome, actor, target, details)
	}
	sig := tok.Token[strings.LastIndex(tok.Token, ".")+1:]
	if strings.Contains(details, sig) || strings.Contains(e.logs.String(), sig) {
		t.Error("the token reached the audit log or the server log")
	}
}

func TestDocumentsWithoutPublicURL(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true, true)
	e.setPublicURL("")
	for _, p := range []string{oidc.DiscoveryPath, oidc.JWKSPath} {
		resp := e.get(t, p)
		if resp.StatusCode != http.StatusNotFound || resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s = %d %v", p, resp.StatusCode, resp.Header)
		}
	}
	resp := e.token(t, e.agent(t, "vm1"), map[string]string{"store": "vault"})
	if resp.StatusCode != http.StatusServiceUnavailable || code(t, resp) != "issuer_unset" {
		t.Errorf("identity-token = %d %s", resp.StatusCode, resp.Body)
	}
	// A reloaded public_url applies at once.
	e.setPublicURL("https://new.example.com/")
	var d gen.OIDCDiscovery
	e.get(t, oidc.DiscoveryPath).JSON(t, &d)
	if d.Issuer != "https://new.example.com" {
		t.Errorf("issuer = %q", d.Issuer)
	}
}

func TestIdentityTokenRefusals(t *testing.T) {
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
		{"unknown field", agent, map[string]string{"store": "vault", "audience": "x"}, http.StatusBadRequest, "bad_request"},
		{"unknown store", agent, map[string]string{"store": "gcp"}, http.StatusNotFound, "unknown_store"},
		{"another server's store", e.agent(t, "vm3"), map[string]string{"store": "private"}, http.StatusNotFound, "unknown_store"},
		{"multibyte store at the limit", agent, map[string]string{"store": strings.Repeat("é", 128)}, http.StatusNotFound, "unknown_store"},
		// The server is checked first, so an unknown server can't learn
		// which stores exist.
		{"unknown server, unknown store", vm2, map[string]string{"store": "gcp"}, http.StatusNotFound, "unknown_server"},
		{"a host", e.hostAgent(t, "h1"), map[string]string{"store": "vault"}, http.StatusForbidden, "not_a_server"},
		{"unknown server", vm2, map[string]string{"store": "vault"}, http.StatusNotFound, "unknown_server"},
	} {
		resp := e.token(t, tc.c, tc.body)
		if resp.StatusCode != tc.code || code(t, resp) != tc.err {
			t.Errorf("%s: %d %s, want %d %s", tc.name, resp.StatusCode, resp.Body, tc.code, tc.err)
		}
	}
	// Without a certificate the gate refuses.
	b, _ := json.Marshal(map[string]string{"store": "vault"})
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+"/agent/identity-token", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp := e.api.Send(t, &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.pki.CertPool(),
		MinVersion: tls.VersionTLS13}}}, req)
	if resp.StatusCode != http.StatusUnauthorized || code(t, resp) != "certificate_required" {
		t.Errorf("no certificate = %d %s", resp.StatusCode, resp.Body)
	}

	// Refusals are audited under the action, each once.
	e.rec.Flush()
	var n int
	if err := e.st.ReadDB().QueryRowContext(t.Context(), `SELECT coalesce(sum(repeat_count), 0) FROM audit_events WHERE action = ? AND outcome = 'failure'`,
		oidc.IssueAction).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 9 {
		t.Errorf("%d refusals audited, want 9", n)
	}
}

func TestIdentityTokenLookupFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true, true)
	e.mu.Lock()
	e.lookupErr = errors.New("database is gone")
	e.mu.Unlock()
	resp := e.token(t, e.agent(t, "vm1"), map[string]string{"store": "vault"})
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(e.logs.String(), "database is gone") {
		t.Errorf("lookup failure = %d %s", resp.StatusCode, resp.Body)
	}
}

func TestIdentityTokenAuditFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true, true)
	agent := e.agent(t, "vm1")
	// The certificate check reads the database and the entry writes it,
	// so a trigger refuses only the entry.
	if _, err := e.st.DB().ExecContext(t.Context(), `CREATE TRIGGER no_issue BEFORE INSERT ON audit_events
		WHEN NEW.action = 'oidc_token.issue' AND NEW.outcome = 'success' BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	resp := e.token(t, agent, map[string]string{"store": "vault"})
	if resp.StatusCode != http.StatusInternalServerError || bytes.Contains(resp.Body, []byte("token\"")) {
		t.Errorf("audit failure = %d %s", resp.StatusCode, resp.Body)
	}
}

func TestIdentityTokenStoreLookupFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true, true)
	e.mu.Lock()
	e.storeErr = errors.New("stores are gone")
	e.mu.Unlock()
	resp := e.token(t, e.agent(t, "vm1"), map[string]string{"store": "vault"})
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(e.logs.String(), "stores are gone") {
		t.Errorf("store lookup failure = %d %s", resp.StatusCode, resp.Body)
	}
}

// TestIdentityTokenWithoutLookups is the server as wired before #39 and
// #68: no server and no store is known.
func TestIdentityTokenWithoutLookups(t *testing.T) {
	t.Parallel()
	e := newEnv(t, false, false)
	resp := e.token(t, e.agent(t, "vm1"), map[string]string{"store": "vault"})
	if resp.StatusCode != http.StatusNotFound || code(t, resp) != "unknown_server" {
		t.Errorf("identity-token = %d %s", resp.StatusCode, resp.Body)
	}
	// With servers but no stores, as when #39 lands before #68.
	e = newEnv(t, true, false)
	resp = e.token(t, e.agent(t, "vm1"), map[string]string{"store": "vault"})
	if resp.StatusCode != http.StatusNotFound || code(t, resp) != "unknown_store" {
		t.Errorf("identity-token without stores = %d %s", resp.StatusCode, resp.Body)
	}
}

func TestIdentityTokenRateLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true, true)
	agent := e.agent(t, "vm1")
	// Refused requests don't count.
	for range oidcapi.RateLimit + 5 {
		if resp := e.token(t, agent, map[string]string{"store": "gcp"}); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("unknown store = %d", resp.StatusCode)
		}
	}
	for i := range oidcapi.RateLimit {
		if resp := e.token(t, agent, map[string]string{"store": "vault"}); resp.StatusCode != http.StatusOK {
			t.Fatalf("token %d = %d %s", i, resp.StatusCode, resp.Body)
		}
	}
	e.clock.Advance(20 * time.Second)
	resp := e.token(t, agent, map[string]string{"store": "vault"})
	if resp.StatusCode != http.StatusTooManyRequests || code(t, resp) != "rate_limited" || resp.Header.Get("Retry-After") != "40" {
		t.Fatalf("over the limit = %d %s %v", resp.StatusCode, resp.Body, resp.Header)
	}
	// Another server has its own window.
	e.mu.Lock()
	e.servers["vm3"] = oidcapi.Server{User: "ann", Template: "t"}
	e.mu.Unlock()
	if resp := e.token(t, e.agent(t, "vm3"), map[string]string{"store": "vault"}); resp.StatusCode != http.StatusOK {
		t.Errorf("another server = %d", resp.StatusCode)
	}
	e.clock.Advance(40 * time.Second)
	if resp := e.token(t, agent, map[string]string{"store": "vault"}); resp.StatusCode != http.StatusOK {
		t.Errorf("after the window = %d %s", resp.StatusCode, resp.Body)
	}
}

// verifyByHand checks a token against a JWKS document with nothing but
// the standard library, as a secret store would: the header's kid picks
// the key, and the signature is RSASSA-PKCS1-v1_5 with SHA-256 over the
// first two parts. It returns the claims.
func verifyByHand(t *testing.T, jwksJSON []byte, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	dec := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("decoding %q: %v", s, err)
		}
		return b
	}
	var header map[string]string
	if err := json.Unmarshal(dec(parts[0]), &header); err != nil || header["alg"] != "RS256" || header["typ"] != "JWT" {
		t.Fatalf("header = %v, %v", header, err)
	}
	var doc struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(jwksJSON, &doc); err != nil {
		t.Fatal(err)
	}
	var key *rsa.PublicKey
	for _, k := range doc.Keys {
		if k["kid"] == header["kid"] && k["kty"] == "RSA" && k["alg"] == "RS256" && k["use"] == "sig" {
			key = &rsa.PublicKey{N: new(big.Int).SetBytes(dec(k["n"])), E: int(new(big.Int).SetBytes(dec(k["e"])).Int64())}
		}
	}
	if key == nil {
		t.Fatalf("no key %q in %s", header["kid"], jwksJSON)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], dec(parts[2])); err != nil {
		t.Fatalf("signature: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(dec(parts[1]), &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}
