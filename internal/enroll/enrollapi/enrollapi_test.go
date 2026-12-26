package enrollapi_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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
	url   string
	srv   *server.Server
	tls   *tls.Config
	api   *apitest.Validator
	// gone is whether every host is deregistered, and said what an agent undid.
	gone atomic.Bool
	said atomic.Pointer[enroll.Cleanup]
	logs *logtest.Buffer
}

// newEnv serves the agent listener's router over real TLS, as the
// server does. The clock starts now, since the client checks the
// listener's certificate against the real time.
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{st: storetest.New(t), clock: clock.NewFake(time.Now().Truncate(time.Second)), api: apitest.New(t), logs: &logtest.Buffer{}}
	logger := slog.New(slog.NewJSONHandler(e.logs, nil))
	rec := audit.New(audit.Options{Store: e.st, Clock: e.clock, Logger: logger})
	e.rec = rec
	var err error
	e.pki, err = pki.Load(t.Context(), pki.Options{Source: pkitest.Keys(t), Store: e.st, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = enroll.New(enroll.Options{Store: e.st, Recorder: rec, PKI: e.pki, Clock: e.clock, Logger: logger, Hosts: names{},
		HostGone: func(_ context.Context, _ string, _ time.Time, did *enroll.Cleanup) (bool, bool, error) {
			if did != nil {
				e.said.Store(did)
			}
			return true, e.gone.Load(), nil
		}})
	cfg := config.Default()
	authSvc, err := auth.New(t.Context(), auth.Options{Store: e.st, Recorder: rec, Config: func() *config.Config { return cfg },
		Clock: e.clock, Logger: logger, HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	e.srv = server.New(server.Options{Config: func() *config.Config { return cfg }, Logger: logger, Clock: e.clock,
		Registry: prometheus.NewRegistry(),
		// As commands/server.go wires it: the audit log records each
		// write request once, then the gate checks the certificate.
		AgentMiddleware: []func(http.Handler) http.Handler{
			rec.Middleware(audit.MiddlewareOptions{
				ClientIP:  func(r *http.Request) string { return server.ClientIP(r, config.AuthProxy{}) },
				RequestID: server.RequestID,
			}),
			authSvc.AgentGate(enrollapi.Authenticator(e.svc)),
		},
		MountAgent: enrollapi.Mount(enrollapi.Options{Service: e.svc, Logger: logger, Clock: e.clock}),
	})
	// httptest's StartTLS would add a certificate of its own, which
	// crypto/tls prefers to GetCertificate when the client sends no
	// server name, so the TLS listener is made here, as Serve does.
	ts := httptest.NewUnstartedServer(e.srv.AgentHandler())
	cfg2, err := e.pki.AgentTLSConfig("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	e.tls = cfg2
	ts.Listener = tls.NewListener(ts.Listener, cfg2)
	ts.Start()
	t.Cleanup(ts.Close)
	e.url = strings.Replace(ts.URL, "http://", "https://", 1)
	return e
}

// client returns an HTTP client that trusts the TLS CA and presents
// cert, when given.
func (e *env) client(cert *tls.Certificate) *http.Client {
	cfg := &tls.Config{RootCAs: e.pki.CertPool(), MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}

func (e *env) post(t *testing.T, c *http.Client, path string, body any) apitest.Response {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	return e.api.Send(t, c, req)
}

type agentKey struct {
	key *ecdsa.PrivateKey
	csr string
}

func newKey(t *testing.T) agentKey {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if err != nil {
		t.Fatal(err)
	}
	return agentKey{key: k, csr: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))}
}

func (k agentKey) tls(t *testing.T, c gen.AgentCertificate) *tls.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(c.Certificate))
	return &tls.Certificate{Certificate: [][]byte{b.Bytes}, PrivateKey: k.key}
}

func code(t *testing.T, r apitest.Response) string {
	t.Helper()
	var e gen.Error
	r.JSON(t, &e)
	return e.Error.Code
}

func (e *env) token(t *testing.T, kind, target string) string {
	t.Helper()
	n := enroll.NewToken{Kind: kind, TargetID: target}
	if kind == pki.KindHost {
		n = enroll.NewToken{Kind: kind, ProfileID: "web"}
	}
	v, _, err := e.svc.CreateToken(audit.WithActor(context.Background(), audit.System), n)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestJoinAndRenew(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := newKey(t)
	resp := e.post(t, e.client(nil), "/agent/join", map[string]string{"token": e.token(t, pki.KindVM, "vm1"), "csr": k.csr})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("join = %d %s", resp.StatusCode, resp.Body)
	}
	var c gen.AgentCertificate
	resp.JSON(t, &c)
	if c.Agent.Kind != gen.AgentKindVM || c.Agent.Id != "vm1" || c.Ca != string(e.pki.TLSCAPEM()) ||
		!c.RenewAfter.Equal(c.NotAfter.Add(-12*time.Hour)) {
		t.Errorf("certificate = %+v", c)
	}

	// Renewing takes the certificate.
	k2 := newKey(t)
	agent := e.client(k.tls(t, c))
	resp = e.post(t, agent, "/agent/renew", map[string]string{"csr": k2.csr})
	if resp.StatusCode != http.StatusTooManyRequests || code(t, resp) != "renew_too_soon" || resp.Header.Get("Retry-After") != "60" {
		t.Fatalf("renew at once = %d %s", resp.StatusCode, resp.Body)
	}
	e.clock.Advance(12 * time.Hour)
	resp = e.post(t, agent, "/agent/renew", map[string]string{"csr": k2.csr})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("renew = %d %s", resp.StatusCode, resp.Body)
	}
	var c2 gen.AgentCertificate
	resp.JSON(t, &c2)
	if c2.Serial == c.Serial || c2.Agent.Id != "vm1" {
		t.Errorf("renewed = %+v", c2)
	}
	// The old certificate is revoked; a new connection with it is
	// refused.
	resp = e.post(t, e.client(k.tls(t, c)), "/agent/renew", map[string]string{"csr": k2.csr})
	if resp.StatusCode != http.StatusUnauthorized || code(t, resp) != "invalid_certificate" {
		t.Errorf("renew with the old certificate = %d %s", resp.StatusCode, resp.Body)
	}
	// The new one works.
	e.clock.Advance(time.Hour)
	resp = e.post(t, e.client(k2.tls(t, c2)), "/agent/renew", map[string]string{"csr": newKey(t).csr})
	if resp.StatusCode != http.StatusOK {
		t.Errorf("renew with the new certificate = %d %s", resp.StatusCode, resp.Body)
	}
}

// TestRenewLoopRefused renews in a loop, each time with the newest
// certificate as soon as MinRenewInterval allows: past the burst, a
// renewal is refused with the wait until the next, before its body is
// read and without writing a certificate or an audit entry, and a new
// certificate doesn't start the limit over. Once the wait is over, the
// agent renews again.
func TestRenewLoopRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := newKey(t)
	resp := e.post(t, e.client(nil), "/agent/join", map[string]string{"token": e.token(t, pki.KindVM, "vm1"), "csr": k.csr})
	var c gen.AgentCertificate
	resp.JSON(t, &c)
	for i := range enrollapi.RenewBurst {
		e.clock.Advance(enroll.MinRenewInterval)
		next := newKey(t)
		resp := e.post(t, e.client(k.tls(t, c)), "/agent/renew", map[string]string{"csr": next.csr})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("renewal %d = %d %s", i+1, resp.StatusCode, resp.Body)
		}
		resp.JSON(t, &c)
		k = next
	}
	before := e.count(t, `SELECT count(*) FROM agent_certs`) + e.count(t, `SELECT count(*) FROM audit_events`)
	e.clock.Advance(enroll.MinRenewInterval)
	agent := e.client(k.tls(t, c))
	// A body that isn't JSON isn't read: the refusal comes first.
	resp = e.post(t, agent, "/agent/renew", "nope")
	// Three tokens taken a minute apart, and a minute more: 0.05 of one
	// is there, so 57 minutes are left.
	if resp.StatusCode != http.StatusTooManyRequests || code(t, resp) != "renew_rate_limited" ||
		resp.Header.Get("Retry-After") != "3420" || !resp.Close {
		t.Fatalf("renewal past the burst = %d %s %v", resp.StatusCode, resp.Body, resp.Header)
	}
	if after := e.count(t, `SELECT count(*) FROM agent_certs`) + e.count(t, `SELECT count(*) FROM audit_events`); after != before {
		t.Errorf("a refused renewal wrote %d rows", after-before)
	}
	if !strings.Contains(e.logs.String(), "the agent renews faster than it may") {
		t.Errorf("the refusal wasn't logged:\n%s", e.logs.String())
	}
	e.clock.Advance(3419 * time.Second)
	if resp := e.post(t, agent, "/agent/renew", map[string]string{"csr": newKey(t).csr}); resp.StatusCode != http.StatusTooManyRequests ||
		resp.Header.Get("Retry-After") != "1" {
		t.Fatalf("renewal a second early = %d %v", resp.StatusCode, resp.Header)
	}
	e.clock.Advance(time.Second)
	if resp := e.post(t, agent, "/agent/renew", map[string]string{"csr": newKey(t).csr}); resp.StatusCode != http.StatusOK {
		t.Fatalf("renewal after the wait = %d %s", resp.StatusCode, resp.Body)
	}
}

// count runs a query of one number.
func (e *env) count(t *testing.T, q string) int {
	t.Helper()
	e.rec.Flush()
	var n int
	if err := e.st.ReadDB().QueryRowContext(t.Context(), q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestJoinRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.client(nil)
	k := newKey(t)
	for _, tc := range []struct {
		body any
		code int
		err  string
	}{
		{map[string]string{"token": "tpj_nope", "csr": k.csr}, http.StatusUnauthorized, "invalid_token"},
		{map[string]string{"token": e.token(t, pki.KindHost, ""), "csr": k.csr}, http.StatusConflict, "token_kind"},
		{map[string]string{"token": e.token(t, pki.KindVM, "vm1"), "csr": "nope"}, http.StatusBadRequest, "invalid_csr"},
		{map[string]string{"token": "x"}, http.StatusBadRequest, "invalid_csr"},
		{map[string]any{"token": 1}, http.StatusBadRequest, "bad_request"},
	} {
		resp := e.post(t, c, "/agent/join", tc.body)
		if resp.StatusCode != tc.code || code(t, resp) != tc.err {
			t.Errorf("join %v = %d %s", tc.body, resp.StatusCode, resp.Body)
		}
	}
	// A body that isn't JSON.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+"/agent/join", strings.NewReader("token=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if resp := e.api.Send(t, c, req); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("form join = %d", resp.StatusCode)
	}
}

func TestRenewRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	resp := e.post(t, e.client(nil), "/agent/renew", map[string]string{"csr": newKey(t).csr})
	if resp.StatusCode != http.StatusUnauthorized || code(t, resp) != "certificate_required" {
		t.Errorf("renew without a certificate = %d %s", resp.StatusCode, resp.Body)
	}
	k := newKey(t)
	resp = e.post(t, e.client(nil), "/agent/join", map[string]string{"token": e.token(t, pki.KindVM, "vm1"), "csr": k.csr})
	var c gen.AgentCertificate
	resp.JSON(t, &c)
	agent := e.client(k.tls(t, c))
	e.clock.Advance(time.Hour)
	for _, body := range []any{map[string]string{"csr": "nope"}, map[string]int{"csr": 1}} {
		if resp := e.post(t, agent, "/agent/renew", body); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("renew %v = %d", body, resp.StatusCode)
		}
	}
	// Revoked while connected: the gate refuses it.
	if _, err := e.svc.RevokeAgent(context.Background(), pki.Identity{Kind: pki.KindVM, ID: "vm1"}, enroll.ReasonTerminated); err != nil {
		t.Fatal(err)
	}
	if resp := e.post(t, agent, "/agent/renew", map[string]string{"csr": newKey(t).csr}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("renew after revoke = %d", resp.StatusCode)
	}
}

func TestServerFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := newKey(t)
	resp := e.post(t, e.client(nil), "/agent/join", map[string]string{"token": e.token(t, pki.KindVM, "vm1"), "csr": k.csr})
	var c gen.AgentCertificate
	resp.JSON(t, &c)
	agent := e.client(k.tls(t, c))
	e.clock.Advance(time.Hour)
	tok := e.token(t, pki.KindVM, "vm2")
	if _, err := e.st.DB().ExecContext(t.Context(), `CREATE TRIGGER fail BEFORE INSERT ON agent_certs BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if resp := e.post(t, e.client(nil), "/agent/join", map[string]string{"token": tok, "csr": k.csr}); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("join = %d", resp.StatusCode)
	}
	if resp := e.post(t, agent, "/agent/renew", map[string]string{"csr": k.csr}); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("renew = %d", resp.StatusCode)
	}
	if err := e.logs.WaitFor(t.Context(), "enroll: a request failed"); err != nil {
		t.Fatal(err)
	}
	// A failing store also fails the gate's check.
	if _, err := e.st.DB().ExecContext(t.Context(), `DROP TABLE agent_certs`); err != nil {
		t.Fatal(err)
	}
	if resp := e.post(t, agent, "/agent/renew", map[string]string{"csr": k.csr}); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("renew without the table = %d", resp.StatusCode)
	}
}

func TestRenewConflicts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := newKey(t)
	resp := e.post(t, e.client(nil), "/agent/join", map[string]string{"token": e.token(t, pki.KindVM, "vm1"), "csr": k.csr})
	var c gen.AgentCertificate
	resp.JSON(t, &c)
	agent := e.client(k.tls(t, c))
	e.clock.Advance(time.Hour)
	// A newer certificate of the agent, stored by hand, makes the
	// presented one not the newest.
	if _, err := e.st.DB().ExecContext(t.Context(), `INSERT INTO agent_certs (serial, agent_kind, agent_id, not_before, not_after, issued_at)
		VALUES ('ff', 'vm', 'vm1', ?, ?, ?)`, e.clock.Now(), e.clock.Now().Add(time.Hour), e.clock.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if resp := e.post(t, agent, "/agent/renew", map[string]string{"csr": k.csr}); resp.StatusCode != http.StatusConflict || code(t, resp) != "not_newest" {
		t.Errorf("renew not newest = %d %s", resp.StatusCode, resp.Body)
	}
}

// entries returns the audit entries as action, outcome and reason.
func (e *env) entries(t *testing.T) []string {
	t.Helper()
	e.rec.Flush()
	rows, err := e.st.ReadDB().QueryContext(t.Context(), `SELECT action, outcome, coalesce(target_id, ''),
		coalesce(json_extract(details, '$.reason'), '') FROM audit_events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var action, outcome, target, reason string
		if err := rows.Scan(&action, &outcome, &target, &reason); err != nil {
			t.Fatal(err)
		}
		out = append(out, strings.TrimSpace(action+" "+outcome+" "+target+" "+reason))
	}
	return out
}

// TestRefusalsRecordOnce checks each refused join and renewal is one
// audit entry, naming the token when it was found.
func TestRefusalsRecordOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := newKey(t)
	resp := e.post(t, e.client(nil), "/agent/join", map[string]string{"token": enroll.TokenPrefix + strings.Repeat("a", 64), "csr": k.csr})
	if resp.StatusCode != http.StatusUnauthorized || !resp.Close {
		t.Fatalf("join = %d, close %v", resp.StatusCode, resp.Close)
	}
	v, tok, err := e.svc.CreateToken(audit.WithActor(context.Background(), audit.System), enroll.NewToken{Kind: pki.KindHost, ProfileID: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if resp := e.post(t, e.client(nil), "/agent/join", map[string]string{"token": v, "csr": k.csr}); resp.StatusCode != http.StatusConflict {
		t.Fatalf("join with a host token = %d", resp.StatusCode)
	}
	resp = e.post(t, e.client(nil), "/agent/join", map[string]string{"token": e.token(t, pki.KindVM, "vm1"), "csr": k.csr})
	var c gen.AgentCertificate
	resp.JSON(t, &c)
	if resp := e.post(t, e.client(k.tls(t, c)), "/agent/renew", map[string]string{"csr": newKey(t).csr}); resp.StatusCode != http.StatusTooManyRequests || !resp.Close {
		t.Fatalf("renew at once = %d, close %v", resp.StatusCode, resp.Close)
	}
	var refusals []string
	for _, en := range e.entries(t) {
		if strings.Contains(en, " failure") {
			refusals = append(refusals, en)
		}
	}
	want := []string{
		"join_token.use failure  unknown",
		"join_token.use failure " + tok.ID + " kind host",
		"agent_cert.renew failure " + c.Serial + " too soon",
	}
	if strings.Join(refusals, "\n") != strings.Join(want, "\n") {
		t.Errorf("failures =\n%s\nwant\n%s", strings.Join(refusals, "\n"), strings.Join(want, "\n"))
	}
}

// TestJoinRateLimit refuses a client after 5 refused tokens, even with
// a good token, until the wait is over.
func TestJoinRateLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := newKey(t)
	bad := map[string]string{"token": enroll.TokenPrefix + strings.Repeat("b", 64), "csr": k.csr}
	for i := range 5 {
		if resp := e.post(t, e.client(nil), "/agent/join", bad); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("refusal %d = %d", i, resp.StatusCode)
		}
	}
	good := map[string]string{"token": e.token(t, pki.KindVM, "vm1"), "csr": k.csr}
	resp := e.post(t, e.client(nil), "/agent/join", good)
	if resp.StatusCode != http.StatusTooManyRequests || code(t, resp) != "rate_limited" || resp.Header.Get("Retry-After") != "60" {
		t.Fatalf("join after 5 refusals = %d %s %v", resp.StatusCode, resp.Body, resp.Header)
	}
	e.clock.Advance(time.Minute)
	if resp := e.post(t, e.client(nil), "/agent/join", good); resp.StatusCode != http.StatusOK {
		t.Fatalf("join after the wait = %d %s", resp.StatusCode, resp.Body)
	}
	// A success clears the client's count.
	for i := range 4 {
		if resp := e.post(t, e.client(nil), "/agent/join", bad); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("refusal %d after success = %d", i, resp.StatusCode)
		}
	}
	found := false
	for _, en := range e.entries(t) {
		found = found || en == "join_token.use failure  rate_limited"
	}
	if !found {
		t.Error("the rate-limited join wasn't audited")
	}
}

// TestMountDefaults mounts the routes without a logger or clock, and
// refuses a token from a peer address that isn't host:port.
func TestMountDefaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := chi.NewRouter()
	enrollapi.Mount(enrollapi.Options{Service: e.svc})(r)
	body, _ := json.Marshal(map[string]string{"token": "nope", "csr": newKey(t).csr})
	req := httptest.NewRequest(http.MethodPost, "/agent/join", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "a peer"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("join = %d %s", w.Code, w.Body)
	}
}

// serve runs the agent listener as the server does, with its connection
// limits, and returns its address.
func (e *env) serve(t *testing.T, limits server.AgentLimits) string {
	t.Helper()
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return ln
	}
	ls := server.Listeners{HTTP: listen(), Agent: listen(), AgentTLS: e.tls, AgentLimits: limits}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.srv.Serve(ctx, ls, time.Second) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return ls.Agent.Addr().String()
}

// hold opens a TLS connection presenting cert and sends a request to
// path whose body never arrives, so the connection stays open in the
// handler. It returns nil when the listener closed the connection at
// accept, which fails the handshake.
func (e *env) hold(t *testing.T, addr, path string, cert *tls.Certificate) *tls.Conn {
	t.Helper()
	cfg := &tls.Config{RootCAs: e.pki.CertPool(), MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	c, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		return nil
	}
	// Closed before Serve's cleanup, so the handlers return.
	t.Cleanup(func() { _ = c.Close() })
	if _, err := io.WriteString(c, "POST "+path+" HTTP/1.1\r\nHost: agent\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestRevokedCertificateHoldsOnlyUnverifiedSlots checks a revoked
// certificate's connections stay in the unverified budget, on a join
// route as on an agent route, so it can't fill the listener.
func TestRevokedCertificateHoldsOnlyUnverifiedSlots(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := newKey(t)
	resp := e.post(t, e.client(nil), "/agent/join", map[string]string{"token": e.token(t, pki.KindVM, "vm1"), "csr": k.csr})
	var c gen.AgentCertificate
	resp.JSON(t, &c)
	if _, err := e.svc.RevokeAgent(context.Background(), pki.Identity{Kind: pki.KindVM, ID: "vm1"}, enroll.ReasonTerminated); err != nil {
		t.Fatal(err)
	}
	addr := e.serve(t, server.AgentLimits{Max: 20, Unverified: 10, PerClient: 2})
	cert := k.tls(t, c)
	held := 0
	for range 6 {
		if e.hold(t, addr, "/agent/join", cert) != nil {
			held++
		}
	}
	if held != 2 {
		t.Errorf("a revoked certificate holds %d connections, want the per-address budget of 2", held)
	}
}

// TestAgentConnectionsPerAgent lets an agent hold PerAgent verified
// connections and answers another 429.
func TestAgentConnectionsPerAgent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := newKey(t)
	resp := e.post(t, e.client(nil), "/agent/join", map[string]string{"token": e.token(t, pki.KindVM, "vm1"), "csr": k.csr})
	var c gen.AgentCertificate
	resp.JSON(t, &c)
	addr := e.serve(t, server.AgentLimits{Max: 20, Unverified: 10, PerClient: 10, PerAgent: 1})
	cert := k.tls(t, c)
	first := e.hold(t, addr, "/agent/renew", cert)
	second := e.hold(t, addr, "/agent/renew", cert)
	if first == nil || second == nil {
		t.Fatal("a connection was closed at accept")
	}
	// One of the two is refused, whichever reached the gate second; the
	// other waits in the handler for its body until the test closes it.
	answers := make(chan *http.Response, 2)
	for _, conn := range []*tls.Conn{first, second} {
		go func() {
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err == nil {
				answers <- resp
			}
		}()
	}
	if got := <-answers; got.StatusCode != http.StatusTooManyRequests || !got.Close {
		t.Errorf("the first answer = %d %v, want 429 closing the connection", got.StatusCode, got.Header)
	}
}
