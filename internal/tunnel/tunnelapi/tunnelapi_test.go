package tunnelapi_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/agentbin"
	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/keys"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/tunnel/tunnelapi"
)

// TestMount opens a tunnel with a joined agent's certificate, checked by
// the enrollment service as the agent gate does, and refuses a request
// the gate let through without an agent.
func TestMount(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	rec := audit.New(audit.Options{Store: st, Clock: clk})
	p, err := pki.Load(t.Context(), pki.Options{Source: keys.Dir(t.TempDir()), Store: st, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	hub := tunnel.NewTunnelHub(tunnel.RegistryOptions{Clock: clk})
	svc := enroll.New(enroll.Options{Store: st, Recorder: rec, PKI: p, Clock: clk, Revoked: hub.Revoked})
	authn := enrollapi.Authenticator(svc)
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// As the server's request ID middleware does.
			w.Header().Set(server.RequestIDHeader, "req-1")
			next.ServeHTTP(w, r)
		})
	})
	// As the agent listener names the server's version.
	r.Use(agentbin.VersionHeader("1.2.3"))
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
				if ar, err := authn(r, r.TLS.VerifiedChains[0][0]); err == nil {
					r = ar
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	tunnelapi.Mount(tunnelapi.Options{Service: svc, Hub: hub})(r)
	ts := httptest.NewUnstartedServer(r)
	cfg, err := p.AgentTLSConfig("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ts.Listener = tls.NewListener(ts.Listener, cfg)
	ts.Start()
	t.Cleanup(func() { hub.Close(); ts.Close() })
	url := "https://" + ts.Listener.Addr().String()

	token, _, err := svc.CreateToken(audit.WithActor(t.Context(), audit.Actor{Kind: audit.KindSystem}),
		enroll.NewToken{Kind: pki.KindVM, TargetID: "vm1"})
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	csr, _ := pki.ParseCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	en, err := svc.Join(t.Context(), token, csr)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(en.Cert.PEM)
	cert := tls.Certificate{Certificate: [][]byte{b.Bytes}, PrivateKey: k}

	tlsCfg := func(c *tls.Certificate) *tls.Config {
		out := &tls.Config{RootCAs: p.CertPool(), MinVersion: tls.VersionTLS13, Time: clk.Now}
		if c != nil {
			out.Certificates = []tls.Certificate{*c}
		}
		return out
	}
	// The upgrade's answers match the OpenAPI document.
	v := apitest.New(t)
	upgrade := func() *http.Request {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, url+"/agent/tunnel", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		return req
	}
	client := func(c *tls.Certificate) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg(c)}}
	}
	v.Send(t, client(nil), upgrade())
	req := upgrade()
	resp, err := client(&cert).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	v.Check(t, req, resp.StatusCode, resp.Header, nil)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	waitLen := func(n int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for hub.Len() != n && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitLen(1)
	_ = resp.Body.Close()
	waitLen(0)

	c, err := tunnel.Dial(t.Context(), tunnel.DialOptions{URL: url, TLS: tlsCfg(&cert)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	for hub.Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if tn, ok := hub.Get(en.Identity); !ok || tn.Serial != en.Cert.Serial {
		t.Fatalf("hub = %v %v", tn, ok)
	}
	// Revoking the certificate closes the tunnel.
	if _, _, err := svc.RevokeServer(t.Context(), "vm1"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("a revoked tunnel stayed open")
	}
	// Without an agent in the request.
	_, err = tunnel.Dial(t.Context(), tunnel.DialOptions{URL: url, TLS: tlsCfg(nil)})
	var se *tunnel.StatusError
	if !errors.As(err, &se) || se.Status != http.StatusUnauthorized {
		t.Errorf("Dial without a certificate = %v", err)
	}
	// With a revoked certificate the request has no agent either; and
	// the recheck refuses one that passed the gate is covered by the
	// tunnel package's tests.
}
