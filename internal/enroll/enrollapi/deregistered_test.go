package enrollapi_test

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
)

func TestDeregistered(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c, k := e.client(nil), newKey(t)
	var cert gen.AgentCertificate
	e.post(t, c, "/agent/enroll", gen.AgentEnrollRequest{Token: e.token(t, pki.KindHost, ""), Csr: k.csr, Name: "web1", Os: "linux",
		Arch: "arm64", Hostname: "web1"}).JSON(t, &cert)
	b, _ := pem.Decode([]byte(cert.Certificate))
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(report string, at time.Time) gen.AgentDeregisteredRequest {
		t.Helper()
		sig, err := ecdsa.SignASN1(rand.Reader, k.key, enroll.DeregisteredDigest(pki.SerialString(leaf.SerialNumber.Bytes()), cert.Agent.Id, at, report))
		if err != nil {
			t.Fatal(err)
		}
		r := gen.AgentDeregisteredRequest{Certificate: cert.Certificate, SignedAt: at, Signature: sig}
		if report != "" {
			r.Report = &report
		}
		return r
	}
	const path = "/agent/deregistered"
	// A live host's agent learns no more than a stranger, however often it
	// asks.
	live := e.post(t, c, path, ask("", e.clock.Now()))
	for range 6 {
		live = e.post(t, c, path, ask("", e.clock.Now()))
	}
	if live.StatusCode != http.StatusUnauthorized || code(t, live) != "not_deregistered" {
		t.Fatalf("a live host = %d %s", live.StatusCode, live.Body)
	}
	e.gone.Store(true)
	var got gen.AgentDeregistered
	resp := e.post(t, c, path, ask(`{"removed":["a"],"left":[]}`, e.clock.Now()))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("a deregistered host = %d %s", resp.StatusCode, resp.Body)
	}
	resp.JSON(t, &got)
	if said := e.said.Load(); got.HostId != cert.Agent.Id || !got.RemoveHomes || said == nil || !slices.Equal(said.Removed, []string{"a"}) {
		t.Errorf("answer = %+v, said %+v", got, said)
	}
	if resp := e.post(t, c, path, ask("", e.clock.Now().Add(-time.Hour))); resp.StatusCode != http.StatusConflict || code(t, resp) != "clock_skew" {
		t.Errorf("signed long ago = %d %s", resp.StatusCode, resp.Body)
	}
	if resp := e.post(t, c, path, ask("x", e.clock.Now())); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a report that isn't one = %d %s", resp.StatusCode, resp.Body)
	}
	if resp := e.post(t, c, path, ask(strings.Repeat("x", 300<<10), e.clock.Now())); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("a long one = %d %s", resp.StatusCode, resp.Body)
	}
	// Strangers get the same answer, and wait after five.
	bad := ask("", e.clock.Now())
	bad.Signature = []byte("x")
	none := ask("", e.clock.Now())
	none.Certificate = "x"
	for i, r := range []gen.AgentDeregisteredRequest{bad, none, bad, none, bad} {
		if resp := e.post(t, c, path, r); resp.StatusCode != http.StatusUnauthorized || code(t, resp) != "not_deregistered" {
			t.Errorf("stranger %d = %d %s", i, resp.StatusCode, resp.Body)
		}
	}
	if resp := e.post(t, c, path, ask("", e.clock.Now())); resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "60" {
		t.Errorf("after five = %d %s", resp.StatusCode, resp.Body)
	}
	e.clock.Advance(time.Minute)
	if _, err := e.st.DB().ExecContext(t.Context(), `DROP TABLE agent_certs`); err != nil {
		t.Fatal(err)
	}
	if resp := e.post(t, c, path, ask("", e.clock.Now())); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("a failing database = %d %s", resp.StatusCode, resp.Body)
	}
}
