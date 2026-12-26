package enroll_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// ask is what the agent of host, with the certificate c and the key k, sends.
func ask(t *testing.T, c *x509.Certificate, k *ecdsa.PrivateKey, host string, at time.Time, report string) enroll.DeregisteredRequest {
	t.Helper()
	sig, err := ecdsa.SignASN1(rand.Reader, k, enroll.DeregisteredDigest(pki.SerialString(c.SerialNumber.Bytes()), host, at, report))
	if err != nil {
		t.Fatal(err)
	}
	return enroll.DeregisteredRequest{Cert: c, At: at, Report: report, Signature: sig}
}

func TestDeregistered(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	isGone, fail := false, error(nil)
	var asked string
	var since time.Time
	e.svc = enroll.New(enroll.Options{Store: e.st, Recorder: e.rec, PKI: e.pki, Clock: e.clock,
		Hosts: hostsFunc(func(_ enroll.Token, f enroll.HostFacts) (string, error) { return f.Name, nil }),
		HostGone: func(_ context.Context, id string, issued time.Time, _ *enroll.Cleanup) (bool, bool, error) {
			asked, since = id, issued
			return true, isGone, fail
		}})
	enrolled := func(target string) (*x509.Certificate, *ecdsa.PrivateKey) {
		t.Helper()
		k := ecKey(t)
		got, err := e.svc.Enroll(t.Context(), e.hostToken(t, target), csrFor(t, k), enroll.HostFacts{Name: "h1"})
		if err != nil {
			t.Fatal(err)
		}
		return parse(t, got.Cert), k
	}
	c, k := enrolled("")
	now := e.clock.Now()
	if _, _, gone, err := e.svc.Deregistered(t.Context(), ask(t, c, k, "h1", now, "")); gone || err != nil || asked != "h1" || !since.Equal(c.NotBefore) {
		t.Errorf("a live host = %v, %v, asked %q %s", gone, err, asked, since)
	}
	isGone = true
	// Expired, too.
	e.clock.Advance(3 * pki.AgentCertLifetime)
	now = e.clock.Now()
	if id, homes, gone, err := e.svc.Deregistered(t.Context(), ask(t, c, k, "h1", now.Add(-4*time.Minute), "r")); id != "h1" || !homes || !gone || err != nil {
		t.Errorf("a deregistered host = %q, %v, %v, %v", id, homes, gone, err)
	}

	asked = ""
	vmKey := ecKey(t)
	vmTok, _ := e.vmToken(t, "vm1")
	joined, err := e.svc.Join(t.Context(), vmTok, csrFor(t, vmKey))
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := pki.Load(t.Context(), pki.Options{Source: pkitest.Keys(t), Store: storetest.New(t), Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := stranger.IssueAgent(pki.Identity{Kind: pki.KindHost, ID: "h1"}, csrFor(t, k))
	if err != nil {
		t.Fatal(err)
	}
	other := ask(t, c, k, "h1", now, "")
	other.Report = "another report"
	later := ask(t, c, k, "h1", now.Add(-time.Hour), "")
	later.At = now
	for name, tc := range map[string]struct {
		r    enroll.DeregisteredRequest
		want error
	}{
		"another key":         {ask(t, c, vmKey, "h1", now, ""), enroll.ErrCertInvalid},
		"another host":        {ask(t, c, k, "h2", now, ""), enroll.ErrCertInvalid},
		"another report":      {other, enroll.ErrCertInvalid},
		"another time":        {later, enroll.ErrCertInvalid},
		"signed long ago":     {ask(t, c, k, "h1", now.Add(-time.Hour), ""), enroll.ErrStale},
		"signed later":        {ask(t, c, k, "h1", now.Add(time.Hour), ""), enroll.ErrStale},
		"a server's":          {ask(t, parse(t, joined.Cert), vmKey, "vm1", now, ""), enroll.ErrCertInvalid},
		"another CA's":        {ask(t, parse(t, foreign), k, "h1", now, ""), enroll.ErrCertInvalid},
		"without a signature": {enroll.DeregisteredRequest{Cert: c, At: now}, enroll.ErrCertInvalid},
	} {
		if _, _, gone, err := e.svc.Deregistered(t.Context(), tc.r); gone || !errors.Is(err, tc.want) || asked != "" {
			t.Errorf("%s = %v, %v, asked %q", name, gone, err, asked)
		}
	}

	// Enrolling again replaced it.
	next, nextKey := enrolled("h1")
	if _, _, gone, err := e.svc.Deregistered(t.Context(), ask(t, c, k, "h1", now, "")); gone || !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("a replaced one = %v, %v", gone, err)
	}
	fail, isGone = errors.New("no"), false
	if _, _, gone, err := e.svc.Deregistered(t.Context(), ask(t, next, nextKey, "h1", now, "")); gone || !errors.Is(err, fail) {
		t.Errorf("a failure = %v, %v", gone, err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, gone, err := e.svc.Deregistered(ended, ask(t, next, nextKey, "h1", now, "")); gone || err == nil {
		t.Errorf("a failing database = %v, %v", gone, err)
	}
	e.withHosts(nil)
	if _, _, gone, err := e.svc.Deregistered(t.Context(), ask(t, next, nextKey, "h1", now, "")); gone || err != nil {
		t.Errorf("without hosts = %v, %v", gone, err)
	}
}
