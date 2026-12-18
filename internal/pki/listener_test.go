package pki_test

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/pki"
)

func TestAgentTLSConfig(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.mustLoad(t)
	if _, err := p.AgentTLSConfig(""); err == nil {
		t.Error("AgentTLSConfig without a host succeeded")
	}
	cfg, err := p.AgentTLSConfig("agents.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.ClientAuth != tls.VerifyClientCertIfGiven || !cfg.Time().Equal(start) {
		t.Errorf("config = %+v", cfg)
	}
	first, _ := cfg.GetCertificate(nil)
	e.clock.Advance(pki.ServerCertLifetime/2 - 10*time.Minute)
	if same, _ := cfg.GetCertificate(nil); same != first {
		t.Error("the certificate changed before half its life")
	}
	e.clock.Advance(pki.ServerCertLifetime / 2)
	next, _ := cfg.GetCertificate(nil)
	if next == first || !next.Leaf.NotAfter.After(first.Leaf.NotAfter) {
		t.Error("the certificate wasn't made again at half its life")
	}
}
