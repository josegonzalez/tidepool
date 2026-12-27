package pki_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/pki"
)

func TestGatewayHostKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.mustLoad(t)
	k := p.GatewayHostKey()
	if k == nil || k.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("GatewayHostKey = %v", k)
	}
	if string(k.PublicKey().Marshal()) == string(p.SSHCA().PublicKey().Marshal()) {
		t.Error("the gateway's host key is the SSH CA")
	}
	if again := e.mustLoad(t); string(again.GatewayHostKey().PublicKey().Marshal()) != string(k.PublicKey().Marshal()) {
		t.Error("a second load has another host key")
	}
}

func TestSignUserCert(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.mustLoad(t)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(pub)
	c, err := p.SignUserCert(pki.UserCertRequest{Key: key, Principal: "tidepool:vm1:jose", KeyID: "tidepool:jose:vm:vm1",
		Extensions: map[string]string{"permit-pty": ""}, CriticalOptions: map[string]string{"source-address": "127.0.0.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	now := e.clock.Now()
	if c.CertType != ssh.UserCert || c.KeyId != "tidepool:jose:vm:vm1" || len(c.ValidPrincipals) != 1 ||
		c.ValidPrincipals[0] != "tidepool:vm1:jose" ||
		c.ValidAfter != uint64(now.Add(-pki.UserCertSkew).Unix()) || c.ValidBefore != uint64(now.Add(pki.UserCertLifetime).Unix()) {
		t.Errorf("certificate = %+v", c)
	}
	if _, ok := c.Extensions["permit-pty"]; !ok || len(c.Extensions) != 1 || c.CriticalOptions["source-address"] != "127.0.0.1/32" {
		t.Errorf("permissions = %+v", c.Permissions)
	}
	checker := ssh.CertChecker{
		IsUserAuthority:          func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(p.SSHCA().PublicKey().Marshal()) },
		SupportedCriticalOptions: []string{"source-address"},
		Clock:                    e.clock.Now,
	}
	if err := checker.CheckCert("tidepool:vm1:jose", c); err != nil {
		t.Errorf("CheckCert = %v", err)
	}
	e.clock.Advance(pki.UserCertLifetime)
	if err := checker.CheckCert("tidepool:vm1:jose", c); err == nil {
		t.Error("the certificate is still valid after its lifetime")
	}

	// One that ends before its time does, and never later.
	for after, want := range map[time.Duration]time.Duration{time.Minute: time.Minute, 2 * pki.UserCertLifetime: pki.UserCertLifetime} {
		now := e.clock.Now()
		if c, err := p.SignUserCert(pki.UserCertRequest{Key: key, Principal: "x", Until: now.Add(after)}); err != nil || c.ValidBefore != uint64(now.Add(want).Unix()) {
			t.Errorf("until %v = %+v, %v", after, c, err)
		}
	}

	for _, bad := range []pki.UserCertRequest{{Principal: "x"}, {Key: key}} {
		if _, err := p.SignUserCert(bad); err == nil {
			t.Errorf("SignUserCert(%+v) succeeded", bad)
		}
	}
}
