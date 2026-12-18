package pki_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/keys"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

type env struct {
	dir   string
	st    *store.Store
	clock *clock.Fake
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return &env{dir: t.TempDir(), st: storetest.New(t), clock: clock.NewFake(start)}
}

func (e *env) load(t *testing.T) (*pki.PKI, error) {
	t.Helper()
	return pki.Load(t.Context(), pki.Options{Source: keys.Dir(e.dir), Store: e.st, Clock: e.clock})
}

func (e *env) mustLoad(t *testing.T) *pki.PKI {
	t.Helper()
	p, err := e.load(t)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func pemKey(t *testing.T, k crypto.Signer) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func (e *env) write(t *testing.T, name string, data []byte) {
	t.Helper()
	path := filepath.Join(e.dir, name)
	_ = os.Remove(path)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadMakesKeysOnceAndRecordsThem(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.mustLoad(t)
	for _, name := range []string{pki.SSHCAKey, pki.TLSCAKey, pki.OIDCKey, pki.GatewayHostKey} {
		fi, err := os.Stat(filepath.Join(e.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v", name, fi.Mode().Perm())
		}
	}
	var n int
	if err := e.st.ReadDB().QueryRowContext(t.Context(), `SELECT count(*) FROM pki_keys`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("pki_keys rows = %d, %v", n, err)
	}
	if !strings.HasPrefix(p.SSHCAPublicKey(), "ssh-ed25519 ") {
		t.Errorf("SSHCAPublicKey = %q", p.SSHCAPublicKey())
	}
	if p.SSHCA() == nil || p.OIDCSigner() == nil {
		t.Fatal("missing signer")
	}
	if k, ok := p.OIDCSigner().Public().(*rsa.PublicKey); !ok || k.N.BitLen() != 3072 {
		t.Errorf("OIDC key is a %T", p.OIDCSigner().Public())
	}
	ca := p.TLSCA()
	if pub, ok := p.TLSCASigner().Public().(*ecdsa.PublicKey); !ok || !pub.Equal(ca.PublicKey) {
		t.Errorf("TLSCASigner's key %T isn't the CA certificate's", p.TLSCASigner().Public())
	}
	if !ca.IsCA || ca.Subject.CommonName != "Tidepool agent CA" || !ca.NotAfter.After(start.Add(9*365*24*time.Hour)) {
		t.Errorf("TLS CA = %+v", ca.Subject)
	}
	if b, _ := pem.Decode(p.TLSCAPEM()); b == nil || b.Type != "CERTIFICATE" {
		t.Errorf("TLSCAPEM = %q", p.TLSCAPEM())
	}

	again := e.mustLoad(t)
	if again.SSHCAPublicKey() != p.SSHCAPublicKey() || !again.TLSCA().Equal(p.TLSCA()) ||
		!again.OIDCSigner().Public().(*rsa.PublicKey).Equal(p.OIDCSigner().Public()) {
		t.Error("a second load has other keys")
	}
}

func TestLoadRefusesMissingKeyInUse(t *testing.T) {
	t.Parallel()
	for _, name := range []string{pki.SSHCAKey, pki.TLSCAKey, pki.OIDCKey, pki.GatewayHostKey} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.mustLoad(t)
			if err := os.Remove(filepath.Join(e.dir, name)); err != nil {
				t.Fatal(err)
			}
			_, err := e.load(t)
			if err == nil || !strings.Contains(err.Error(), filepath.Join(e.dir, name)+" is missing") ||
				!strings.Contains(err.Error(), "Restore the file") {
				t.Fatalf("Load = %v", err)
			}
		})
	}
}

func TestLoadRefusesReplacedKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.mustLoad(t)
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	e.write(t, pki.SSHCAKey, pemKey(t, k))
	_, err := e.load(t)
	if err == nil || !strings.Contains(err.Error(), "holds another key") {
		t.Fatalf("Load = %v", err)
	}
}

func TestLoadRefusesBadKeyFiles(t *testing.T) {
	t.Parallel()
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	notCA := func(t *testing.T) []byte {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: start, NotAfter: start.Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, ec.Public(), ec)
		if err != nil {
			t.Fatal(err)
		}
		return append(pemKey(t, ec), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	cases := []struct {
		name string
		file string
		data func(t *testing.T) []byte
		want string
	}{
		{"garbage", pki.SSHCAKey, func(*testing.T) []byte { return []byte("nope") }, "holds no PRIVATE KEY"},
		{"bad pkcs8", pki.SSHCAKey, func(*testing.T) []byte {
			return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})
		}, "can't be read"},
		{"ssh not ed25519", pki.SSHCAKey, func(t *testing.T) []byte { return pemKey(t, ec) }, "is not an Ed25519 key"},
		{"tls not p256", pki.TLSCAKey, func(t *testing.T) []byte { return pemKey(t, ec384) }, "is not an ECDSA P-256 key"},
		{"tls no cert", pki.TLSCAKey, func(t *testing.T) []byte { return pemKey(t, ec) }, "holds no CERTIFICATE"},
		{"tls bad cert", pki.TLSCAKey, func(t *testing.T) []byte {
			return append(pemKey(t, ec), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})...)
		}, "certificate that can't be read"},
		{"tls not a ca", pki.TLSCAKey, notCA, "isn't a CA for its key"},
		{"host not ed25519", pki.GatewayHostKey, func(t *testing.T) []byte { return pemKey(t, ec) }, "is not an Ed25519 key"},
		{"oidc not rsa", pki.OIDCKey, func(t *testing.T) []byte { return pemKey(t, ed) }, "is not an RSA key"},
		{"oidc small", pki.OIDCKey, func(t *testing.T) []byte { return pemKey(t, small) }, "is not an RSA key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.write(t, c.file, c.data(t))
			_, err := e.load(t)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Load = %v, want %q", err, c.want)
			}
		})
	}
}

func TestLoadStoreErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.load(t); err == nil || !strings.Contains(err.Error(), "reading the recorded keys") {
		t.Fatalf("Load = %v", err)
	}
	// Reading works but recording fails: the pki_keys table is gone.
	e = newEnv(t)
	if _, err := e.st.DB().ExecContext(t.Context(), `DROP TABLE pki_keys`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.load(t); err == nil {
		t.Fatal("Load succeeded without pki_keys")
	}
}

func TestLoadKeysDirError(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	file := filepath.Join(e.dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := pki.Load(t.Context(), pki.Options{Source: keys.Dir(filepath.Join(file, "keys")), Store: e.st})
	if err == nil || !strings.Contains(err.Error(), "SSH CA") {
		t.Fatalf("Load = %v", err)
	}
}

func csr(t *testing.T, k crypto.Signer) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "anything"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestIssueAgent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.mustLoad(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	req, err := pki.ParseCSR(csr(t, k))
	if err != nil {
		t.Fatal(err)
	}
	id := pki.Identity{Kind: pki.KindVM, ID: "vm_123"}
	c, err := p.IssueAgent(id, req)
	if err != nil {
		t.Fatal(err)
	}
	if !c.NotAfter.Equal(start.Add(pki.AgentCertLifetime)) || !c.NotBefore.Before(start) {
		t.Errorf("validity = %v - %v", c.NotBefore, c.NotAfter)
	}
	b, _ := pem.Decode(c.PEM)
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if pki.SerialString(cert.SerialNumber.Bytes()) != c.Serial || c.Serial == "" {
		t.Errorf("serial = %q", c.Serial)
	}
	if !cert.BasicConstraintsValid || cert.IsCA {
		t.Error("the agent's certificate isn't marked a leaf")
	}
	if cert.Subject.CommonName != "vm:vm_123" || cert.URIs[0].String() != "tidepool://vm/vm_123" {
		t.Errorf("names = %q %v", cert.Subject.CommonName, cert.URIs)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: p.CertPool(), CurrentTime: start,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("Verify = %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: p.CertPool(), CurrentTime: start,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Error("the agent's certificate verifies as a server's")
	}
	got, err := pki.AgentIdentity(cert)
	if err != nil || got != id {
		t.Errorf("AgentIdentity = %v, %v", got, err)
	}
	if _, err := p.IssueAgent(pki.Identity{Kind: "user", ID: "x"}, req); err == nil {
		t.Error("IssueAgent took a user identity")
	}
}

func TestIdentity(t *testing.T) {
	t.Parallel()
	for _, id := range []pki.Identity{{Kind: "vm", ID: ""}, {Kind: "vm", ID: "a/b"}, {Kind: "vm", ID: "-a"},
		{Kind: "x", ID: "a"}, {Kind: "host", ID: strings.Repeat("a", 129)}} {
		if id.Valid() {
			t.Errorf("%v is valid", id)
		}
	}
	if !(pki.Identity{Kind: pki.KindHost, ID: "h.1-a_b"}).Valid() {
		t.Error("a host identity isn't valid")
	}
}

func TestAgentIdentityRefuses(t *testing.T) {
	t.Parallel()
	u := func(s string) []*url.URL { v, _ := url.Parse(s); return []*url.URL{v} }
	for _, c := range []*x509.Certificate{
		{},
		{URIs: u("https://vm/a"), Subject: pkix.Name{CommonName: "vm:a"}},
		{URIs: u("tidepool://vm/a"), Subject: pkix.Name{CommonName: "vm:b"}},
		{URIs: u("tidepool://user/a"), Subject: pkix.Name{CommonName: "user:a"}},
		{URIs: append(u("tidepool://vm/a"), u("tidepool://vm/b")...), Subject: pkix.Name{CommonName: "vm:a"}},
	} {
		if id, err := pki.AgentIdentity(c); err == nil {
			t.Errorf("AgentIdentity(%v) = %v", c.URIs, id)
		}
	}
}

func TestParseCSR(t *testing.T) {
	t.Parallel()
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := pki.ParseCSR(csr(t, ed)); err != nil {
		t.Errorf("Ed25519: %v", err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := pki.ParseCSR(csr(t, p384)); err != nil {
		t.Errorf("P-384: %v", err)
	}
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 1024)
	good := csr(t, p384)
	b, _ := pem.Decode(good)
	tampered := append([]byte(nil), b.Bytes...)
	tampered[len(tampered)-3] ^= 0xff
	for name, data := range map[string][]byte{
		"empty":    nil,
		"other":    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes}),
		"garbage":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte("x")}),
		"tampered": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: tampered}),
		"p521":     csr(t, p521),
		"rsa":      csr(t, rk),
	} {
		if _, err := pki.ParseCSR(data); err == nil {
			t.Errorf("%s: ParseCSR succeeded", name)
		}
	}
}

func TestIssueServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.mustLoad(t)
	for _, host := range []string{"tidepool.example.com", "10.0.0.5"} {
		c, err := p.IssueServer(host)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Leaf.Verify(x509.VerifyOptions{Roots: p.CertPool(), DNSName: host, CurrentTime: start}); err != nil {
			t.Errorf("%s: Verify = %v", host, err)
		}
		if !c.Leaf.BasicConstraintsValid || c.Leaf.IsCA {
			t.Errorf("%s: the listener's certificate isn't marked a leaf", host)
		}
		if !c.Leaf.NotAfter.Equal(start.Add(pki.ServerCertLifetime)) || len(c.Certificate) != 2 {
			t.Errorf("%s: leaf = %v, chain %d", host, c.Leaf.NotAfter, len(c.Certificate))
		}
	}
	if _, err := p.IssueServer(""); err == nil {
		t.Error("IssueServer without a host succeeded")
	}
}
