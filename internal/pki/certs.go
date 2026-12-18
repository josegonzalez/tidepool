package pki

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// AgentCertLifetime is how long an agent's certificate is valid; agents
// renew at half of it (§7.4.4).
const AgentCertLifetime = 24 * time.Hour

// backdate is how far before now a certificate's validity starts, so a
// machine whose clock is a little behind accepts it.
const backdate = 5 * time.Minute

// The kinds of agent.
const (
	KindVM   = "vm"
	KindHost = "host"
)

// Identity is who an agent's certificate names: a server or a host,
// by id.
type Identity struct {
	Kind string
	ID   string
}

// idPattern is what an id may hold, so it can sit in a URI and a common
// name as it is.
var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Valid reports whether the identity has a known kind and a plain id.
func (i Identity) Valid() bool {
	return (i.Kind == KindVM || i.Kind == KindHost) && idPattern.MatchString(i.ID)
}

// String is the identity as vm:<id> or host:<id>, the certificate's
// common name.
func (i Identity) String() string { return i.Kind + ":" + i.ID }

// URI is the identity as the certificate's URI SAN,
// tidepool://vm/<id> or tidepool://host/<id>.
func (i Identity) URI() *url.URL {
	return &url.URL{Scheme: "tidepool", Host: i.Kind, Path: "/" + i.ID}
}

// ErrCSR means a certificate request can't be used.
var ErrCSR = errors.New("pki: the certificate request is not valid")

// ParseCSR reads a PEM certificate request and checks its signature and
// key type: ECDSA P-256 or P-384, or Ed25519. What it asks for besides
// its key is ignored.
func ParseCSR(pemData []byte) (*x509.CertificateRequest, error) {
	b := decodePEM(pemData, "CERTIFICATE REQUEST")
	if b == nil {
		return nil, fmt.Errorf("%w: it holds no CERTIFICATE REQUEST PEM block", ErrCSR)
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCSR, err)
	}
	// The key type is checked first, so a costly key, such as a large
	// RSA one, is refused before its signature is verified.
	switch k := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return nil, fmt.Errorf("%w: an ECDSA key must be P-256 or P-384", ErrCSR)
		}
	case ed25519.PublicKey:
	default:
		return nil, fmt.Errorf("%w: the key must be ECDSA or Ed25519", ErrCSR)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: its signature doesn't verify", ErrCSR)
	}
	return csr, nil
}

// decodePEM returns the first block of the type, or nil.
func decodePEM(data []byte, typ string) *pem.Block {
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil || b.Type == typ {
			return b
		}
	}
}

// AgentCert is an issued agent certificate.
type AgentCert struct {
	// Serial is the certificate's serial number in lower-case hex.
	Serial    string
	NotBefore time.Time
	NotAfter  time.Time
	// PEM is the certificate.
	PEM []byte
}

// IssueAgent signs an mTLS client certificate for the agent, for the key
// in csr, valid for AgentCertLifetime from now, with the active TLS CA.
func (p *PKI) IssueAgent(id Identity, csr *x509.CertificateRequest) (AgentCert, error) {
	if !id.Valid() {
		return AgentCert{}, fmt.Errorf("pki: %q is not an agent identity", id.String())
	}
	now := p.clock.Now()
	serial := randomSerial()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: id.String()},
		URIs:         []*url.URL{id.URI()},
		NotBefore:    now.Add(-backdate),
		NotAfter:     now.Add(AgentCertLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		// A leaf: it can't sign other certificates.
		BasicConstraintsValid: true,
		IsCA:                  false,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	ca := p.active(TLSCAKey)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.tlsCert, csr.PublicKey, ca.tlsKey)
	if err != nil {
		return AgentCert{}, fmt.Errorf("pki: signing the agent's certificate: %w", err)
	}
	return AgentCert{Serial: SerialString(serial.Bytes()), NotBefore: tmpl.NotBefore.UTC(), NotAfter: tmpl.NotAfter.UTC(),
		PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

// SerialString writes a serial number's bytes as lower-case hex.
func SerialString(b []byte) string { return fmt.Sprintf("%x", b) }

// AgentIdentity reads the identity of a verified agent certificate: its
// one tidepool:// URI SAN, which must agree with its common name.
func AgentIdentity(c *x509.Certificate) (Identity, error) {
	if len(c.URIs) != 1 || c.URIs[0].Scheme != "tidepool" {
		return Identity{}, errors.New("pki: the certificate doesn't name one agent")
	}
	u := c.URIs[0]
	id := Identity{Kind: u.Host, ID: strings.TrimPrefix(u.Path, "/")}
	if !id.Valid() || c.Subject.CommonName != id.String() {
		return Identity{}, errors.New("pki: the certificate doesn't name one agent")
	}
	return id, nil
}

// ServerCertLifetime is how long the agent listener's certificate is
// valid; it is made again at half of it.
const ServerCertLifetime = 30 * 24 * time.Hour

// IssueServer makes a key and a server certificate for the agent
// listener, naming host (a DNS name or an IP address), valid for
// ServerCertLifetime. The retiring TLS CA issues it while there is one,
// the active one otherwise (§8.7.4).
func (p *PKI) IssueServer(host string) (*tls.Certificate, error) {
	if host == "" {
		return nil, errors.New("pki: the agent listener's certificate needs a host name")
	}
	now := p.clock.Now()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-backdate),
		NotAfter:     now.Add(ServerCertLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		// A leaf: it can't sign other certificates.
		BasicConstraintsValid: true,
		IsCA:                  false,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	ca := p.listenerCA()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.tlsCert, k.Public(), ca.tlsKey)
	if err != nil {
		return nil, fmt.Errorf("pki: signing the agent listener's certificate: %w", err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return &tls.Certificate{Certificate: [][]byte{der, ca.tlsCert.Raw}, PrivateKey: k, Leaf: leaf}, nil
}
