// Package pki holds the control server's certificate authorities and
// signing keys (PRD §8.7.1), kept in <data_dir>/keys through a
// keys.Source:
//
//   - ssh-ca.key, the internal SSH CA (Ed25519), which signs the
//     gateway's 1-hour certificates for servers' sshd (§7.11.3);
//   - tls-ca.key, the TLS CA (ECDSA P-256 with a self-signed root valid
//     for 10 years, key and certificate in one file), which issues the
//     agents' 24-hour mTLS certificates (§7.4.4) and the agent listener's
//     own certificate;
//   - oidc-signing.key, the OIDC issuer's signing key (RSA 3072, RS256),
//     for the identity tokens of §7.19.3;
//   - gateway-host.key, the SSH gateway's host key (Ed25519), which users'
//     clients pin in known_hosts (§7.11.1).
//
// Each key is made on the first start. Its public key's fingerprint is
// then recorded in the pki_keys table, and the server refuses to start
// when a recorded key's file is missing or holds another key, rather
// than make a new key nothing issued before would match.
package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/keys"
	"github.com/josegonzalez/tidepool/internal/store"
)

// The key names in the keys.Source.
const (
	SSHCAKey = "ssh-ca.key"
	TLSCAKey = "tls-ca.key"
	OIDCKey  = "oidc-signing.key"
	// GatewayHostKey is the SSH gateway's own host key (§7.11.1).
	GatewayHostKey = "gateway-host.key"
	caLifetime     = 10 * 365 * 24 * time.Hour
	// rsaBits is the OIDC signing key's size.
	rsaBits = 3072
)

// restore is how to recover a missing or replaced key; the error names
// the file, in the data directory's keys directory.
const restore = "Restore the file from a backup of that keys directory"

// PKI is the loaded keys. It is safe for concurrent use.
type PKI struct {
	clock  clock.Clock
	sshCA  ssh.Signer
	tlsCA  *x509.Certificate
	tlsKey *ecdsa.PrivateKey
	caPEM  []byte
	oidc   *rsa.PrivateKey
	host   ssh.Signer
}

// Options configures Load.
type Options struct {
	// Source holds the key files; normally keys.DirIn(data_dir).
	Source keys.Source
	// Store records the keys' fingerprints.
	Store *store.Store
	// Clock dates the TLS CA's root and the certificates it issues.
	Clock clock.Clock
}

// Load reads the four keys, making each that is missing and was never
// used.
func Load(ctx context.Context, o Options) (*PKI, error) {
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	p := &PKI{clock: o.Clock}
	l := loader{ctx: ctx, src: o.Source, st: o.Store, now: o.Clock.Now}

	sshKey, err := l.load(keys.Spec{Name: SSHCAKey, Label: "SSH CA",
		Missing: "servers and hosts trust it to sign the gateway's certificates. " + restore +
			"; a new CA would have to be trusted by every server and host again",
		Generate: func() ([]byte, error) {
			_, k, _ := ed25519.GenerateKey(rand.Reader)
			return encodeKey(k), nil
		}}, ed25519Public)
	if err != nil {
		return nil, err
	}
	p.sshCA, _ = ssh.NewSignerFromSigner(sshKey.(ed25519.PrivateKey))

	tlsKey, err := l.load(keys.Spec{Name: TLSCAKey, Label: "TLS CA",
		Missing: "agents' certificates were issued with it and agents trust it. " + restore +
			"; a new CA would need every server and host to join again",
		Generate: func() ([]byte, error) { return newTLSCA(o.Clock.Now()) }}, tlsCAPublic)
	if err != nil {
		return nil, err
	}
	p.tlsKey = tlsKey.(*ecdsa.PrivateKey)
	if p.tlsCA, p.caPEM, err = l.tlsCert(p.tlsKey); err != nil {
		return nil, err
	}

	oidcKey, err := l.load(keys.Spec{Name: OIDCKey, Label: "OIDC signing key",
		Missing: "secret stores trust its public key for identity tokens. " + restore +
			"; a new key would have to be trusted by every secret store again",
		Generate: func() ([]byte, error) {
			// GenerateKey fails only for sizes under 1024 bits.
			k, _ := rsa.GenerateKey(rand.Reader, rsaBits)
			return encodeKey(k), nil
		}}, oidcPublic)
	if err != nil {
		return nil, err
	}
	p.oidc = oidcKey.(*rsa.PrivateKey)

	hostKey, err := l.load(keys.Spec{Name: GatewayHostKey, Label: "gateway host key",
		Missing: "users' SSH clients know the gateway by it. " + restore +
			"; a new key would make every user's SSH client warn that the gateway's host key changed",
		Generate: func() ([]byte, error) {
			_, k, _ := ed25519.GenerateKey(rand.Reader)
			return encodeKey(k), nil
		}}, ed25519Public)
	if err != nil {
		return nil, err
	}
	p.host, _ = ssh.NewSignerFromSigner(hostKey.(ed25519.PrivateKey))
	return p, nil
}

// encodeKey writes a private key as a PKCS #8 PEM block. It is only
// given the key types MarshalPKCS8PrivateKey takes.
func encodeKey(k crypto.Signer) []byte {
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// newTLSCA makes the TLS CA's key and self-signed root, one file of two
// PEM blocks.
func newTLSCA(now time.Time) ([]byte, error) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyPEM := encodeKey(k)
	tmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{CommonName: "Tidepool agent CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	// Signing a template this function made with its own key can't fail.
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	return append(keyPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...), nil
}

// randomSerial is a random 128-bit serial number.
func randomSerial() *big.Int {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[0] &= 0x7f
	return new(big.Int).SetBytes(b)
}

// publicCheck returns the public key of a parsed private key in DER, or
// an error when the key is of the wrong type.
type publicCheck func(k any) ([]byte, error)

func ed25519Public(k any) ([]byte, error) {
	e, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("is not an Ed25519 key")
	}
	return x509.MarshalPKIXPublicKey(e.Public())
}

func tlsCAPublic(k any) ([]byte, error) {
	e, ok := k.(*ecdsa.PrivateKey)
	if !ok || e.Curve != elliptic.P256() {
		return nil, errors.New("is not an ECDSA P-256 key")
	}
	return x509.MarshalPKIXPublicKey(e.Public())
}

func oidcPublic(k any) ([]byte, error) {
	r, ok := k.(*rsa.PrivateKey)
	if !ok || r.N.BitLen() < 2048 {
		return nil, errors.New("is not an RSA key of at least 2048 bits")
	}
	return x509.MarshalPKIXPublicKey(r.Public())
}

// loader loads keys and checks them against pki_keys.
type loader struct {
	ctx context.Context
	src keys.Source
	st  *store.Store
	now func() time.Time
	// data is the last key file's contents, for the TLS CA's
	// certificate.
	data []byte
	name string
}

// load reads or makes the key, parses its private key, and checks its
// fingerprint against the one recorded, recording it the first time.
func (l *loader) load(s keys.Spec, pub publicCheck) (any, error) {
	var recorded string
	err := l.st.ReadDB().QueryRowContext(l.ctx, `SELECT fingerprint FROM pki_keys WHERE name = ?`, s.Name).Scan(&recorded)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("pki: reading the recorded keys: %w", err)
	}
	data, _, err := keys.Ensure(l.src, s, recorded != "")
	if err != nil {
		return nil, err
	}
	l.data, l.name = data, s.Name
	where := l.src.Describe(s.Name)
	k, err := parseKey(data)
	if err != nil {
		return nil, fmt.Errorf("pki: the %s %s %w", s.Label, where, err)
	}
	der, err := pub(k)
	if err != nil {
		return nil, fmt.Errorf("pki: the %s %s %w", s.Label, where, err)
	}
	fp := Fingerprint(der)
	switch {
	case recorded == "":
		if _, err := l.st.DB().ExecContext(l.ctx, `INSERT INTO pki_keys (name, fingerprint, created_at) VALUES (?, ?, ?)
			ON CONFLICT (name) DO NOTHING`, s.Name, fp, l.now().UTC()); err != nil {
			return nil, fmt.Errorf("pki: recording the %s: %w", s.Label, err)
		}
	case recorded != fp:
		return nil, fmt.Errorf("pki: the %s %s holds another key (SHA-256 %s) than the one in use (SHA-256 %s). %s",
			s.Label, where, fp, recorded, restore)
	}
	return k, nil
}

// parseKey reads the first PRIVATE KEY block of a key file.
func parseKey(data []byte) (any, error) {
	b := decodePEM(data, "PRIVATE KEY")
	if b == nil {
		return nil, errors.New("holds no PRIVATE KEY PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("holds a private key that can't be read: %w", err)
	}
	return k, nil
}

// tlsCert reads the CA certificate from the TLS CA's file, which load
// read last, and checks that it is a CA for the file's key.
func (l *loader) tlsCert(key *ecdsa.PrivateKey) (*x509.Certificate, []byte, error) {
	where := l.src.Describe(l.name)
	b := decodePEM(l.data, "CERTIFICATE")
	if b == nil {
		return nil, nil, fmt.Errorf("pki: the TLS CA %s holds no CERTIFICATE PEM block. %s", where, restore)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: the TLS CA %s holds a certificate that can't be read: %w", where, err)
	}
	k, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !c.IsCA || !ok || !k.Equal(key.Public()) {
		return nil, nil, fmt.Errorf("pki: the TLS CA %s holds a certificate that isn't a CA for its key. %s", where, restore)
	}
	return c, pem.EncodeToMemory(b), nil
}

// Fingerprint is the hex SHA-256 of a DER public key.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// SSHCA returns the SSH CA's signer.
func (p *PKI) SSHCA() ssh.Signer { return p.sshCA }

// SSHCAPublicKey returns the SSH CA's public key in authorized_keys
// form, for TrustedUserCAKeys.
func (p *PKI) SSHCAPublicKey() string {
	return string(ssh.MarshalAuthorizedKey(p.sshCA.PublicKey()))
}

// GatewayHostKey returns the SSH gateway's host key.
func (p *PKI) GatewayHostKey() ssh.Signer { return p.host }

// TLSCA returns the TLS CA's root certificate.
func (p *PKI) TLSCA() *x509.Certificate { return p.tlsCA }

// TLSCAPEM returns the TLS CA's root certificate as PEM, as user-data
// carries it (§7.4.1).
func (p *PKI) TLSCAPEM() []byte { return append([]byte(nil), p.caPEM...) }

// CertPool returns a pool holding the TLS CA's root.
func (p *PKI) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.tlsCA)
	return pool
}

// OIDCSigner returns the OIDC signing key.
func (p *PKI) OIDCSigner() crypto.Signer { return p.oidc }

// TLSCASigner returns the TLS CA's key, which also signs the agent
// binaries the control server serves (§7.6.4): agents check them against
// the CA certificate they already trust.
func (p *PKI) TLSCASigner() crypto.Signer { return p.tlsKey }
