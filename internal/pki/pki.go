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
//
// The SSH CA, the TLS CA and the OIDC key can be rotated (§8.7.4): a
// rotation makes a new generation of the key, next to the one in use,
// in its own file (<name>.<generation>.key). Each generation is next
// (published and trusted, signing nothing), active (signing), retiring
// (trusted, signing nothing) or retired (its file deleted); see
// rotate.go.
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
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/keys"
	"github.com/josegonzalez/tidepool/internal/store"
)

// The key names in the keys.Source, which are also the names pki_keys
// records each key's generations under.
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
	clock clock.Clock
	src   keys.Source
	st    *store.Store
	rec   *audit.Recorder
	log   *slog.Logger
	gen   map[string]func() ([]byte, error)
	host  ssh.Signer

	// rot serializes rotations and their steps.
	rot sync.Mutex
	mu  sync.RWMutex
	// keys holds each rotatable key's generations that aren't retired,
	// oldest first.
	keys    map[string][]*generation
	changed []func(name string)
	// rotation returns when each rotation step is allowed.
	rotation func() config.Rotation
}

// generation is one loaded generation of a key.
type generation struct {
	Key
	sshCA   ssh.Signer
	tlsCert *x509.Certificate
	tlsKey  *ecdsa.PrivateKey
	tlsPEM  []byte
	oidc    *rsa.PrivateKey
}

// Options configures Load.
type Options struct {
	// Source holds the key files; normally keys.DirIn(data_dir).
	Source keys.Source
	// Store records the keys' fingerprints and generations.
	Store *store.Store
	// Clock dates the TLS CA's root and the certificates it issues, and
	// the rotation steps.
	Clock clock.Clock
	// Recorder audits the rotation steps taken outside a write request;
	// nil audits nothing.
	Recorder *audit.Recorder
	// Rotation returns keys.rotation, read at each rotation step; nil
	// uses the defaults.
	Rotation func() config.Rotation
	// Logger logs rotation steps; slog.Default when nil.
	Logger *slog.Logger
	// Generate makes the bytes of a new key by name, in place of the
	// built-in generator, as tests do for the slow RSA key.
	Generate map[string]func() ([]byte, error)
}

// kind describes one of the keys.
type kind struct {
	name    string
	label   string
	missing string
	make    func(now time.Time) ([]byte, error)
	pub     publicCheck
}

var kinds = []kind{
	{name: SSHCAKey, label: "SSH CA",
		missing: "servers and hosts trust it to sign the gateway's certificates. " + restore +
			"; a new CA would have to be trusted by every server and host again",
		make: newEd25519, pub: ed25519Public},
	{name: TLSCAKey, label: "TLS CA",
		missing: "agents' certificates were issued with it and agents trust it. " + restore +
			"; a new CA would need every server and host to join again",
		make: newTLSCA, pub: tlsCAPublic},
	{name: OIDCKey, label: "OIDC signing key",
		missing: "secret stores trust its public key for identity tokens. " + restore +
			"; a new key would have to be trusted by every secret store again",
		make: newRSA, pub: oidcPublic},
	{name: GatewayHostKey, label: "gateway host key",
		missing: "users' SSH clients know the gateway by it. " + restore +
			"; a new key would make every user's SSH client warn that the gateway's host key changed",
		make: newEd25519, pub: ed25519Public},
}

// kindOf returns the kind of a key name.
func kindOf(name string) (kind, bool) {
	for _, k := range kinds {
		if k.name == name {
			return k, true
		}
	}
	return kind{}, false
}

func newEd25519(time.Time) ([]byte, error) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	return encodeKey(k), nil
}

func newRSA(time.Time) ([]byte, error) {
	// GenerateKey fails only for sizes under 1024 bits.
	k, _ := rsa.GenerateKey(rand.Reader, rsaBits)
	return encodeKey(k), nil
}

// Load reads every generation of the four keys that isn't retired,
// making each key that is missing and was never used.
func Load(ctx context.Context, o Options) (*PKI, error) {
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	p := &PKI{clock: o.Clock, src: o.Source, st: o.Store, rec: o.Recorder, log: o.Logger, gen: o.Generate,
		keys: map[string][]*generation{}, rotation: o.Rotation}
	if p.rotation == nil {
		def := config.Default().Keys.Rotation
		p.rotation = func() config.Rotation { return def }
	}
	for _, k := range kinds {
		gens, err := p.loadKind(ctx, k)
		if err != nil {
			return nil, err
		}
		if k.name == GatewayHostKey {
			p.host = gens[0].sshCA
			continue
		}
		p.keys[k.name] = gens
	}
	return p, nil
}

// generate makes a new key's bytes.
func (p *PKI) generate(k kind) ([]byte, error) {
	if g := p.gen[k.name]; g != nil {
		return g()
	}
	return k.make(p.clock.Now())
}

// loadKind reads a key's generations that aren't retired, or makes its
// first when none was ever recorded.
func (p *PKI) loadKind(ctx context.Context, k kind) ([]*generation, error) {
	rows, err := p.readKeys(ctx, k.name, false)
	if err != nil {
		return nil, fmt.Errorf("pki: reading the recorded keys: %w", err)
	}
	if len(rows) == 0 {
		g, err := p.loadFile(k, k.name, "", false)
		if err != nil {
			return nil, err
		}
		now := p.clock.Now().UTC()
		g.Key = Key{Name: k.name, Generation: 1, File: k.name, Fingerprint: g.Fingerprint, State: StateActive,
			CreatedAt: now, ActivatedAt: now}
		if _, err := p.st.DB().ExecContext(ctx, `INSERT INTO pki_keys (name, generation, file, fingerprint, state, created_at, activated_at)
			VALUES (?, 1, ?, ?, 'active', ?, ?) ON CONFLICT DO NOTHING`, k.name, k.name, g.Fingerprint, now, now); err != nil {
			return nil, fmt.Errorf("pki: recording the %s: %w", k.label, err)
		}
		return []*generation{g}, nil
	}
	var gens []*generation
	for _, r := range rows {
		g, err := p.loadFile(k, r.File, r.Fingerprint, true)
		if err != nil {
			return nil, err
		}
		g.Key = r
		gens = append(gens, g)
	}
	return gens, nil
}

// loadFile reads or makes a key file, parses it, and checks its
// fingerprint against recorded, when there is one.
func (p *PKI) loadFile(k kind, file, recorded string, inUse bool) (*generation, error) {
	data, _, err := keys.Ensure(p.src, keys.Spec{Name: file, Label: k.label, Missing: k.missing,
		Generate: func() ([]byte, error) { return p.generate(k) }}, inUse)
	if err != nil {
		return nil, err
	}
	return p.parse(k, file, data, recorded)
}

// parse reads a key file's bytes into a generation, checking its key
// type and, when recorded is set, its fingerprint.
func (p *PKI) parse(k kind, file string, data []byte, recorded string) (*generation, error) {
	where := p.src.Describe(file)
	key, err := parseKey(data)
	if err != nil {
		return nil, fmt.Errorf("pki: the %s %s %w", k.label, where, err)
	}
	der, err := k.pub(key)
	if err != nil {
		return nil, fmt.Errorf("pki: the %s %s %w", k.label, where, err)
	}
	fp := Fingerprint(der)
	if recorded != "" && recorded != fp {
		return nil, fmt.Errorf("pki: the %s %s holds another key (SHA-256 %s) than the one in use (SHA-256 %s). %s",
			k.label, where, fp, recorded, restore)
	}
	g := &generation{Key: Key{Fingerprint: fp}}
	switch k.name {
	case SSHCAKey, GatewayHostKey:
		g.sshCA, _ = ssh.NewSignerFromSigner(key.(ed25519.PrivateKey))
	case TLSCAKey:
		g.tlsKey = key.(*ecdsa.PrivateKey)
		if g.tlsCert, g.tlsPEM, err = tlsCert(where, data, g.tlsKey); err != nil {
			return nil, err
		}
	case OIDCKey:
		g.oidc = key.(*rsa.PrivateKey)
	}
	return g, nil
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

// tlsCert reads the CA certificate from a TLS CA file and checks that it
// is a CA for the file's key.
func tlsCert(where string, data []byte, key *ecdsa.PrivateKey) (*x509.Certificate, []byte, error) {
	b := decodePEM(data, "CERTIFICATE")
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

// active returns a key's active generation.
func (p *PKI) active(name string) *generation {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, g := range p.keys[name] {
		if g.State == StateActive {
			return g
		}
	}
	// Load and every rotation step keep one active generation.
	panic("pki: no active " + name)
}

// published returns a key's generations that are trusted: the active
// one first, then the next one and the retiring one.
func (p *PKI) published(name string) []*generation {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []*generation
	for _, state := range []string{StateActive, StateNext, StateRetiring} {
		for _, g := range p.keys[name] {
			if g.State == state {
				out = append(out, g)
			}
		}
	}
	return out
}

// SSHCA returns the active SSH CA's signer.
func (p *PKI) SSHCA() ssh.Signer { return p.active(SSHCAKey).sshCA }

// SSHCAPublicKey returns the active SSH CA's public key in
// authorized_keys form.
func (p *PKI) SSHCAPublicKey() string {
	return string(ssh.MarshalAuthorizedKey(p.SSHCA().PublicKey()))
}

// SSHCAPublicKeys returns the public keys of the SSH CA that servers'
// sshd trust (TrustedUserCAKeys): the active one first, then the next
// and the retiring one, each in authorized_keys form without its
// newline.
func (p *PKI) SSHCAPublicKeys() []string {
	var out []string
	for _, g := range p.published(SSHCAKey) {
		b := ssh.MarshalAuthorizedKey(g.sshCA.PublicKey())
		out = append(out, string(b[:len(b)-1]))
	}
	return out
}

// GatewayHostKey returns the SSH gateway's host key.
func (p *PKI) GatewayHostKey() ssh.Signer { return p.host }

// TLSCA returns the active TLS CA's root certificate.
func (p *PKI) TLSCA() *x509.Certificate { return p.active(TLSCAKey).tlsCert }

// TLSCAPEM returns the TLS CA bundle, the roots agents trust, as PEM:
// the active root first, then the next and the retiring one. User-data
// carries it (§7.4.2), as do the join and renew answers.
func (p *PKI) TLSCAPEM() []byte {
	var out []byte
	for _, g := range p.published(TLSCAKey) {
		out = append(out, g.tlsPEM...)
	}
	return out
}

// CertPool returns a pool holding the TLS CA's trusted roots.
func (p *PKI) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	for _, g := range p.published(TLSCAKey) {
		pool.AddCert(g.tlsCert)
	}
	return pool
}

// OIDCSigner returns the active OIDC signing key.
func (p *PKI) OIDCSigner() crypto.Signer { return p.active(OIDCKey).oidc }

// OIDCPublicKeys returns the OIDC keys the JWKS publishes: the active
// one first, then the next and the retiring one.
func (p *PKI) OIDCPublicKeys() []*rsa.PublicKey {
	var out []*rsa.PublicKey
	for _, g := range p.published(OIDCKey) {
		out = append(out, &g.oidc.PublicKey)
	}
	return out
}

// TLSCASigner returns the active TLS CA's key, which issues agent
// certificates.
func (p *PKI) TLSCASigner() crypto.Signer { return p.active(TLSCAKey).tlsKey }

// BinarySigner returns the key that signs the agent binaries the control
// server serves (§7.6.4), which agents check against the CA certificates
// they trust: the listener's CA, so the retiring TLS CA while there is
// one, which every agent trusts, even one that trusts a single root
// (§8.7.4).
func (p *PKI) BinarySigner() crypto.Signer { return p.listenerCA().tlsKey }

// listenerCA is the TLS CA generation that issues the agent listener's
// own certificate: the retiring one while there is one, so an agent
// that holds only certificates of the old CA, and may not have the new
// root yet, can still connect (§8.7.4).
func (p *PKI) listenerCA() *generation {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var active *generation
	for _, g := range p.keys[TLSCAKey] {
		switch g.State {
		case StateRetiring:
			return g
		case StateActive:
			active = g
		}
	}
	return active
}
