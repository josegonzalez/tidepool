package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// identityFile holds the agent's identity in its state directory: its
// key and then its certificate, PEM, so one rename replaces both.
const identityFile = "agent.pem"

// Identity is the agent's key and certificate.
type Identity struct {
	Cert       tls.Certificate
	Leaf       *x509.Certificate
	RenewAfter time.Time
}

// renewAfter is half the certificate's lifetime, when the agent renews
// it (§7.4.4).
func renewAfter(leaf *x509.Certificate) time.Time {
	return leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
}

// newKey makes the agent's key and a certificate request for it. The
// key never leaves the machine.
func newKey() (*ecdsa.PrivateKey, string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// A P-256 key always signs a request.
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// identityFrom pairs a key with the certificate the server issued for
// it.
func identityFrom(k *ecdsa.PrivateKey, certPEM []byte) (Identity, error) {
	b, _ := pem.Decode(certPEM)
	if b == nil || b.Type != "CERTIFICATE" {
		return Identity{}, errors.New("agent: the server sent no certificate")
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return Identity{}, fmt.Errorf("agent: reading the certificate: %w", err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(k.Public()) {
		return Identity{}, errors.New("agent: the certificate is not for the agent's key")
	}
	return Identity{Cert: tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: k, Leaf: leaf}, Leaf: leaf,
		RenewAfter: renewAfter(leaf)}, nil
}

// errNoIdentity means the state directory holds no identity yet.
var errNoIdentity = errors.New("agent: no identity")

// loadIdentity reads the identity from dir, or errNoIdentity.
func loadIdentity(dir string) (Identity, error) {
	data, err := os.ReadFile(filepath.Join(dir, identityFile)) // #nosec G304 -- the operator's state directory.
	if errors.Is(err, fs.ErrNotExist) {
		return Identity{}, errNoIdentity
	}
	if err != nil {
		return Identity{}, err
	}
	b, rest := pem.Decode(data)
	if b == nil || b.Type != "EC PRIVATE KEY" {
		return Identity{}, fmt.Errorf("%w: %s holds no key", errBadIdentity, identityFile)
	}
	k, err := x509.ParseECPrivateKey(b.Bytes)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: reading %s: %w", errBadIdentity, identityFile, err)
	}
	id, err := identityFrom(k, rest)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %w", errBadIdentity, err)
	}
	return id, nil
}

// errBadIdentity means the stored identity can't be used: it doesn't
// parse, or its key and certificate don't match.
var errBadIdentity = errors.New("agent: the stored identity is damaged")

// saveIdentity writes the identity to dir, readable only by its owner:
// the key and the certificate in one file, written whole, renamed into
// place, and the directory synced, so a crash leaves the old identity or
// the new one, never half of each.
func saveIdentity(dir string, id Identity) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	der, err := x509.MarshalECPrivateKey(id.Cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		return err
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.Leaf.Raw})...)
	return writeFile(dir, identityFile, data)
}

// dropIdentity removes the identity, as when its certificate expired or
// was refused: the agent then joins without presenting it (§7.4.4).
func dropIdentity(dir string) error {
	if err := os.Remove(filepath.Join(dir, identityFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// writeFile writes data to dir/name, mode 0600, through a temporary
// file renamed into place, and syncs dir so the rename lasts.
func writeFile(dir, name string, data []byte) error {
	return withPath(filepath.Join(dir, name), replaceFile(dir, name, data))
}

func replaceFile(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, name+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

// syncDir syncs dir's entries to disk.
func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the operator's state directory.
	if err != nil {
		return err
	}
	serr := d.Sync()
	return errors.Join(serr, d.Close())
}
