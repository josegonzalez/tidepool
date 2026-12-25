// Package pkitest gives tests a keys folder for pki.Load that already
// holds an OIDC signing key, so a test doesn't make an RSA 3072 key of
// its own: that takes a large share of a test's time under the race
// detector. The folder also holds an SSH CA key and a gateway host key
// of its own, written without the syncs to disk keys.Dir.Create does
// for each key, which were most of pki.Load's time in a test. pki.Load
// makes the TLS CA, whose root is dated by the test's clock, as before.
package pkitest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	_ "embed" // the testing keys
	"encoding/pem"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/josegonzalez/tidepool/internal/keys"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// testingKeys are four RSA keys made for the tests: one of 3072 bits,
// the size pki makes, and three of 2048. They sign nothing outside them.
// Finding their primes in each test binary took a twentieth of the
// tests' CPU time on CI. Their blocks are named TESTING KEY, as in Go's
// own tests, so that no scanner takes them for leaked ones.
//
//go:embed testdata/oidc.pem
var testingKeys []byte

// oidcKeys are the testing keys as pki writes a key, each a PKCS #8 PEM
// block.
var oidcKeys = sync.OnceValue(func() [][]byte {
	var out [][]byte
	for b, rest := pem.Decode(testingKeys); b != nil; b, rest = pem.Decode(rest) {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b.Bytes}))
	}
	return out
})

// oidcKey is the OIDC signing key every Keys folder holds.
func oidcKey() []byte { return oidcKeys()[0] }

// spareOIDCKeys are more OIDC keys, which Generate hands out for
// rotations.
func spareOIDCKeys() [][]byte { return oidcKeys()[1:] }

// Generate returns generators for pki.Options.Generate that hand out
// premade OIDC keys, so a test that rotates the OIDC key doesn't make an
// RSA key of its own: each call gives the next of three keys, round,
// none of them the one Keys writes.
func Generate() map[string]func() ([]byte, error) {
	var mu sync.Mutex
	n := 0
	return map[string]func() ([]byte, error){pki.OIDCKey: func() ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		k := spareOIDCKeys()[n%3]
		n++
		return k, nil
	}}
}

// Keys returns a new keys folder in a temporary directory of the test
// holding the shared OIDC signing key, and an SSH CA key and a gateway
// host key of the folder's own, for pki.Options.Source.
func Keys(tb testing.TB) keys.Dir {
	tb.Helper()
	dir := keys.Dir(tb.TempDir())
	Into(tb, dir)
	return dir
}

// Into writes the shared OIDC signing key, a new SSH CA key and a new
// gateway host key into dir, making the folder when it doesn't exist,
// for a test that runs pki.Load on a folder of its own choosing, such as
// a server's <data_dir>/keys. The files are as keys.Dir.Create leaves
// them, but not synced to disk; a file that exists is an error.
func Into(tb testing.TB, dir keys.Dir) {
	tb.Helper()
	if err := os.MkdirAll(string(dir), 0o700); err != nil {
		tb.Fatalf("pkitest: making the keys folder: %v", err)
	}
	for name, data := range map[string][]byte{pki.OIDCKey: oidcKey(), pki.SSHCAKey: newEd25519(), pki.GatewayHostKey: newEd25519()} {
		if err := create(filepath.Join(string(dir), name), data); err != nil {
			tb.Fatalf("pkitest: writing %s: %v", name, err)
		}
	}
}

// newEd25519 is a new Ed25519 key as pki writes one: a PKCS #8 PEM
// block.
func newEd25519() []byte {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// create writes a new file with mode 0600 and never replaces one.
func create(path string, data []byte) error {
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
