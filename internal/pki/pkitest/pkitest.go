// Package pkitest gives tests a keys folder for pki.Load that already
// holds an OIDC signing key, so a test doesn't make an RSA 3072 key of
// its own: that takes a large share of a test's time under the race
// detector. pki.Load makes the SSH and TLS CAs, which are quick to make
// and date their root by the test's clock, as before.
package pkitest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"sync"
	"testing"

	"github.com/josegonzalez/tidepool/internal/keys"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// oidcKey is the OIDC signing key every Keys folder holds, made once per
// test binary.
var oidcKey = sync.OnceValue(func() []byte {
	// GenerateKey fails only for sizes under 1024 bits.
	k, _ := rsa.GenerateKey(rand.Reader, 3072)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
})

// spareOIDCKeys are more OIDC keys, made once per test binary, which
// Generate hands out for rotations.
var spareOIDCKeys = sync.OnceValue(func() [][]byte {
	out := make([][]byte, 3)
	for i := range out {
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		out[i] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	return out
})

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
// holding the shared OIDC signing key, for pki.Options.Source.
func Keys(tb testing.TB) keys.Dir {
	tb.Helper()
	dir := keys.Dir(tb.TempDir())
	Into(tb, dir)
	return dir
}

// Into writes the shared OIDC signing key into dir, making the folder
// when it doesn't exist, for a test that runs pki.Load on a folder of
// its own choosing, such as a server's <data_dir>/keys.
func Into(tb testing.TB, dir keys.Dir) {
	tb.Helper()
	if err := dir.Create(pki.OIDCKey, oidcKey()); err != nil {
		tb.Fatalf("pkitest: writing the OIDC signing key: %v", err)
	}
}
