package pkitest

import (
	"bytes"
	"crypto/rsa"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/keys"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

func TestGenerate(t *testing.T) {
	t.Parallel()
	gen := Generate()[pki.OIDCKey]
	seen := map[string]bool{}
	for range 4 {
		b, err := gen()
		if err != nil || !strings.Contains(string(b), "PRIVATE KEY") {
			t.Fatalf("gen = %q, %v", b, err)
		}
		seen[string(b)] = true
	}
	if len(seen) != 3 {
		t.Errorf("made %d keys, want the 3 spares in turn", len(seen))
	}
}

func TestKeys(t *testing.T) {
	t.Parallel()
	a, b := Keys(t), Keys(t)
	if a == b {
		t.Fatal("two calls share a keys folder")
	}
	load := func(dir keys.Dir) *pki.PKI {
		t.Helper()
		p, err := pki.Load(t.Context(), pki.Options{Source: dir, Store: storetest.New(t), Clock: clock.New()})
		if err != nil {
			t.Fatalf("Load(%s): %v", dir, err)
		}
		return p
	}
	pa, pb := load(a), load(b)
	if !pa.OIDCSigner().Public().(*rsa.PublicKey).Equal(pb.OIDCSigner().Public()) {
		t.Error("the folders hold different OIDC keys")
	}
	// The TLS CA is made by Load, for each folder, and each folder has
	// an SSH CA and a gateway host key of its own.
	if pa.TLSCA().Equal(pb.TLSCA()) {
		t.Error("the folders share a TLS CA")
	}
	if pa.SSHCAPublicKey() == pb.SSHCAPublicKey() {
		t.Error("the folders share an SSH CA")
	}
	if bytes.Equal(pa.GatewayHostKey().PublicKey().Marshal(), pb.GatewayHostKey().PublicKey().Marshal()) {
		t.Error("the folders share a gateway host key")
	}
	// Load made neither: they are the files Keys wrote.
	for _, name := range []string{pki.SSHCAKey, pki.GatewayHostKey, pki.OIDCKey} {
		if fi, err := os.Stat(filepath.Join(string(a), name)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v", name, fi, err)
		}
	}
}

type fakeTB struct {
	testing.TB
	dir   string
	fatal string
}

func (f *fakeTB) Helper()         {}
func (f *fakeTB) TempDir() string { return f.dir }
func (f *fakeTB) Fatalf(format string, args ...any) {
	f.fatal = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

func TestKeysWriteFails(t *testing.T) {
	t.Parallel()
	// A file where the folder should be.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tb := &fakeTB{TB: t, dir: file}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Keys(tb)
	}()
	<-done
	if !strings.Contains(tb.fatal, "pkitest: making the keys folder") {
		t.Errorf("Fatalf message = %q", tb.fatal)
	}
}

func TestIntoNeverReplaces(t *testing.T) {
	t.Parallel()
	dir := keys.Dir(t.TempDir())
	Into(t, dir)
	tb := &fakeTB{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Into(tb, dir)
	}()
	<-done
	if !strings.Contains(tb.fatal, "pkitest: writing ") || !strings.Contains(tb.fatal, "file exists") {
		t.Errorf("Fatalf message = %q", tb.fatal)
	}
}
