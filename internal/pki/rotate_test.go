package pki_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/keys"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
)

// rotEnv is a keys folder that already holds an OIDC key, loaded with
// premade OIDC keys for rotations.
type rotEnv struct {
	*env
	rec *audit.Recorder
}

func newRotEnv(t *testing.T) *rotEnv {
	t.Helper()
	e := newEnv(t)
	e.dir = string(pkitest.Keys(t))
	return &rotEnv{env: e, rec: audit.New(audit.Options{Store: e.st, Clock: e.clock})}
}

func (e *rotEnv) load(t *testing.T) *pki.PKI {
	t.Helper()
	p, err := pki.Load(t.Context(), pki.Options{Source: keys.Dir(e.dir), Store: e.st, Clock: e.clock, Recorder: e.rec,
		Generate: pkitest.Generate()})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// states returns the key's generations' states, oldest first.
func states(t *testing.T, p *pki.PKI, name string) []string {
	t.Helper()
	ks, err := p.Keys(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, k := range ks {
		if k.Name == name {
			out = append(out, k.State)
		}
	}
	return out
}

// actions returns the audit actions recorded for keys, oldest first.
func (e *rotEnv) actions(t *testing.T) []string {
	t.Helper()
	rows, err := e.st.ReadDB().QueryContext(t.Context(), `SELECT action || ':' || actor_kind FROM audit_events WHERE target_type = 'pki_key' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

func signedBy(t *testing.T, p *pki.PKI) ssh.PublicKey {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	c, err := p.SignUserCert(pki.UserCertRequest{Key: k, Principal: "p"})
	if err != nil {
		t.Fatal(err)
	}
	return c.SignatureKey
}

func TestRotateSSHCA(t *testing.T) {
	t.Parallel()
	e := newRotEnv(t)
	p := e.load(t)
	var changes []string
	var mu sync.Mutex
	p.OnChange(func(name string) { mu.Lock(); changes = append(changes, name); mu.Unlock() })
	old := p.SSHCAPublicKey()
	k, err := p.Rotate(audit.WithActor(t.Context(), audit.Actor{Kind: audit.KindUser, ID: "u1", Name: "admin"}), pki.SSHCAKey, false)
	if err != nil {
		t.Fatal(err)
	}
	if k.Generation != 2 || k.File != "ssh-ca.2.key" || k.State != pki.StateNext || !k.ActivateAt.Equal(start.Add(time.Hour)) {
		t.Errorf("Rotate = %+v", k)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "ssh-ca.2.key")); err != nil {
		t.Fatal(err)
	}
	// Published, not signing.
	pubs := p.SSHCAPublicKeys()
	if len(pubs) != 2 || pubs[0]+"\n" != old || pubs[1] == pubs[0] || p.SSHCAPublicKey() != old {
		t.Fatalf("SSHCAPublicKeys = %q", pubs)
	}
	if got := string(ssh.MarshalAuthorizedKey(signedBy(t, p))); got != old {
		t.Error("a next key signs")
	}
	if _, err := p.Rotate(t.Context(), pki.SSHCAKey, false); !errors.Is(err, pki.ErrRotationInProgress) {
		t.Errorf("a second Rotate = %v", err)
	}
	// Not due yet.
	e.clock.Advance(time.Hour - time.Second)
	if err := p.Advance(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := states(t, p, pki.SSHCAKey); strings.Join(got, ",") != "active,next" {
		t.Fatalf("states = %v", got)
	}
	e.clock.Advance(time.Second)
	if err := p.Advance(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := states(t, p, pki.SSHCAKey); strings.Join(got, ",") != "retiring,active" {
		t.Fatalf("states = %v", got)
	}
	if got := string(ssh.MarshalAuthorizedKey(signedBy(t, p))); got != pubs[1]+"\n" {
		t.Error("the new key doesn't sign")
	}
	if got := p.SSHCAPublicKeys(); len(got) != 2 || got[0] != pubs[1] || got[1] != pubs[0] {
		t.Errorf("SSHCAPublicKeys after activation = %q", got)
	}
	if _, err := p.Rotate(t.Context(), pki.SSHCAKey, false); !errors.Is(err, pki.ErrRotationInProgress) {
		t.Errorf("Rotate while retiring = %v", err)
	}
	e.clock.Advance(pki.Policies[pki.SSHCAKey].Retire)
	if err := p.Advance(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := states(t, p, pki.SSHCAKey); strings.Join(got, ",") != "retired,active" {
		t.Fatalf("states = %v", got)
	}
	if _, err := os.Stat(filepath.Join(e.dir, pki.SSHCAKey)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the retired key's file = %v", err)
	}
	if got := p.SSHCAPublicKeys(); len(got) != 1 || got[0] != pubs[1] {
		t.Errorf("SSHCAPublicKeys after retirement = %q", got)
	}
	mu.Lock()
	if strings.Join(changes, ",") != "ssh-ca.key,ssh-ca.key,ssh-ca.key" {
		t.Errorf("changes = %v", changes)
	}
	mu.Unlock()
	if got := strings.Join(e.actions(t), ","); got != "pki_key.rotate:user,pki_key.activate:system,pki_key.retire:system" {
		t.Errorf("audit = %s", got)
	}
	// A restart loads only the active key, and a new rotation is
	// generation 3.
	again := e.load(t)
	if again.SSHCAPublicKey() != pubs[1]+"\n" || len(again.SSHCAPublicKeys()) != 1 {
		t.Error("a restart has other keys")
	}
	k, err = again.Rotate(t.Context(), pki.SSHCAKey, false)
	if err != nil || k.Generation != 3 || k.File != "ssh-ca.3.key" {
		t.Errorf("third Rotate = %+v, %v", k, err)
	}
}

func TestRotateImmediate(t *testing.T) {
	t.Parallel()
	e := newRotEnv(t)
	p := e.load(t)
	oldKID := p.OIDCPublicKeys()[0]
	k, err := p.Rotate(t.Context(), pki.OIDCKey, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := states(t, p, pki.OIDCKey); strings.Join(got, ",") != "retired,active" {
		t.Fatalf("states = %v", got)
	}
	if pubs := p.OIDCPublicKeys(); len(pubs) != 1 || pubs[0].Equal(oldKID) || !pubs[0].Equal(p.OIDCSigner().Public()) {
		t.Errorf("OIDC keys after an immediate rotation = %d", len(pubs))
	}
	if k.Generation != 2 {
		t.Errorf("Rotate = %+v", k)
	}
	if _, err := p.Rotate(t.Context(), pki.TLSCAKey, true); !errors.Is(err, pki.ErrNoImmediate) {
		t.Errorf("immediate TLS CA = %v", err)
	}
	if _, err := p.Rotate(t.Context(), pki.GatewayHostKey, false); !errors.Is(err, pki.ErrUnknownKey) {
		t.Errorf("gateway host key = %v", err)
	}
	if _, err := p.Cancel(t.Context(), "nope"); !errors.Is(err, pki.ErrUnknownKey) {
		t.Errorf("Cancel unknown = %v", err)
	}
	if !pki.Rotatable(pki.TLSCAKey) || pki.Rotatable(pki.GatewayHostKey) {
		t.Error("Rotatable")
	}
}

func TestRotateOIDCPublishesBothKeys(t *testing.T) {
	t.Parallel()
	e := newRotEnv(t)
	p := e.load(t)
	signer := p.OIDCSigner()
	if _, err := p.Rotate(t.Context(), pki.OIDCKey, false); err != nil {
		t.Fatal(err)
	}
	pubs := p.OIDCPublicKeys()
	if len(pubs) != 2 || !pubs[0].Equal(signer.Public()) || p.OIDCSigner() != signer {
		t.Fatalf("OIDC keys during publish = %d", len(pubs))
	}
	e.clock.Advance(pki.Policies[pki.OIDCKey].Publish)
	if err := p.Advance(t.Context()); err != nil {
		t.Fatal(err)
	}
	if pubs := p.OIDCPublicKeys(); len(pubs) != 2 || !pubs[0].Equal(p.OIDCSigner().Public()) || !pubs[1].Equal(signer.Public()) {
		t.Error("the JWKS order after activation isn't active then retiring")
	}
}

func TestCancelRotation(t *testing.T) {
	t.Parallel()
	e := newRotEnv(t)
	p := e.load(t)
	if _, err := p.Cancel(t.Context(), pki.SSHCAKey); !errors.Is(err, pki.ErrNoNextKey) {
		t.Errorf("Cancel without a next key = %v", err)
	}
	if _, err := p.Rotate(t.Context(), pki.SSHCAKey, false); err != nil {
		t.Fatal(err)
	}
	k, err := p.Cancel(t.Context(), pki.SSHCAKey)
	if err != nil || k.Generation != 2 {
		t.Fatalf("Cancel = %+v, %v", k, err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "ssh-ca.2.key")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the cancelled key's file = %v", err)
	}
	if got := states(t, p, pki.SSHCAKey); strings.Join(got, ",") != "active" || len(p.SSHCAPublicKeys()) != 1 {
		t.Errorf("states = %v", got)
	}
	if got := strings.Join(e.actions(t), ","); got != "pki_key.rotate:system,pki_key.cancel:system" {
		// No actor in the context: the recorder's default.
		if !strings.HasPrefix(got, "pki_key.rotate:") || !strings.Contains(got, "pki_key.cancel:") {
			t.Errorf("audit = %s", got)
		}
	}
	// A file left by a rotation that stopped before recording it is
	// replaced.
	if err := os.WriteFile(filepath.Join(e.dir, "ssh-ca.2.key"), []byte("left"), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := p.Rotate(t.Context(), pki.SSHCAKey, false); err != nil || k.Generation != 2 {
		t.Fatalf("Rotate over a leftover = %+v, %v", k, err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "ssh-ca.2.key")); bytes.Equal(b, []byte("left")) {
		t.Error("the leftover file was kept")
	}
}

func TestRotateTLSCA(t *testing.T) {
	t.Parallel()
	e := newRotEnv(t)
	p := e.load(t)
	oldCA := p.TLSCA()
	cfg, err := p.AgentTLSConfig("tidepool.example.com")
	if err != nil {
		t.Fatal(err)
	}
	listener := func() *x509.Certificate {
		t.Helper()
		c, err := cfg.GetCertificate(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatal(err)
		}
		issuer, _ := x509.ParseCertificate(c.Certificate[1])
		return issuer
	}
	clientCAs := func() int {
		t.Helper()
		c, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatal(err)
		}
		return len(c.ClientCAs.Subjects()) //nolint:staticcheck // counting the roots
	}
	if clientCAs() != 1 {
		t.Fatal("ClientCAs before the rotation")
	}
	if _, err := p.Rotate(t.Context(), pki.TLSCAKey, false); err != nil {
		t.Fatal(err)
	}
	bundle := certs(t, p.TLSCAPEM())
	if len(bundle) != 2 || !bundle[0].Equal(oldCA) || clientCAs() != 2 {
		t.Fatalf("bundle during publish = %d certificates", len(bundle))
	}
	newCA := bundle[1]
	if !p.TLSCA().Equal(oldCA) || !listener().Equal(oldCA) {
		t.Error("the next CA issues")
	}
	e.clock.Advance(time.Hour)
	if err := p.Advance(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The new CA issues agents' certificates and signs binaries; the
	// listener's stays the old CA's until it is retired.
	if !p.TLSCA().Equal(newCA) || !listener().Equal(oldCA) {
		t.Error("after activation: wrong issuers")
	}
	if pub, ok := p.TLSCASigner().Public().(*ecdsa.PublicKey); !ok || !pub.Equal(newCA.PublicKey) {
		t.Error("the binaries' signer isn't the new CA")
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	req, _ := pki.ParseCSR(csr(t, k))
	ac, err := p.IssueAgent(pki.Identity{Kind: pki.KindVM, ID: "vm1"}, req)
	if err != nil {
		t.Fatal(err)
	}
	leaf := certs(t, ac.PEM)[0]
	if err := leaf.CheckSignatureFrom(newCA); err != nil {
		t.Errorf("the agent's certificate isn't the new CA's: %v", err)
	}
	if b := certs(t, p.TLSCAPEM()); len(b) != 2 || !b[0].Equal(newCA) || !b[1].Equal(oldCA) {
		t.Error("the bundle after activation isn't active then retiring")
	}
	e.clock.Advance(pki.Policies[pki.TLSCAKey].Retire)
	if err := p.Advance(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !listener().Equal(newCA) || clientCAs() != 1 || len(certs(t, p.TLSCAPEM())) != 1 {
		t.Error("after retirement the old CA is still used or trusted")
	}
}

func certs(t *testing.T, data []byte) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
}

func TestLoadCarriesOnARotation(t *testing.T) {
	t.Parallel()
	e := newRotEnv(t)
	p := e.load(t)
	if _, err := p.Rotate(t.Context(), pki.SSHCAKey, false); err != nil {
		t.Fatal(err)
	}
	pubs := p.SSHCAPublicKeys()
	again := e.load(t)
	if got := again.SSHCAPublicKeys(); strings.Join(got, "|") != strings.Join(pubs, "|") {
		t.Fatalf("a restart's keys = %q", got)
	}
	// Run takes the steps that came due while the server was stopped.
	e.clock.Advance(3 * time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	changed := make(chan string, 4)
	again.OnChange(func(name string) { changed <- name })
	waits := make(chan time.Duration, 4)
	again.SetWaiting(func(d time.Duration) { waits <- d })
	go func() { again.Run(ctx); close(done) }()
	<-changed
	// The old key retires an overlap after the activation, which was
	// late; Run waits at most an hour at a time.
	var waited time.Duration
	for retired := false; !retired; {
		select {
		case <-changed:
			retired = true
		case d := <-waits:
			e.clock.Advance(d)
			waited += d
		}
	}
	if waited != pki.Policies[pki.SSHCAKey].Retire {
		t.Errorf("waited %v for the retirement", waited)
	}
	if got := states(t, again, pki.SSHCAKey); strings.Join(got, ",") != "retired,active" {
		t.Errorf("states = %v", got)
	}
	cancel()
	<-done

	// A next key whose file is gone stops the server.
	e2 := newRotEnv(t)
	p2 := e2.load(t)
	if _, err := p2.Rotate(t.Context(), pki.SSHCAKey, false); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(e2.dir, "ssh-ca.2.key")); err != nil {
		t.Fatal(err)
	}
	_, err := pki.Load(t.Context(), pki.Options{Source: keys.Dir(e2.dir), Store: e2.st, Clock: e2.clock})
	if err == nil || !strings.Contains(err.Error(), "ssh-ca.2.key is missing") {
		t.Errorf("Load = %v", err)
	}
}

func TestRunTakesStepsOnTime(t *testing.T) {
	t.Parallel()
	e := newRotEnv(t)
	p := e.load(t)
	changed := make(chan string, 8)
	p.OnChange(func(name string) { changed <- name })
	waits := make(chan time.Duration, 8)
	p.SetWaiting(func(d time.Duration) { waits <- d })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	// With nothing to do, Run waits an hour.
	if d := <-waits; d != time.Hour {
		t.Errorf("first wait = %v", d)
	}
	if _, err := p.Rotate(t.Context(), pki.OIDCKey, false); err != nil {
		t.Fatal(err)
	}
	<-changed
	// The rotation woke Run, which waits at most an hour at a time for
	// the publish period.
	publish := pki.Policies[pki.OIDCKey].Publish
	for publish > 0 {
		d := <-waits
		e.clock.Advance(d)
		publish -= d
	}
	if got := <-changed; got != pki.OIDCKey {
		t.Errorf("changed %q", got)
	}
	if d := <-waits; d != pki.Policies[pki.OIDCKey].Retire {
		t.Errorf("wait for the retirement = %v", d)
	}
	e.clock.Advance(pki.Policies[pki.OIDCKey].Retire)
	<-changed
	if got := states(t, p, pki.OIDCKey); strings.Join(got, ",") != "retired,active" {
		t.Errorf("states = %v", got)
	}
	cancel()
	<-done
}

func TestRotateStoreErrors(t *testing.T) {
	t.Parallel()
	e := newRotEnv(t)
	p := e.load(t)
	if _, err := p.Rotate(t.Context(), pki.SSHCAKey, false); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Hour)
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.Advance(t.Context()); err == nil || !strings.Contains(err.Error(), "activating") {
		t.Errorf("Advance = %v", err)
	}
	if _, err := p.Cancel(t.Context(), pki.SSHCAKey); err == nil {
		t.Error("Cancel succeeded without a store")
	}
	if _, err := p.Rotate(t.Context(), pki.TLSCAKey, false); err == nil {
		t.Error("Rotate succeeded without a store")
	}
	if _, err := p.Keys(t.Context()); err == nil {
		t.Error("Keys succeeded without a store")
	}
	// Run logs the failure and tries again a minute later.
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	if err := e.clock.BlockUntil(ctx, 1); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
}

func TestRotateRecordFails(t *testing.T) {
	t.Parallel()
	e := newRotEnv(t)
	p := e.load(t)
	// Recording the new key fails: its file is removed.
	if _, err := e.st.DB().ExecContext(t.Context(), `CREATE TRIGGER no_next BEFORE INSERT ON pki_keys BEGIN SELECT RAISE(FAIL, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Rotate(t.Context(), pki.SSHCAKey, false); err == nil || !strings.Contains(err.Error(), "recording") {
		t.Fatalf("Rotate = %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "ssh-ca.2.key")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the unrecorded key's file = %v", err)
	}
}
