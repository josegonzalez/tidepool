package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// TestAgentTakesRotatedKeys rotates the SSH CA and the TLS CA while an
// agent is connected (§8.7.4): a refresh makes it write the SSH CA's
// keys sshd trusts and save the new TLS bundle at once, it renews with
// a certificate of the new CA once that is active, and it still
// connects once the old CA is retired and the listener's certificate
// comes from the new one.
func TestAgentTakesRotatedKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	m := agenttest.New(t)
	m.Write(SSHCAFile, testCAKey+"\n")
	setPlan := func() {
		p := gen.AgentBootstrap{SshCaKey: e.pki.SSHCAPublicKey(), SshCaKeys: e.pki.SSHCAPublicKeys(),
			CaBundle: string(e.pki.TLSCAPEM()), Attempts: 1}
		b, _ := json.Marshal(p)
		e.setPlan(http.StatusOK, string(b))
	}
	setPlan()
	dir := t.TempDir()
	a := e.newAgentOn(t, dir, HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	run(t, a)
	first := e.tunnelSerial(t, "")
	want := strings.Join(e.pki.SSHCAPublicKeys(), "\n") + "\n"
	eventually(t, "the plan's SSH CA key", func() bool { return m.Read(SSHCAFile) == want })

	if _, err := e.pki.Rotate(t.Context(), pki.SSHCAKey, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pki.Rotate(t.Context(), pki.TLSCAKey, false); err != nil {
		t.Fatal(err)
	}
	setPlan()
	tunnel.RefreshAll(t.Context(), e.hub, e.clock, slog.Default())
	want = strings.Join(e.pki.SSHCAPublicKeys(), "\n") + "\n"
	eventually(t, "the rotated SSH CA keys", func() bool { return m.Read(SSHCAFile) == want })
	bundle := e.pki.TLSCAPEM()
	eventually(t, "the saved TLS bundle", func() bool {
		b, _ := os.ReadFile(filepath.Join(dir, caBundleFile))
		return bytes.Equal(b, bundle)
	})

	// The new TLS CA becomes active; the agent's renewal brings a
	// certificate of it.
	e.clock.Advance(time.Hour)
	if _, err := e.pki.Activate(t.Context(), pki.TLSCAKey); err != nil {
		t.Fatal(err)
	}
	setPlan()
	e.clock.Advance(pki.AgentCertLifetime/2 - time.Hour)
	e.tunnelSerial(t, first)
	id, err := loadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := id.Leaf.CheckSignatureFrom(e.pki.TLSCA()); err != nil {
		t.Errorf("the renewed certificate isn't the new CA's: %v", err)
	}
	// The old CA is retired: the listener's certificate comes from the
	// new one, which the agent trusts from the bundle it saved.
	e.clock.Advance(pki.AgentCertLifetime + 5*time.Minute - pki.AgentCertLifetime/2 + time.Hour)
	if _, err := e.pki.Retire(t.Context(), pki.TLSCAKey); err != nil {
		t.Fatal(err)
	}
	if len(certificates(e.pki.TLSCAPEM())) != 1 {
		t.Fatal("the old TLS CA isn't retired")
	}
	// The clock's advance made the renewal due, so it may have been
	// answered before the retirement, with both roots: the plan now names
	// only the new one, and the tunnel the agent opens next comes after
	// the retirement.
	setPlan()
	before, ok := e.hub.Get(vm1)
	if ok {
		_ = before.Close()
	}
	e.advanceUntil(t, "a tunnel after the retirement", time.Minute, func() bool {
		tn, ok := e.hub.Get(vm1)
		return ok && tn != before
	})
	// As the control server's OnChange does after each rotation step.
	tunnel.RefreshAll(t.Context(), e.hub, e.clock, slog.Default())
	// The agent stops trusting the retired root, though its CA file, the
	// user-data's, still names it.
	eventually(t, "the retired root dropped", func() bool {
		keys := a.trust.keys()
		return len(keys) == 1 && keys[0].Equal(e.pki.TLSCA().PublicKey)
	})
}

func TestTrustBundle(t *testing.T) {
	t.Parallel()
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	ca1, ca2 := certPEM(t, k1, now, time.Hour), certPEM(t, k2, now, time.Hour)
	logs := &logtest.Buffer{}
	log := slog.New(slog.NewJSONHandler(logs, nil))
	dir := t.TempDir()

	// A saved bundle that isn't certificates is ignored.
	if err := os.WriteFile(filepath.Join(dir, caBundleFile), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := ca1
	var fileErr error
	tr := newTrust(dir, ca1, func() ([]byte, error) { return file, fileErr }, log)
	if got := tr.keys(); len(got) != 1 || !got[0].Equal(&k1.PublicKey) {
		t.Fatalf("keys = %d", len(got))
	}
	// The CA file is read again for each connection.
	file = append(append([]byte{}, ca1...), ca2...)
	_ = tr.pool()
	if len(tr.keys()) != 2 {
		t.Error("the CA file's new root isn't trusted")
	}
	// A file that can't be read, or holds no certificate, keeps what it
	// held.
	fileErr = errors.New("gone")
	_ = tr.pool()
	fileErr, file = nil, []byte("not PEM")
	_ = tr.pool()
	if len(tr.keys()) != 2 || strings.Count(logs.String(), "reading the CA file failed") != 2 {
		t.Errorf("keys = %d, logs = %s", len(tr.keys()), logs)
	}

	// The bundle the server sends is saved and trusted.
	tr.save(nil)
	tr.save([]byte("not PEM"))
	if _, err := os.ReadFile(filepath.Join(dir, caBundleFile)); err != nil {
		t.Fatal(err)
	}
	tr.save(ca2)
	tr.save(ca2)
	if b, _ := os.ReadFile(filepath.Join(dir, caBundleFile)); !bytes.Equal(b, ca2) {
		t.Errorf("saved bundle = %q", b)
	}
	if strings.Count(logs.String(), "CA bundle changed") != 1 {
		t.Errorf("logs = %s", logs)
	}
	// The saved bundle is authoritative: the CA file still names the
	// first root, but while the file is unchanged only the bundle's
	// roots are trusted, for connections and for binaries.
	onlyCA2 := x509.NewCertPool()
	onlyCA2.AppendCertsFromPEM(ca2)
	both := x509.NewCertPool()
	both.AppendCertsFromPEM(ca2)
	both.AppendCertsFromPEM(ca1)
	if got := tr.keys(); len(got) != 1 || !got[0].Equal(&k2.PublicKey) {
		t.Errorf("keys beside an unchanged CA file = %d", len(got))
	}
	if !tr.pool().Equal(onlyCA2) {
		t.Error("the pool trusts the CA file's roots beside a saved bundle")
	}
	// A restart keeps that.
	if got := newTrust(dir, file, nil, log).keys(); len(got) != 1 || !got[0].Equal(&k2.PublicKey) {
		t.Errorf("keys after a restart = %d", len(got))
	}
	// A changed CA file, as a start's fresh user-data writes, is trusted
	// again, until the next bundle is saved beside it.
	file = ca1
	if !tr.pool().Equal(both) || len(tr.keys()) != 2 {
		t.Error("a changed CA file isn't trusted")
	}
	if got := newTrust(dir, ca1, nil, log).keys(); len(got) != 2 {
		t.Errorf("keys after a restart with a changed CA file = %d", len(got))
	}
	tr.save(ca2)
	if !tr.pool().Equal(onlyCA2) || len(tr.keys()) != 1 || strings.Count(logs.String(), "CA bundle changed") != 1 {
		t.Errorf("after saving beside the changed file: keys = %d, logs = %s", len(tr.keys()), logs)
	}
	if got := newTrust(dir, ca1, nil, log).keys(); len(got) != 1 {
		t.Errorf("keys after a restart = %d", len(got))
	}
	// A bundle saved before the CA file's sum was kept trusts both.
	if err := os.Remove(filepath.Join(dir, caFileSumFile)); err != nil {
		t.Fatal(err)
	}
	if got := newTrust(dir, ca1, nil, log).keys(); len(got) != 2 {
		t.Errorf("keys without a saved sum = %d", len(got))
	}
	// An Ed25519 root signs no binary.
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now, NotAfter: now.Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, ed.Public(), ed)
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if got := newTrust(t.TempDir(), append(edPEM, []byte("-----BEGIN X-----\nAA==\n-----END X-----\n")...), nil, log).keys(); len(got) != 0 {
		t.Errorf("keys of an Ed25519 root = %d", len(got))
	}

	// Saving fails where the state directory can't be made: the bundle
	// is kept in memory.
	file2 := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(file2, nil, 0o600)
	bad := newTrust(filepath.Join(file2, "state"), ca1, nil, log)
	bad.save(ca2)
	if len(bad.keys()) != 1 || !strings.Contains(logs.String(), "saving the CA bundle failed") {
		t.Errorf("an unsaved bundle: keys = %d", len(bad.keys()))
	}
}

func TestSyncSSHCA(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	other := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ6Nw8gBNvAXd0EIJmJ1SNVwj3m0Fpi0WlRG5HCDdwJb other"
	// Before the sshd step, nothing is written.
	if wrote, err := s.syncSSHCA([]string{testCAKey}); err != nil || wrote {
		t.Errorf("before the sshd step = %v, %v", wrote, err)
	}
	if _, err := s.sys.Stat(SSHCAFile); err == nil {
		t.Error("the keys file was made")
	}
	m.Write(SSHCAFile, testCAKey+"\n")
	if wrote, err := s.syncSSHCA([]string{testCAKey}); err != nil || wrote {
		t.Errorf("the same keys = %v, %v", wrote, err)
	}
	if wrote, err := s.syncSSHCA([]string{other, " " + testCAKey + "\n"}); err != nil || !wrote {
		t.Errorf("new keys = %v, %v", wrote, err)
	}
	if got := m.Read(SSHCAFile); got != other+"\n"+testCAKey+"\n" {
		t.Errorf("keys file = %q", got)
	}
	for _, keys := range [][]string{nil, {"not a key"}, {testCAKey + "\n" + other}} {
		if _, err := s.syncSSHCA(keys); err == nil {
			t.Errorf("syncSSHCA(%q) succeeded", keys)
		}
	}
	// A keys file that can't be read is an error.
	m.Write(SSHCAFile, "")
	if err := os.Chmod(filepath.Join(m.Root, SSHCAFile), 0); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if _, err := s.syncSSHCA([]string{testCAKey}); err == nil {
			t.Error("an unreadable keys file wasn't an error")
		}
	}
}

func TestSSHCAKeysOfAPlan(t *testing.T) {
	t.Parallel()
	if got := sshCAKeys(gen.AgentBootstrap{SshCaKey: "a"}); len(got) != 1 || got[0] != "a" {
		t.Errorf("an older server's plan = %q", got)
	}
	if got := sshCAKeys(gen.AgentBootstrap{SshCaKey: "a", SshCaKeys: []string{"b", "c"}}); len(got) != 2 {
		t.Errorf("keys = %q", got)
	}
	if got := sshCAKeys(gen.AgentBootstrap{}); got != nil {
		t.Errorf("no keys = %q", got)
	}
}
