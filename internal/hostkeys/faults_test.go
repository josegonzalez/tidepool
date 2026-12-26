package hostkeys

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// exec runs a statement on the store.
func (e *env) exec(q string, args ...any) {
	e.t.Helper()
	if _, err := e.st.DB().Exec(q, args...); err != nil {
		e.t.Fatal(err)
	}
}

// fault makes the statements a trigger matches fail.
func (e *env) fault(name, on string) {
	e.t.Helper()
	e.exec("CREATE TRIGGER " + name + " " + on + " BEGIN SELECT RAISE(ABORT, 'injected'); END")
}

func injected(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "injected") {
		t.Errorf("%s = %v, want the injected failure", what, err)
	}
}

func TestMismatchRechecks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := edKey(t)
	if err := e.svc.Report(e.ctx, vm, []string{line(k)}); err != nil {
		t.Fatal(err)
	}
	// The agent pinned the key between the read and the write.
	if err := e.svc.mismatch(e.ctx, vm, k); err != nil || len(e.list()) != 1 {
		t.Errorf("mismatch = %v, %v", err, e.list())
	}
}

func TestReportRefusesCertificates(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromSigner(ca)
	cert := &ssh.Certificate{Key: edKey(t), CertType: ssh.HostCert, ValidPrincipals: []string{"h"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Report(e.ctx, vm, []string{line(cert)}); err == nil || !strings.Contains(err.Error(), "aren't pinned") {
		t.Errorf("Report(certificate) = %v", err)
	}
}

func TestCheckWriteFaults(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		setup func(e *env, k ssh.PublicKey)
		fault string
	}{
		"insert": {nil, "BEFORE INSERT ON host_keys"},
		"audit":  {nil, "BEFORE INSERT ON audit_events WHEN NEW.action = 'host_key.mismatch'"},
		"seen again": {func(e *env, k ssh.PublicKey) { _ = e.svc.Check(e.ctx, vm, k) },
			"BEFORE UPDATE ON host_keys"},
		"reopened": {func(e *env, k ssh.PublicKey) {
			_ = e.svc.Report(e.ctx, vm, []string{line(k)})
			e.clock.Advance(ReportInterval)
			_ = e.svc.Report(e.ctx, vm, []string{line(edKey(e.t))})
		}, "BEFORE UPDATE ON host_keys"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			k := edKey(t)
			if c.setup != nil {
				c.setup(e, k)
			}
			e.fault("f", c.fault)
			injected(t, "Check", e.svc.Check(e.ctx, vm, k))
		})
	}
}

func TestReportWriteFaults(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"retire":  "BEFORE UPDATE ON host_keys WHEN NEW.state = 'retired'",
		"pin":     "BEFORE INSERT ON host_keys",
		"changed": "BEFORE UPDATE ON host_keys WHEN NEW.state = 'changed'",
		"audit":   "BEFORE INSERT ON audit_events",
	}
	for name, on := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			if err := e.svc.Report(e.ctx, vm, []string{line(edKey(t))}); err != nil {
				t.Fatal(err)
			}
			// A key presented while something is pinned waits as
			// changed; one while nothing is, as pending.
			e.exec(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint, source, state, seen_at)
				VALUES ('p', 'vm', ?, 'ssh-ed25519', ?, 'SHA256:x', 'first_use', 'pending', ?)`, vmID, line(edKey(t)), start)
			e.clock.Advance(ReportInterval)
			e.fault("f", on)
			injected(t, "Report", e.svc.Report(e.ctx, vm, []string{line(edKey(t))}))
		})
	}
	// The server can't be read.
	e := newEnv(t)
	e.exec(`ALTER TABLE vms RENAME TO vms_gone`)
	if err := e.svc.Report(e.ctx, vm, []string{line(edKey(t))}); err == nil {
		t.Error("Report succeeded without a vms table")
	}
}

func TestDecideWriteFaults(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		fault   string
		dismiss bool
	}{
		"accept retire": {"BEFORE UPDATE ON host_keys WHEN NEW.state = 'retired'", false},
		"accept pin":    {"BEFORE UPDATE ON host_keys WHEN NEW.state = 'pinned'", false},
		"accept audit":  {"BEFORE INSERT ON audit_events", false},
		"dismiss":       {"BEFORE UPDATE ON host_keys", true},
		"dismiss audit": {"BEFORE INSERT ON audit_events", true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			_ = e.svc.Report(e.ctx, vm, []string{line(edKey(t))})
			_ = e.svc.Check(e.ctx, vm, edKey(t))
			ks := e.list()
			e.fault("f", c.fault)
			var err error
			if c.dismiss {
				_, err = e.svc.Dismiss(e.admin, pki.KindVM, vmID, ks[1].ID)
			} else {
				_, err = e.svc.Accept(e.admin, pki.KindVM, vmID, ks[1].ID, Confirm{})
			}
			injected(t, name, err)
		})
	}
}

func TestReadFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.server(vmID, "brave-otter", false)
	_ = e.svc.Report(e.ctx, vm, []string{line(edKey(t))})
	_ = e.svc.Check(e.ctx, vm, edKey(t))
	ks := e.list()
	// A key whose row can't be scanned.
	e.exec(`UPDATE host_keys SET seen_at = 'not a time'`)
	if _, err := e.svc.List(e.ctx, pki.KindVM, vmID); err == nil {
		t.Error("List scanned a bad row")
	}
	if _, _, err := e.svc.Attention(e.ctx); err == nil {
		t.Error("Attention scanned a bad row")
	}
	if _, err := e.svc.Accept(e.admin, pki.KindVM, vmID, ks[1].ID, Confirm{}); err == nil {
		t.Error("Accept scanned a bad row")
	}
	if err := e.svc.Check(e.ctx, vm, edKey(t)); err == nil {
		t.Error("Check scanned a bad row")
	}
	// The users table is gone: Attention's list fails after its count.
	e.exec(`UPDATE host_keys SET seen_at = ?`, start)
	e.exec(`ALTER TABLE users RENAME TO users_gone`)
	if _, _, err := e.svc.Attention(e.ctx); err == nil {
		t.Error("Attention succeeded without a users table")
	}
}
