package gateway

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// report pins the sshd's host keys as its agent reports them. The
// service takes reports only for a server it has a row for, and changes
// the keys at most once each hostkeys.ReportInterval: the row is made,
// and an earlier change moved back by the interval.
func (e *env) report() {
	e.t.Helper()
	now := e.clock.Now()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (id, username, role, source, uid, gid, created_at) VALUES ('hk-owner', 'hk-owner', 'developer',
			'builtin', 3999, 3999, ?) ON CONFLICT DO NOTHING`, []any{now}},
		{`INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id, region, arch, state, created_at,
			updated_at) VALUES (?, 1, 'hk-owner', 'brave-otter', 't', 1, 'p', 'r', 'amd64', 'running', ?, ?) ON CONFLICT DO NOTHING`,
			[]any{vmID, now, now}},
		{`UPDATE host_keys SET decided_at = ? WHERE decided_by = 'agent'`, []any{now.Add(-hostkeys.ReportInterval)}},
	} {
		if _, err := e.st.DB().Exec(q.sql, q.args...); err != nil {
			e.t.Fatal(err)
		}
	}
	if err := e.keys.Report(e.ctx, pki.Identity{Kind: pki.KindVM, ID: vmID}, e.sshd.authorizedHostKeys()); err != nil {
		e.t.Fatal(err)
	}
}

// waiting are the server's keys that wait for a decision.
func (e *env) waiting() []hostkeys.Key {
	e.t.Helper()
	ks, err := e.keys.List(e.ctx, pki.KindVM, vmID)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []hostkeys.Key
	for _, k := range ks {
		if k.State != hostkeys.StatePinned {
			out = append(out, k)
		}
	}
	return out
}

// certCount is how many certificates the sshd was offered.
func (d *testSSHD) certCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.certs)
}

func ed25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromSigner(k)
	return s
}

func ecdsaSigner(t *testing.T) ssh.Signer {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, _ := ssh.NewSignerFromSigner(k)
	return s
}

// whoami runs whoami through the gateway and returns its stderr and
// exit status.
func whoami(t *testing.T, e *env, login string, key ssh.Signer) (string, int) {
	t.Helper()
	tm := command(t, e.mustDial(login, key), "whoami")
	status := tm.status()
	return tm.err.String(), status
}

func TestUnpinnedHostKeyWaitsForAnAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) { c.unpinned = true })
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	fp := hostkeys.Fingerprint(e.sshd.hostKeys()[0].PublicKey())

	// Nothing is pinned: the connection is refused before the
	// certificate is offered, and the key waits as pending.
	for range 2 {
		errOut, status := whoami(t, e, "brave-otter", key)
		if status != 1 || !strings.Contains(errOut, `tidepool: server "brave-otter" presented an SSH host key Tidepool hasn't pinned (`+fp+`)`) {
			t.Fatalf("whoami = %d, %q", status, errOut)
		}
	}
	if n := e.sshd.certCount(); n != 0 {
		t.Errorf("the sshd was offered %d certificates", n)
	}
	e.waitAudited("gateway.refuse failure host_key_unknown vera " + vmID)
	w := e.waiting()
	if len(w) != 1 || w[0].State != hostkeys.StatePending || w[0].Fingerprint != fp || w[0].Source != hostkeys.SourceFirstUse {
		t.Fatalf("waiting = %+v", w)
	}
	// The mismatch is audited once, however often the key is presented.
	var n int
	e.rec.Flush()
	if err := e.st.ReadDB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'host_key.mismatch'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("host_key.mismatch entries = %d, %v", n, err)
	}

	// An admin accepts it; the next connection goes through.
	actx := audit.WithActor(e.ctx, audit.Actor{Kind: audit.KindUser, ID: e.admin.ID, Name: e.admin.Username})
	if _, err := e.keys.Accept(actx, pki.KindVM, vmID, w[0].ID, hostkeys.Confirm{}); err != nil {
		t.Fatal(err)
	}
	if errOut, status := whoami(t, e, "brave-otter", key); status != 0 {
		t.Errorf("whoami after accepting = %d, %q", status, errOut)
	}
}

func TestChangedHostKeyIsRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	if errOut, status := whoami(t, e, "brave-otter", key); status != 0 {
		t.Fatalf("whoami = %d, %q", status, errOut)
	}
	certs := e.sshd.certCount()

	// The sshd's key changes and its agent didn't report it: refused,
	// with no certificate offered to whatever answers.
	e.sshd.setHostKeys(ed25519Signer(t))
	fp := hostkeys.Fingerprint(e.sshd.hostKeys()[0].PublicKey())
	errOut, status := whoami(t, e, "brave-otter", key)
	if status != 1 || !strings.Contains(errOut, `presented an SSH host key that doesn't match the keys Tidepool pinned for it (`+fp+`)`) {
		t.Fatalf("whoami = %d, %q", status, errOut)
	}
	if e.sshd.certCount() != certs {
		t.Error("a certificate was offered to a machine with another key")
	}
	e.waitAudited("gateway.connect success  vera "+vmID, "gateway.refuse failure host_key_changed vera "+vmID)
	if w := e.waiting(); len(w) != 1 || w[0].State != hostkeys.StateChanged {
		t.Fatalf("waiting = %+v", w)
	}

	// The agent reports the new key: it is pinned, and connecting works.
	e.report()
	if errOut, status := whoami(t, e, "brave-otter", key); status != 0 {
		t.Errorf("whoami after the report = %d, %q", status, errOut)
	}
	if w := e.waiting(); len(w) != 0 {
		t.Errorf("waiting after the report = %+v", w)
	}
}

func TestPinnedAlgorithmIsPreferred(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *envConfig) { c.unpinned = true })
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	// The sshd has an Ed25519 and an ECDSA key, and only the ECDSA one
	// is pinned: the hop asks for ECDSA first, so the sshd presents it.
	ed, ec := ed25519Signer(t), ecdsaSigner(t)
	e.sshd.setHostKeys(ec)
	e.report()
	e.sshd.setHostKeys(ed, ec)
	if errOut, status := whoami(t, e, "brave-otter", key); status != 0 {
		t.Fatalf("whoami = %d, %q", status, errOut)
	}
	// With both pinned, either passes.
	e.report()
	if errOut, status := whoami(t, e, "brave-otter", key); status != 0 {
		t.Fatalf("whoami with both pinned = %d, %q", status, errOut)
	}
}

func TestHostKeyCheckedAfterTheMenu(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateRunning)
	e.sshd.setHostKeys(ed25519Signer(t))
	// Picking the server in the menu hops like a direct connection, and
	// is refused the same way.
	tm := shell(t, e.mustDial("vera", key))
	tm.expect("> ")
	tm.send("brave-otter\r")
	tm.expect("presented an SSH host key that doesn't match")
	tm.status()
	e.waitAudited("gateway.refuse failure host_key_changed vera " + vmID)
}

func TestHostKeyCheckedAfterAWait(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vera := e.user("vera", auth.RoleDeveloper)
	key := e.key(vera)
	e.server(vera, "brave-otter", vms.StateStopped)
	e.setConnect("create", "create")
	e.servers.set(func(f *fakeFleet) { f.onStart = func(v vms.VM) { e.servers.boot(v.ID) } })
	e.sshd.setHostKeys(ed25519Signer(t))
	tm := command(t, e.mustDial("brave-otter", key), "whoami")
	if status := tm.status(); status != 1 || !strings.Contains(tm.err.String(), "presented an SSH host key that doesn't match") {
		t.Fatalf("status %d, stderr %q", status, tm.err.String())
	}
	e.waitAudited("gateway.refuse failure host_key_changed vera " + vmID)
}
