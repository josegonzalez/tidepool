package hostkeys

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

const vmID = "aaaaaaaaaaaaaaaaaaaaaaaaaa"

var vm = pki.Identity{Kind: pki.KindVM, ID: vmID}

type env struct {
	t     *testing.T
	ctx   context.Context
	st    *store.Store
	rec   *audit.Recorder
	clock *clock.Fake
	svc   *Service
	admin context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, ctx: t.Context(), st: storetest.New(t), clock: clock.NewFake(start)}
	e.rec = audit.New(audit.Options{Store: e.st, Clock: e.clock, Logger: slog.New(slog.DiscardHandler)})
	e.svc = New(Options{Store: e.st, Recorder: e.rec, Clock: e.clock, Logger: slog.New(slog.DiscardHandler)})
	e.admin = audit.WithActor(e.ctx, audit.Actor{Kind: audit.KindUser, ID: "admin-id", Name: "ada"})
	// The agent's reports are only taken for a live server.
	e.server(vmID, "brave-otter", false)
	return e
}

// server adds a server row, terminated when asked.
func (e *env) server(id, name string, terminated bool) {
	e.t.Helper()
	var at any
	if terminated {
		at = start
	}
	_, err := e.st.DB().Exec(`INSERT INTO users (id, username, role, source, uid, gid, created_at)
		VALUES ('u1', 'vera', 'developer', 'builtin', 2000, 2000, ?) ON CONFLICT DO NOTHING`, start)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id, region, arch,
		state, created_at, updated_at, terminated_at) VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM vms), 'u1', ?, 't', 1, 'p',
		'r', 'amd64', 'running', ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, terminated_at = excluded.terminated_at`, id, name, start, start, at); err != nil {
		e.t.Fatal(err)
	}
}

// audited are the host_key entries as "action outcome actor_kind
// details".
func (e *env) audited() []string {
	e.t.Helper()
	e.rec.Flush()
	rows, err := e.st.ReadDB().Query(`SELECT action, outcome, actor_kind, coalesce(details, '') FROM audit_events
		WHERE action LIKE 'host_key.%' ORDER BY id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a, o, k, d string
		if err := rows.Scan(&a, &o, &k, &d); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, a+" "+o+" "+k+" "+d)
	}
	return out
}

func (e *env) list() []Key {
	e.t.Helper()
	ks, err := e.svc.List(e.ctx, pki.KindVM, vmID)
	if err != nil {
		e.t.Fatal(err)
	}
	return ks
}

func states(ks []Key) []string {
	var out []string
	for _, k := range ks {
		out = append(out, k.State+":"+k.Fingerprint)
	}
	return out
}

func edKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	return k
}

func ecKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	k, _ := ssh.NewPublicKey(&priv.PublicKey)
	return k
}

func rsaKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	k, _ := ssh.NewPublicKey(&priv.PublicKey)
	return k
}

func line(k ssh.PublicKey) string { return authorized(k) }

func TestReportPinsAndReplaces(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.server(vmID, "brave-otter", false)
	a, b := edKey(t), ecKey(t)
	if err := e.svc.Report(e.ctx, vm, []string{line(a), line(b) + " root@host"}); err != nil {
		t.Fatal(err)
	}
	if got := states(e.list()); len(got) != 2 || !slices.Contains(got, "pinned:"+Fingerprint(a)) ||
		!slices.Contains(got, "pinned:"+Fingerprint(b)) {
		t.Fatalf("keys = %v", got)
	}
	// The same set again changes nothing and isn't audited.
	if err := e.svc.Report(e.ctx, vm, []string{line(b), line(a)}); err != nil {
		t.Fatal(err)
	}
	if got := e.audited(); len(got) != 1 || !strings.HasPrefix(got[0], "host_key.update success agent ") ||
		!strings.Contains(got[0], `"old":[]`) {
		t.Fatalf("audited %v", got)
	}
	if err := e.svc.Check(e.ctx, vm, a); err != nil {
		t.Errorf("Check(pinned) = %v", err)
	}
	// A regenerated key replaces the set; the old one is retired.
	c := edKey(t)
	e.clock.Advance(time.Minute)
	if err := e.svc.Report(e.ctx, vm, []string{line(c), line(b)}); err != nil {
		t.Fatal(err)
	}
	if got := states(e.list()); len(got) != 2 || slices.Contains(got, "pinned:"+Fingerprint(a)) {
		t.Fatalf("keys after the change = %v", got)
	}
	if got := e.audited(); len(got) != 2 || !strings.Contains(got[1], Fingerprint(a)) || !strings.Contains(got[1], Fingerprint(c)) {
		t.Fatalf("audited %v", got)
	}
	m := &Mismatch{}
	if err := e.svc.Check(e.ctx, vm, a); !errors.As(err, &m) || m.Pending {
		t.Errorf("Check(retired) = %v", err)
	}
	// Reporting the retired key again, once ReportInterval passed, pins
	// it again.
	e.clock.Advance(ReportInterval)
	if err := e.svc.Report(e.ctx, vm, []string{line(a)}); err != nil {
		t.Fatal(err)
	}
	if got := states(e.list()); len(got) != 1 || got[0] != "pinned:"+Fingerprint(a) {
		t.Errorf("keys after pinning again = %v", got)
	}
}

func TestReportRefusesBadReports(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	many := make([]string, MaxReported+1)
	for i := range many {
		many[i] = line(edKey(t))
	}
	dsa := "ssh-dss AAAAB3NzaC1kc3MAAACBAP1/U4EddRIpUt9KnC7s5Of2EbdSPO9EAMMeP4C2USZpRV1AIlH7WT2NWPq/xfW6MPbLm1Vs14E7gB00b/JmYLdrmVClpJ+f6AR7ECLCT7up1/63xhv4O1fnxqimFQ8E+4P208UewwI1VBNaFpEy9nXzrith1yrv8iIDGZ3RSAHHAAAAFQCXYFCPFSMLzLKSuYKi64QL8Fgc9QAAAIEA9+GghdabPd7LvKtcNrhXuXmUr7v6OuqC+VdMCz0HgmdRWVeOutRZT+ZxBxCBgLRJFnEj6EwoFhO3zwkyjMim4TwWeotUfI0o4KOuHiuzpnWRbqN/C/ohNWLx+2J6ASQ7zKTxvqhRkImog9/hWuWfBpKLZl6Ae1UlZAFMO/7PSSoAAACBAPDM6vbUDHhZ1pZf9z4z8BuhJ+4rMsq9A2IcpQOePbqxaYeHyn40aMdx6oSiuDq4Uqtl2/rIuqzWyYvjo9mWj8Fx0EaZrnbUAt8odAvOpdsk+qdbzGdD2mSufH6IiSB0YESdCHeFtLYAsPnGhxXEk9dG+fwzfFaHsH8rgHT3UkPL"
	for name, keys := range map[string][]string{
		"none":     nil,
		"too many": many,
		"garbage":  {"not a key"},
		"two keys": {line(edKey(t)) + "\n" + line(edKey(t))},
		"dsa":      {dsa},
	} {
		if err := e.svc.Report(e.ctx, vm, keys); !errors.Is(err, ErrBadReport) {
			t.Errorf("%s: Report = %v", name, err)
		}
	}
	// A terminated server's report is ignored.
	e.server(vmID, "brave-otter", true)
	if err := e.svc.Report(e.ctx, vm, []string{line(edKey(t))}); err != nil || len(e.list()) != 0 {
		t.Errorf("Report for a terminated server = %v, %v", err, e.list())
	}
}

func TestCheckRecordsMismatches(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.server(vmID, "brave-otter", false)
	first := edKey(t)
	m := &Mismatch{}
	// Nothing pinned: pending.
	if err := e.svc.Check(e.ctx, vm, first); !errors.As(err, &m) || !m.Pending || m.Fingerprint != Fingerprint(first) ||
		!strings.Contains(err.Error(), "has no pinned key") {
		t.Fatalf("Check = %v", err)
	}
	e.clock.Advance(time.Minute)
	_ = e.svc.Check(e.ctx, vm, first)
	ks := e.list()
	if len(ks) != 1 || ks[0].State != StatePending || !ks[0].SeenAt.Equal(start.Add(time.Minute)) {
		t.Fatalf("keys = %+v", ks)
	}
	// The agent then reports another key: the pending one becomes
	// changed, since it doesn't match what is pinned now.
	pinned := rsaKey(t)
	if err := e.svc.Report(e.ctx, vm, []string{line(pinned)}); err != nil {
		t.Fatal(err)
	}
	if got := states(e.list()); len(got) != 2 || got[1] != "changed:"+Fingerprint(first) {
		t.Fatalf("keys = %v", got)
	}
	if err := e.svc.Check(e.ctx, vm, first); !errors.As(err, &m) || m.Pending || !strings.Contains(err.Error(), "doesn't match") {
		t.Errorf("Check = %v", err)
	}
	// A key the agent reports that was waiting is pinned.
	second := edKey(t)
	_ = e.svc.Check(e.ctx, vm, second)
	e.clock.Advance(ReportInterval)
	if err := e.svc.Report(e.ctx, vm, []string{line(second)}); err != nil {
		t.Fatal(err)
	}
	if got := states(e.list()); len(got) != 2 || got[0] != "pinned:"+Fingerprint(second) || got[1] != "changed:"+Fingerprint(first) {
		t.Errorf("keys = %v", got)
	}
	// Each new key is audited once.
	var mismatches int
	for _, a := range e.audited() {
		if strings.HasPrefix(a, "host_key.mismatch failure system ") {
			mismatches++
		}
	}
	if mismatches != 2 {
		t.Errorf("audited %v", e.audited())
	}
}

func TestCheckBoundsWaitingKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for range MaxOpen + 2 {
		_ = e.svc.Check(e.ctx, vm, edKey(t))
	}
	if n := len(e.list()); n != MaxOpen {
		t.Errorf("%d keys kept", n)
	}
	// One past the limit is still refused.
	m := &Mismatch{}
	if err := e.svc.Check(e.ctx, vm, edKey(t)); !errors.As(err, &m) {
		t.Errorf("Check = %v", err)
	}
}

func TestCheckCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cert := &ssh.Certificate{Key: edKey(t), CertType: ssh.HostCert}
	m := &Mismatch{}
	if err := e.svc.Check(e.ctx, vm, cert); !errors.As(err, &m) || len(e.list()) != 0 {
		t.Errorf("Check(certificate) = %v, %v", err, e.list())
	}
}

func TestAlgorithms(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	algs, err := e.svc.Algorithms(e.ctx, vm)
	if err != nil || algs[0] != ssh.KeyAlgoED25519 || slices.Contains(algs, ssh.CertAlgoED25519v01) {
		t.Fatalf("Algorithms = %v, %v", algs, err)
	}
	if err := e.svc.Report(e.ctx, vm, []string{line(rsaKey(t)), line(ecKey(t))}); err != nil {
		t.Fatal(err)
	}
	algs, _ = e.svc.Algorithms(e.ctx, vm)
	want := []string{ssh.KeyAlgoECDSA384, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	if !slices.Equal(algs[:3], want) || len(algs) != 6 {
		t.Errorf("Algorithms = %v", algs)
	}
}

func TestAcceptAndDismiss(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.server(vmID, "brave-otter", false)
	old, other := edKey(t), ecKey(t)
	if err := e.svc.Report(e.ctx, vm, []string{line(old), line(other)}); err != nil {
		t.Fatal(err)
	}
	presented, attacker := edKey(t), edKey(t)
	_ = e.svc.Check(e.ctx, vm, presented)
	_ = e.svc.Check(e.ctx, vm, attacker)
	ks := e.list()
	if len(ks) != 4 {
		t.Fatalf("keys = %v", states(ks))
	}
	waiting, total, err := e.svc.Attention(e.ctx)
	if err != nil || total != 1 || len(waiting) != 1 || len(waiting[0].Decisions) != 2 || waiting[0].Name != "brave-otter" || waiting[0].Owner != "vera" ||
		len(waiting[0].Pinned) != 2 || waiting[0].AgentVersion != "" || waiting[0].AgentCurrent {
		t.Fatalf("Attention = %+v, %d, %v", waiting, total, err)
	}
	// An agent of the control server's version is current.
	e.svc.version = "1.0.0"
	e.exec(`UPDATE vms SET agent_version = '1.0.0'`)
	if waiting, _, _ := e.svc.Attention(e.ctx); waiting[0].AgentVersion != "1.0.0" || !waiting[0].AgentCurrent {
		t.Errorf("Attention = %+v", waiting)
	}
	byFP := map[string]Key{}
	for _, k := range ks {
		byFP[k.Fingerprint] = k
	}
	// Accepting replaces the whole pinned set.
	k, err := e.svc.Accept(e.admin, pki.KindVM, vmID, byFP[Fingerprint(presented)].ID, Confirm{})
	if err != nil || k.State != StatePinned || k.DecidedBy != "admin-id" || k.DecidedAt == nil {
		t.Fatalf("Accept = %+v, %v", k, err)
	}
	if got := states(e.list()); len(got) != 2 || got[0] != "pinned:"+Fingerprint(presented) || got[1] != "changed:"+Fingerprint(attacker) {
		t.Fatalf("keys = %v", got)
	}
	if err := e.svc.Check(e.ctx, vm, old); err == nil {
		t.Error("a replaced key still passes")
	}
	// Dismissing drops a key without pinning it.
	k, err = e.svc.Dismiss(e.admin, pki.KindVM, vmID, byFP[Fingerprint(attacker)].ID)
	if err != nil || k.State != StateRetired {
		t.Fatalf("Dismiss = %+v, %v", k, err)
	}
	// Only the replaced key presented again waits.
	if waiting, total, _ := e.svc.Attention(e.ctx); total != 1 || waiting[0].Decisions[0].Key.Fingerprint != Fingerprint(old) {
		t.Errorf("Attention after = %+v", waiting)
	}
	// Decided keys and other machines' keys can't be decided.
	if _, err := e.svc.Accept(e.admin, pki.KindVM, vmID, k.ID, Confirm{}); !errors.Is(err, ErrState) {
		t.Errorf("Accept(retired) = %v", err)
	}
	if _, err := e.svc.Dismiss(e.admin, pki.KindVM, "bbbbbbbbbbbbbbbbbbbbbbbbbb", k.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Dismiss(other server) = %v", err)
	}
	audited := strings.Join(e.audited(), "\n")
	for _, want := range []string{"host_key.accept success user", `"replaced":["SHA256:`, "host_key.dismiss success user"} {
		if !strings.Contains(audited, want) {
			t.Errorf("audited %s, lacking %q", audited, want)
		}
	}
	// A terminated server's keys don't need attention.
	_ = e.svc.Check(e.ctx, vm, edKey(t))
	if _, err := e.st.DB().Exec(`UPDATE vms SET terminated_at = ?`, start); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := e.svc.Attention(e.ctx); total != 0 {
		t.Errorf("a terminated server's key needs attention")
	}
}

func TestForget(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if err := e.svc.Report(e.ctx, vm, []string{line(edKey(t))}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Tx(e.ctx, func(tx *sql.Tx) error { return ForgetTx(e.ctx, tx, pki.KindVM, vmID) }); err != nil || len(e.list()) != 0 {
		t.Errorf("ForgetTx = %v, %v", err, e.list())
	}
}

func TestStoreFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.server(vmID, "brave-otter", false)
	_ = e.svc.Check(e.ctx, vm, edKey(t))
	ks := e.list()
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	k := edKey(t)
	if _, err := e.svc.Algorithms(e.ctx, vm); err == nil {
		t.Error("Algorithms succeeded")
	}
	if err := e.svc.Check(e.ctx, vm, k); err == nil {
		t.Error("Check succeeded")
	}
	if err := e.svc.Report(e.ctx, vm, []string{line(k)}); err == nil {
		t.Error("Report succeeded")
	}
	if _, err := e.svc.List(e.ctx, pki.KindVM, vmID); err == nil {
		t.Error("List succeeded")
	}
	if _, err := e.svc.Accept(e.admin, pki.KindVM, vmID, ks[0].ID, Confirm{}); err == nil {
		t.Error("Accept succeeded")
	}
	if _, _, err := e.svc.Attention(e.ctx); err == nil {
		t.Error("Attention succeeded")
	}
}

func TestDefaults(t *testing.T) {
	t.Parallel()
	s := New(Options{})
	if s.clock == nil || s.log == nil {
		t.Error("New left defaults unset")
	}
	if !Supported(ssh.KeyAlgoRSA) || Supported("ssh-dss") {
		t.Error("Supported is wrong")
	}
	if parsed(Key{PublicKey: "nope"}) != nil {
		t.Error("parsed a bad key")
	}
}
