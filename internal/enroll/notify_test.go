package enroll_test

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// revokedLog collects the serials Options.Revoked is told about.
type revokedLog struct {
	mu      sync.Mutex
	serials []string
}

func (l *revokedLog) add(s []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.serials = append(l.serials, s...)
}

func (l *revokedLog) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.serials
	l.serials = nil
	return s
}

func newNotifyEnv(t *testing.T) (*env, *revokedLog) {
	t.Helper()
	e := newEnv(t)
	log := &revokedLog{}
	e.svc = enroll.New(enroll.Options{Store: e.st, Recorder: e.rec, PKI: e.pki, Clock: e.clock, Revoked: log.add})
	return e, log
}

func fromIP(ctx context.Context, ip string) context.Context {
	return audit.WithRequest(ctx, audit.Request{ClientIP: ip})
}

func TestRevokedIsToldEachRevocation(t *testing.T) {
	t.Parallel()
	e, log := newNotifyEnv(t)
	first, _ := e.join(t, "vm1")
	if got := log.take(); len(got) != 0 {
		t.Errorf("a first join revoked %v", got)
	}
	second, cert := e.join(t, "vm1")
	if got := log.take(); !slices.Equal(got, []string{first.Cert.Serial}) {
		t.Errorf("rejoin revoked %v, want %s", got, first.Cert.Serial)
	}
	a, _ := e.svc.Authenticate(t.Context(), cert)
	e.clock.Advance(time.Hour)
	renewed, err := e.svc.Renew(t.Context(), a, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := log.take(); !slices.Equal(got, []string{second.Cert.Serial}) {
		t.Errorf("renew revoked %v, want %s", got, second.Cert.Serial)
	}
	if _, _, err := e.svc.RevokeServer(e.ctx, "vm1"); err != nil {
		t.Fatal(err)
	}
	if got := log.take(); !slices.Equal(got, []string{renewed.Serial}) {
		t.Errorf("RevokeServer revoked %v, want %s", got, renewed.Serial)
	}
	// Nothing left to revoke: no call.
	if _, err := e.svc.RevokeAgent(e.ctx, pki.Identity{Kind: pki.KindVM, ID: "vm1"}, enroll.ReasonTerminated); err != nil {
		t.Fatal(err)
	}
	if got := log.take(); len(got) != 0 {
		t.Errorf("RevokeAgent with nothing left revoked %v", got)
	}
	third, _ := e.join(t, "vm2")
	if _, err := e.svc.RevokeAgent(e.ctx, pki.Identity{Kind: pki.KindVM, ID: "vm2"}, enroll.ReasonTerminated); err != nil {
		t.Fatal(err)
	}
	if got := log.take(); !slices.Equal(got, []string{third.Cert.Serial}) {
		t.Errorf("RevokeAgent revoked %v, want %s", got, third.Cert.Serial)
	}
}

func TestRevokedNotToldOnFailure(t *testing.T) {
	t.Parallel()
	e, log := newNotifyEnv(t)
	_, cert := e.join(t, "vm1")
	a, _ := e.svc.Authenticate(t.Context(), cert)
	e.clock.Advance(time.Hour)
	e.failOn(t, "UPDATE", "agent_certs")
	if _, err := e.svc.Renew(t.Context(), a, newCSR(t)); !injected(err) {
		t.Errorf("Renew = %v", err)
	}
	if _, _, err := e.svc.RevokeServer(e.ctx, "vm1"); !injected(err) {
		t.Errorf("RevokeServer = %v", err)
	}
	if got := log.take(); len(got) != 0 {
		t.Errorf("failed revocations told %v", got)
	}
}

// details returns the details of the audit entries with the action.
func (e *env) details(t *testing.T, action string) []string {
	t.Helper()
	e.rec.Flush()
	rows, err := e.st.ReadDB().QueryContext(t.Context(), `SELECT coalesce(details, '') FROM audit_events WHERE action = ? ORDER BY id`, action)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var d string
		_ = rows.Scan(&d)
		out = append(out, d)
	}
	return out
}

func TestRenewFromAnotherAddressIsAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, _ := e.vmToken(t, "vm1")
	en, err := e.svc.Join(fromIP(t.Context(), "192.0.2.1"), v, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := e.svc.Authenticate(t.Context(), parse(t, en.Cert))
	var ip string
	_ = e.st.ReadDB().QueryRowContext(t.Context(), `SELECT client_ip FROM agent_certs WHERE serial = ?`, a.Serial).Scan(&ip)
	if ip != "192.0.2.1" {
		t.Errorf("client_ip = %q", ip)
	}
	if got, err := e.svc.IssuedTo(t.Context(), a.Serial); err != nil || got != "192.0.2.1" {
		t.Errorf("IssuedTo = %q, %v", got, err)
	}
	if got, err := e.svc.IssuedTo(t.Context(), "nope"); err != nil || got != "" {
		t.Errorf("IssuedTo(unknown) = %q, %v", got, err)
	}
	// The same address: nothing to say.
	e.clock.Advance(time.Hour)
	next, err := e.svc.Renew(fromIP(t.Context(), "192.0.2.1"), a, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := e.details(t, "agent_cert.address_change"); len(got) != 0 {
		t.Errorf("same address audited %v", got)
	}
	// Another address: audited, naming both.
	a, _ = e.svc.Authenticate(t.Context(), parse(t, next))
	e.clock.Advance(time.Hour)
	if _, err := e.svc.Renew(fromIP(t.Context(), "198.51.100.7"), a, newCSR(t)); err != nil {
		t.Fatal(err)
	}
	got := e.details(t, "agent_cert.address_change")
	if len(got) != 1 || !strings.Contains(got[0], `"previous_ip":"192.0.2.1"`) || !strings.Contains(got[0], `"client_ip":"198.51.100.7"`) ||
		!strings.Contains(got[0], a.Serial) {
		t.Errorf("address_change = %v", got)
	}
}

func TestRenewWithoutKnownAddressIsNotAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, cert := e.join(t, "vm1")
	a, _ := e.svc.Authenticate(t.Context(), cert)
	e.clock.Advance(time.Hour)
	if _, err := e.svc.Renew(fromIP(t.Context(), "192.0.2.1"), a, newCSR(t)); err != nil {
		t.Fatal(err)
	}
	if got := e.details(t, "agent_cert.address_change"); len(got) != 0 {
		t.Errorf("unknown earlier address audited %v", got)
	}
}

func TestRenewAddressChangeAuditFailure(t *testing.T) {
	t.Parallel()
	e, log := newNotifyEnv(t)
	v, _ := e.vmToken(t, "vm1")
	en, err := e.svc.Join(fromIP(t.Context(), "192.0.2.1"), v, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := e.svc.Authenticate(t.Context(), parse(t, en.Cert))
	e.clock.Advance(time.Hour)
	if _, err := e.st.DB().ExecContext(t.Context(), `CREATE TRIGGER fail_address_change BEFORE INSERT ON audit_events
		WHEN NEW.action = 'agent_cert.address_change' BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Renew(fromIP(t.Context(), "198.51.100.7"), a, newCSR(t)); !injected(err) {
		t.Errorf("Renew = %v", err)
	}
	// The renewal rolled back: the certificate still works.
	if _, err := e.svc.Authenticate(t.Context(), parse(t, en.Cert)); err != nil {
		t.Errorf("Authenticate after a failed renewal = %v", err)
	}
	if got := log.take(); len(got) != 0 {
		t.Errorf("failed renewal told %v", got)
	}
}
