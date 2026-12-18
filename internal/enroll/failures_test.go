package enroll_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// failOn makes every statement of op (INSERT, UPDATE or DELETE) on table
// fail, as a full disk or a broken database would.
func (e *env) failOn(t *testing.T, op, table string) {
	t.Helper()
	if _, err := e.st.DB().ExecContext(t.Context(), `CREATE TRIGGER fail_`+op+`_`+table+` BEFORE `+op+` ON `+table+
		` BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
}

func injected(err error) bool {
	return err != nil && !errors.Is(err, enroll.ErrTokenInvalid) && !errors.Is(err, enroll.ErrCertInvalid)
}

func TestJoinWriteFailures(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ op, table string }{
		{"UPDATE", "join_tokens"},
		{"INSERT", "agent_certs"},
		{"UPDATE", "agent_certs"},
		{"INSERT", "audit_events"},
	} {
		t.Run(c.op+" "+c.table, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.join(t, "vm1") // so a rejoin has a certificate to revoke
			v, _ := e.vmToken(t, "vm1")
			e.failOn(t, c.op, c.table)
			if _, err := e.svc.Join(t.Context(), v, newCSR(t)); !injected(err) {
				t.Errorf("Join = %v", err)
			}
		})
	}
}

func TestJoinUnissuable(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// A server id the identity rules refuse can't be in a token, but
	// one stored by hand is refused when the certificate is signed.
	v, tok := e.vmToken(t, "vm1")
	if _, err := e.st.DB().ExecContext(t.Context(), `UPDATE join_tokens SET target_id = 'bad/id' WHERE id = ?`, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Join(t.Context(), v, newCSR(t)); !injected(err) {
		t.Errorf("Join = %v", err)
	}
}

func TestRenewWriteFailures(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ op, table string }{
		{"INSERT", "agent_certs"},
		{"UPDATE", "agent_certs"},
	} {
		t.Run(c.op+" "+c.table, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			_, cert := e.join(t, "vm1")
			a, _ := e.svc.Authenticate(t.Context(), cert)
			e.clock.Advance(time.Hour)
			e.failOn(t, c.op, c.table)
			if _, err := e.svc.Renew(t.Context(), a, newCSR(t)); !injected(err) {
				t.Errorf("Renew = %v", err)
			}
		})
	}
}

func TestRevokeWriteFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, cert := e.join(t, "vm1")
	a, _ := e.svc.Authenticate(t.Context(), cert)
	_, tok := e.vmToken(t, "vm2")
	e.failOn(t, "UPDATE", "join_tokens")
	e.failOn(t, "UPDATE", "agent_certs")
	if err := e.svc.RevokeToken(e.ctx, tok.ID); !injected(err) {
		t.Errorf("RevokeToken = %v", err)
	}
	if _, err := e.svc.RevokeTokensFor(e.ctx, pki.KindVM, "vm2"); !injected(err) {
		t.Errorf("RevokeTokensFor = %v", err)
	}
	if _, err := e.svc.RevokeAgent(e.ctx, a.Identity, enroll.ReasonTerminated); !injected(err) {
		t.Errorf("RevokeAgent = %v", err)
	}
	e2 := newEnv(t)
	_, cert = e2.join(t, "vm1")
	a, _ = e2.svc.Authenticate(t.Context(), cert)
	e2.failOn(t, "INSERT", "audit_events")
	if _, err := e2.svc.RevokeAgent(e2.ctx, a.Identity, enroll.ReasonTerminated); !injected(err) {
		t.Errorf("RevokeAgent without audit = %v", err)
	}
}

func TestPurgeFailures(t *testing.T) {
	t.Parallel()
	for _, table := range []string{"join_tokens", "agent_certs"} {
		t.Run(table, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.failOn(t, "DELETE", table)
			e.join(t, "vm1")
			e.clock.Advance(enroll.Retention + pki.AgentCertLifetime + time.Hour)
			if err := e.svc.Purge(t.Context()); err == nil {
				t.Error("Purge succeeded")
			}
		})
	}
}

func TestRunLogsPurgeFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var logs logtest.Buffer
	svc := enroll.New(enroll.Options{Store: e.st, Recorder: e.rec, PKI: e.pki, Clock: e.clock,
		Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	e.failOn(t, "DELETE", "join_tokens")
	e.vmToken(t, "vm1")
	// Moved before Run starts, so the one tick fires at the time the
	// purge reads: a tick on the way of a longer move would fire, and
	// the purge could read the time, before the clock reaches its end.
	e.clock.Advance(enroll.Retention)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { svc.Run(ctx); close(done) }()
	if err := e.clock.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Hour)
	if err := logs.WaitFor(t.Context(), "purging expired tokens"); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
}

func TestDefaultsAndSystemActor(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	svc := enroll.New(enroll.Options{Store: e.st, Recorder: e.rec, PKI: e.pki})
	_, tok, err := svc.CreateToken(audit.WithActor(t.Context(), audit.System), enroll.NewToken{Kind: pki.KindVM, TargetID: "vm1"})
	if err != nil || tok.CreatedBy != "system" {
		t.Fatalf("CreateToken = %+v, %v", tok, err)
	}
}
