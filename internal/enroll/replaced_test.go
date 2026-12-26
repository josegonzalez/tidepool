package enroll_test

import (
	"database/sql"
	"errors"
	"slices"
	"testing"

	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// TestReplaced: a certificate is no longer the server's once it was
// revoked, but for a renewal, however often it was renewed before.
func TestReplaced(t *testing.T) {
	t.Parallel()
	e, _ := newNotifyEnv(t)
	check := func(serial string) (err error) {
		_ = e.st.Tx(e.ctx, func(tx *sql.Tx) error {
			err = e.svc.ReplacedTx(e.ctx, tx, serial)
			return nil
		})
		return err
	}
	old, _ := e.join(t, "vm1")
	if err := check(old.Cert.Serial); err != nil {
		t.Errorf("a live certificate = %v", err)
	}
	_, chain := e.renewChain(t, "vm1", 2)
	for _, serial := range chain {
		if err := check(serial); err != nil {
			t.Errorf("a renewed certificate = %v", err)
		}
	}
	// Another agent joins: neither the last one nor those it renewed is
	// the server's.
	cur, _ := e.join(t, "vm1")
	for _, serial := range append(chain, old.Cert.Serial) {
		if err := check(serial); !errors.Is(err, enroll.ErrCertInvalid) {
			t.Errorf("a replaced certificate = %v", err)
		}
	}
	if err := check(cur.Cert.Serial); err != nil {
		t.Errorf("the new agent's certificate = %v", err)
	}
	if err := check(""); err != nil {
		t.Errorf("no certificate = %v", err)
	}
}

// TestServerToken: a join token works for its server until it is used, and
// then for as long as a certificate that comes from it does.
func TestServerToken(t *testing.T) {
	t.Parallel()
	e, _ := newNotifyEnv(t)
	want := func(when, id, tokenID string, made, works bool) {
		t.Helper()
		if m, w, err := e.svc.ServerToken(t.Context(), id, tokenID); m != made || w != works || err != nil {
			t.Errorf("%s: ServerToken() = %v, %v, %v", when, m, w, err)
		}
	}
	_, tok := e.vmToken(t, "vm1")
	want("unused", "vm1", tok.ID, true, true)
	want("another server's", "vm2", tok.ID, false, false)
	want("unknown", "vm1", "none", false, false)
	want("no token", "vm1", "", false, false)
	if _, err := e.svc.RevokeTokensFor(t.Context(), pki.KindVM, "vm1"); err != nil {
		t.Fatal(err)
	}
	want("revoked", "vm1", tok.ID, true, false)
	_, tok = e.vmToken(t, "vm1")
	e.clock.Advance(enroll.TokenTTL)
	want("expired", "vm1", tok.ID, true, false)
	id, _ := e.renewChain(t, "vm1", 2)
	want("used, and renewed", "vm1", id, true, true)
	e.clock.Advance(pki.AgentCertLifetime)
	want("used, its certificate expired", "vm1", id, true, false)
	id, _ = e.renewChain(t, "vm1", 0)
	e.join(t, "vm1")
	want("used, its agent replaced", "vm1", id, true, false)
}

// TestRevokeReplaced: the server's certificates that don't come from the
// kept join token, directly or by renewal, are revoked (reason
// replaced) and audited, and Options.Revoked hears of them after the
// commit.
func TestRevokeReplaced(t *testing.T) {
	t.Parallel()
	e, log := newNotifyEnv(t)
	revoke := func(tokenID string) {
		t.Helper()
		var notify func()
		if err := e.st.Tx(e.ctx, func(tx *sql.Tx) error {
			var err error
			notify, err = e.svc.RevokeReplacedTx(e.ctx, tx, "vm1", tokenID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if got := log.take(); len(got) != 0 {
			t.Errorf("told before the call: %q", got)
		}
		notify()
	}
	reason := func(serial string) string {
		t.Helper()
		var r sql.NullString
		if err := e.st.DB().QueryRow(`SELECT revoke_reason FROM agent_certs WHERE serial = ?`, serial).Scan(&r); err != nil {
			t.Fatal(err)
		}
		return r.String
	}
	// The earlier instance's agent joined; the new instance's hasn't yet.
	old, _ := e.join(t, "vm1")
	other, _ := e.join(t, "vm2")
	stale, _ := e.vmToken(t, "vm1")
	_, tok := e.vmToken(t, "vm1")
	log.take()
	revoke(tok.ID)
	if got := log.take(); !slices.Equal(got, []string{old.Cert.Serial}) {
		t.Errorf("revoked %q, want %s", got, old.Cert.Serial)
	}
	if reason(old.Cert.Serial) != enroll.ReasonReplaced || reason(other.Cert.Serial) != "" {
		t.Errorf("reasons %q %q", reason(old.Cert.Serial), reason(other.Cert.Serial))
	}
	if acts := e.actions(t); acts[len(acts)-1] != "agent_cert.revoke success user" {
		t.Errorf("actions = %q", acts)
	}
	if _, err := e.svc.Join(t.Context(), stale, newCSR(t)); !errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("a join with another attempt's token = %v", err)
	}
	// The new instance's agent joined and renewed: its certificate stays.
	tokValue, tok := e.vmToken(t, "vm1")
	cur, err := e.svc.Join(t.Context(), tokValue, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(enroll.MinRenewInterval)
	renewed, err := e.svc.Renew(t.Context(), enroll.Agent{Identity: cur.Identity, Serial: cur.Cert.Serial}, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	log.take()
	revoke(tok.ID)
	if got := log.take(); len(got) != 0 || reason(renewed.Serial) != "" {
		t.Errorf("revoked %q, renewed's reason %q", got, reason(renewed.Serial))
	}
}

// TestRevokeReplacedFailures: a failed write or audit fails the call.
func TestRevokeReplacedFailures(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ op, table string }{{"UPDATE", "agent_certs"}, {"INSERT", "audit_events"}} {
		e := newEnv(t)
		e.join(t, "vm1")
		e.failOn(t, c.op, c.table)
		err := e.st.Tx(e.ctx, func(tx *sql.Tx) error {
			_, err := e.svc.RevokeReplacedTx(e.ctx, tx, "vm1", "none")
			return err
		})
		if !injected(err) {
			t.Errorf("%s %s: %v", c.op, c.table, err)
		}
	}
	// A query that can't run fails too.
	e := newEnv(t)
	if _, err := e.st.DB().Exec(`ALTER TABLE agent_certs RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Tx(e.ctx, func(tx *sql.Tx) error {
		_, err := e.svc.RevokeReplacedTx(e.ctx, tx, "vm1", "none")
		return err
	}); err == nil {
		t.Error("revoked without a table")
	}
}

// TestJoinTokenOf: a certificate's join token is its own, or for a
// renewal the one the first certificate of its chain came from.
func TestJoinTokenOf(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tokValue, tok := e.vmToken(t, "vm1")
	en, err := e.svc.Join(t.Context(), tokValue, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(enroll.MinRenewInterval)
	renewed, err := e.svc.Renew(t.Context(), enroll.Agent{Identity: en.Identity, Serial: en.Cert.Serial}, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	for serial, want := range map[string]string{en.Cert.Serial: tok.ID, renewed.Serial: tok.ID, "unknown": ""} {
		var got string
		if err := e.st.Tx(e.ctx, func(tx *sql.Tx) error {
			var err error
			got, err = e.svc.JoinTokenOfTx(e.ctx, tx, serial)
			return err
		}); err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", serial, got, err, want)
		}
	}
	if _, err := e.st.DB().Exec(`ALTER TABLE agent_certs RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Tx(e.ctx, func(tx *sql.Tx) error {
		_, err := e.svc.JoinTokenOfTx(e.ctx, tx, en.Cert.Serial)
		return err
	}); err == nil {
		t.Error("read without a table")
	}
}
