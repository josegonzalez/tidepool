package enroll_test

import (
	"database/sql"
	"errors"
	"slices"
	"testing"

	"github.com/josegonzalez/tidepool/internal/enroll"
)

// TestReplaced: a certificate is no longer the server's once it was
// revoked, but for a renewal; a join token is its server's only.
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
	if _, err := e.st.DB().Exec(`UPDATE agent_certs SET revoked_at = issued_at, revoke_reason = ? WHERE serial = ?`,
		enroll.ReasonRenewed, old.Cert.Serial); err != nil {
		t.Fatal(err)
	}
	if err := check(old.Cert.Serial); err != nil {
		t.Errorf("a renewed certificate = %v", err)
	}
	cur, _ := e.join(t, "vm1")
	e.join(t, "vm1")
	if err := check(cur.Cert.Serial); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("a replaced certificate = %v", err)
	}
	if err := check(""); err != nil {
		t.Errorf("no certificate = %v", err)
	}
	_, tok := e.vmToken(t, "vm1")
	for id, want := range map[string]bool{"vm1": true, "vm2": false} {
		if ok, err := e.svc.ServerToken(t.Context(), id, tok.ID); ok != want || err != nil {
			t.Errorf("ServerToken(%s) = %v, %v", id, ok, err)
		}
	}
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
