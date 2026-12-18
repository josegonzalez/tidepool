package enroll_test

import (
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// renewChain joins id and renews every renewEvery n times, returning
// the join token's id and the serials, oldest first.
func (e *env) renewChain(t *testing.T, id string, n int) (string, []string) {
	t.Helper()
	v, tok := e.vmToken(t, id)
	en, err := e.svc.Join(t.Context(), v, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	serials := []string{en.Cert.Serial}
	for range n {
		e.clock.Advance(pki.AgentCertLifetime / 2)
		c, err := e.svc.Renew(t.Context(), enroll.Agent{Identity: en.Identity, Serial: serials[len(serials)-1]}, newCSR(t))
		if err != nil {
			t.Fatal(err)
		}
		serials = append(serials, c.Serial)
	}
	return tok.ID, serials
}

// certs returns the serials of id's certificates, oldest first.
func (e *env) certs(t *testing.T, id string) []string {
	t.Helper()
	rows, err := e.st.ReadDB().QueryContext(t.Context(), `SELECT serial FROM agent_certs WHERE agent_id = ? ORDER BY issued_at`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

// TestPurgeRenewedChain purges the certificates renewals replaced once
// they expired more than RenewedRetention ago, two of a chain in one
// purge, and keeps other expired certificates for Retention. The chain
// walks still find the join token the agent's certificates come from:
// RevokeReplacedTx keeps the agent's certificate for its own token, and
// JoinTokenOfTx names that token.
func TestPurgeRenewedChain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// Expired and never renewed, and revoked by a rejoin: kept.
	e.join(t, "vm2")
	e.join(t, "vm3")
	e.join(t, "vm3")
	tokID, chain := e.renewChain(t, "vm1", 4)
	// The chain's certificates expire 24, 36, 48, 60 and 72 hours after
	// the start; at 61 hours, the first two expired more than a day ago.
	e.clock.Advance(13 * time.Hour)
	if err := e.svc.Purge(e.ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.certs(t, "vm1"); !slices.Equal(got, chain[2:]) {
		t.Fatalf("vm1's certificates = %q, want %q", got, chain[2:])
	}
	if n := len(e.certs(t, "vm2")) + len(e.certs(t, "vm3")); n != 3 {
		t.Errorf("%d of the other certificates kept, want 3", n)
	}
	cur := chain[len(chain)-1]
	var token string
	if err := e.st.Tx(e.ctx, func(tx *sql.Tx) error {
		var err error
		token, err = e.svc.JoinTokenOfTx(e.ctx, tx, cur)
		return err
	}); err != nil || token != tokID {
		t.Errorf("JoinTokenOfTx = %q, %v; want %q", token, err, tokID)
	}
	revokeReplaced := func(tokenID string) {
		t.Helper()
		if err := e.st.Tx(e.ctx, func(tx *sql.Tx) error {
			_, err := e.svc.RevokeReplacedTx(e.ctx, tx, "vm1", tokenID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	revokeReplaced(tokID)
	if e.revoked(t, cur) {
		t.Error("the agent's certificate was revoked as replaced")
	}
	// Another instance's token still replaces it.
	revokeReplaced("other")
	if !e.revoked(t, cur) {
		t.Error("a certificate from another token was kept")
	}
	// Once the whole chain is gone, nothing is left of it.
	e.clock.Advance(enroll.Retention + pki.AgentCertLifetime)
	if err := e.svc.Purge(e.ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.certs(t, "vm1"); len(got) != 0 {
		t.Errorf("vm1's certificates = %q", got)
	}
}

// TestPurgeCarryFailures: a failed carry of a join token, or a carry
// query that can't run, fails the purge, and nothing is deleted.
func TestPurgeCarryFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, chain := e.renewChain(t, "vm1", 1)
	e.clock.Advance(pki.AgentCertLifetime + enroll.RenewedRetention)
	e.failOn(t, "UPDATE", "agent_certs")
	if err := e.svc.Purge(e.ctx); !injected(err) {
		t.Errorf("Purge = %v", err)
	}
	if got := e.certs(t, "vm1"); !slices.Equal(got, chain) {
		t.Errorf("vm1's certificates = %q", got)
	}
	e = newEnv(t)
	if _, err := e.st.DB().Exec(`ALTER TABLE agent_certs RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Purge(e.ctx); err == nil {
		t.Error("purged without a table")
	}
}

// revoked reports whether the certificate serial is revoked.
func (e *env) revoked(t *testing.T, serial string) bool {
	t.Helper()
	var r bool
	if err := e.st.ReadDB().QueryRowContext(t.Context(), `SELECT revoked_at IS NOT NULL FROM agent_certs WHERE serial = ?`, serial).Scan(&r); err != nil {
		t.Fatal(err)
	}
	return r
}
