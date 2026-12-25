package enroll_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

var admin = audit.Actor{Kind: audit.KindUser, ID: "u1", Name: "admin"}

type env struct {
	st    *store.Store
	clock *clock.Fake
	rec   *audit.Recorder
	pki   *pki.PKI
	svc   *enroll.Service
	ctx   context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{st: storetest.New(t), clock: clock.NewFake(start)}
	e.rec = audit.New(audit.Options{Store: e.st, Clock: e.clock})
	var err error
	e.pki, err = pki.Load(t.Context(), pki.Options{Source: pkitest.Keys(t), Store: e.st, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = enroll.New(enroll.Options{Store: e.st, Recorder: e.rec, PKI: e.pki, Clock: e.clock})
	e.ctx = audit.WithActor(t.Context(), admin)
	return e
}

func newCSR(t *testing.T) *x509.CertificateRequest {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return csrFor(t, k)
}

func csrFor(t *testing.T, k crypto.Signer) *x509.CertificateRequest {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := pki.ParseCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func parse(t *testing.T, c pki.AgentCert) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(c.PEM)
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// actions returns the audit entries' actions, outcomes and reasons, in
// order.
func (e *env) actions(t *testing.T) []string {
	t.Helper()
	e.rec.Flush()
	rows, err := e.st.ReadDB().QueryContext(t.Context(), `SELECT action, outcome, actor_kind, coalesce(details, '') FROM audit_events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var action, outcome, actor, details string
		if err := rows.Scan(&action, &outcome, &actor, &details); err != nil {
			t.Fatal(err)
		}
		s := action + " " + outcome + " " + actor
		if outcome == audit.OutcomeFailure {
			s += " " + details
		}
		out = append(out, s)
	}
	return out
}

// lastTarget returns the last audit entry's target id.
func (e *env) lastTarget(t *testing.T) string {
	t.Helper()
	e.rec.Flush()
	var id string
	if err := e.st.ReadDB().QueryRowContext(t.Context(), `SELECT coalesce(target_id, '') FROM audit_events ORDER BY id DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *env) vmToken(t *testing.T, id string) (string, enroll.Token) {
	t.Helper()
	v, tok, err := e.svc.CreateToken(e.ctx, enroll.NewToken{Kind: pki.KindVM, TargetID: id})
	if err != nil {
		t.Fatal(err)
	}
	return v, tok
}

func TestCreateAndJoin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, tok := e.vmToken(t, "vm1")
	if !strings.HasPrefix(v, enroll.TokenPrefix) || len(v) != len(enroll.TokenPrefix)+64 {
		t.Errorf("token = %q", v)
	}
	if !tok.ExpiresAt.Equal(start.Add(enroll.TokenTTL)) || tok.CreatedBy != "u1" || tok.TargetID != "vm1" {
		t.Errorf("token = %+v", tok)
	}
	// Only the hash is stored.
	var n int
	if err := e.st.ReadDB().QueryRowContext(t.Context(), `SELECT count(*) FROM join_tokens WHERE token_hash = ?`, v).Scan(&n); err != nil || n != 0 {
		t.Errorf("the token is stored as it is: %d %v", n, err)
	}

	e.clock.Advance(enroll.TokenTTL - time.Second)
	en, err := e.svc.Join(t.Context(), v, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	if en.Identity != (pki.Identity{Kind: pki.KindVM, ID: "vm1"}) || string(en.CAPEM) != string(e.pki.TLSCAPEM()) ||
		string(e.svc.CAPEM()) != string(en.CAPEM) {
		t.Errorf("enrollment = %+v", en.Identity)
	}
	cert := parse(t, en.Cert)
	a, err := e.svc.Authenticate(t.Context(), cert)
	if err != nil || a.Identity.ID != "vm1" || a.Serial != en.Cert.Serial {
		t.Fatalf("Authenticate = %+v, %v", a, err)
	}
	got, err := e.svc.GetToken(t.Context(), tok.ID)
	if err != nil || got.UsedBy != "vm:vm1" || got.UsedAt.IsZero() {
		t.Errorf("token after use = %+v, %v", got, err)
	}

	// A token is used once.
	if _, err := e.svc.Join(t.Context(), v, newCSR(t)); !errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("second Join = %v", err)
	}
	want := []string{
		"join_token.create success user",
		"join_token.use success agent",
		"agent_cert.issue success agent",
		`join_token.use failure anonymous {"reason":"used"}`,
	}
	if got := e.actions(t); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestOnServerJoin: the hook runs in the join's transaction, after the
// server's earlier certificates are revoked, and its error refuses the join
// and leaves the token usable.
func TestOnServerJoin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	bad := errors.New("no")
	fail := bad
	var live int
	e.svc.OnServerJoin(func(ctx context.Context, tx *sql.Tx, id string) error {
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM agent_certs WHERE agent_id = ? AND revoked_at IS NULL`, id).Scan(&live); err != nil {
			return err
		}
		return fail
	})
	v, _ := e.vmToken(t, "vm1")
	if _, err := e.svc.Join(e.ctx, v, newCSR(t)); !errors.Is(err, bad) {
		t.Fatalf("Join() = %v", err)
	}
	fail = nil
	for _, token := range []string{v, func() string { v, _ := e.vmToken(t, "vm1"); return v }()} {
		if _, err := e.svc.Join(e.ctx, token, newCSR(t)); err != nil || live != 1 {
			t.Errorf("Join() = %v with %d live certificates", err, live)
		}
	}
}

func TestJoinRefusals(t *testing.T) {
	t.Parallel()
	// Each token func returns the token and the id the audit entry
	// names, which is empty when no token was found.
	cases := map[string]struct {
		token  func(t *testing.T, e *env) (string, string)
		err    error
		reason string
	}{
		"malformed": {func(*testing.T, *env) (string, string) { return "nope", "" }, enroll.ErrTokenInvalid, "malformed"},
		"upper hex": {func(*testing.T, *env) (string, string) { return enroll.TokenPrefix + strings.Repeat("A", 64), "" },
			enroll.ErrTokenInvalid, "malformed"},
		"not hex": {func(*testing.T, *env) (string, string) { return enroll.TokenPrefix + strings.Repeat("z", 64), "" },
			enroll.ErrTokenInvalid, "malformed"},
		"unknown": {func(*testing.T, *env) (string, string) { return enroll.TokenPrefix + strings.Repeat("a", 64), "" },
			enroll.ErrTokenInvalid, "unknown"},
		"expired": {func(t *testing.T, e *env) (string, string) {
			v, tok := e.vmToken(t, "vm1")
			e.clock.Advance(enroll.TokenTTL)
			return v, tok.ID
		}, enroll.ErrTokenInvalid, "expired"},
		"revoked": {func(t *testing.T, e *env) (string, string) {
			v, tok := e.vmToken(t, "vm1")
			if err := e.svc.RevokeToken(e.ctx, tok.ID); err != nil {
				t.Fatal(err)
			}
			return v, tok.ID
		}, enroll.ErrTokenInvalid, "revoked"},
		"host token": {func(t *testing.T, e *env) (string, string) {
			v, tok, err := e.svc.CreateToken(e.ctx, enroll.NewToken{Kind: pki.KindHost, ProfileID: "web"})
			if err != nil {
				t.Fatal(err)
			}
			return v, tok.ID
		}, enroll.ErrTokenKind, "kind host"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			v, id := c.token(t, e)
			_, err := e.svc.Join(t.Context(), v, newCSR(t))
			if !errors.Is(err, c.err) {
				t.Fatalf("Join = %v, want %v", err, c.err)
			}
			got := e.actions(t)
			last := got[len(got)-1]
			if last != `join_token.use failure anonymous {"reason":"`+c.reason+`"}` {
				t.Errorf("last audit entry = %s", last)
			}
			if target := e.lastTarget(t); target != id {
				t.Errorf("audit target = %q, want %q", target, id)
			}
		})
	}
}

func TestCreateTokenChecks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, n := range []enroll.NewToken{
		{Kind: "user", TargetID: "x"},
		{Kind: pki.KindVM},
		{Kind: pki.KindVM, TargetID: "a/b"},
		{Kind: pki.KindVM, TargetID: "vm1", ProfileID: "p"},
		{Kind: pki.KindVM, TargetID: "vm1", Labels: map[string]string{}},
		{Kind: pki.KindHost},
		{Kind: pki.KindHost, ProfileID: "p", TargetID: "a/b"},
	} {
		if _, _, err := e.svc.CreateToken(e.ctx, n); err == nil {
			t.Errorf("CreateToken(%+v) succeeded", n)
		}
	}
	_, tok, err := e.svc.CreateToken(e.ctx, enroll.NewToken{Kind: pki.KindHost, ProfileID: "web", Labels: map[string]string{"env": "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.GetToken(t.Context(), tok.ID)
	if err != nil || got.ProfileID != "web" || got.Labels["env"] != "prod" || got.Kind != pki.KindHost {
		t.Errorf("GetToken = %+v, %v", got, err)
	}
	// A host token without labels stores an empty object.
	_, tok, _ = e.svc.CreateToken(e.ctx, enroll.NewToken{Kind: pki.KindHost, ProfileID: "web"})
	if got, _ := e.svc.GetToken(t.Context(), tok.ID); got.Labels == nil {
		t.Error("a host token without labels has nil labels")
	}
	if _, err := e.svc.GetToken(t.Context(), "missing"); !errors.Is(err, enroll.ErrNotFound) {
		t.Errorf("GetToken(missing) = %v", err)
	}
}

// TestHostTokenCap checks that a user has at most MaxHostTokensPerUser
// host tokens that can still be used; expired, revoked and vm ones don't
// count.
func TestHostTokenCap(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	n := enroll.NewToken{Kind: pki.KindHost, ProfileID: "web"}
	e.vmToken(t, "vm1")
	for range enroll.MaxHostTokensPerUser {
		if _, _, err := e.svc.CreateToken(e.ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := e.svc.CreateToken(e.ctx, n); !errors.Is(err, enroll.ErrTooManyTokens) {
		t.Errorf("one too many = %v", err)
	}
	e.vmToken(t, "vm2")
	other := audit.WithActor(t.Context(), audit.Actor{Kind: audit.KindUser, ID: "u2"})
	if _, _, err := e.svc.CreateToken(other, n); err != nil {
		t.Errorf("another user's token = %v", err)
	}
	ts, err := e.svc.UsableHostTokens(e.ctx)
	if err != nil || len(ts) != enroll.MaxHostTokensPerUser+1 {
		t.Errorf("UsableHostTokens = %d, %v", len(ts), err)
	}
	e.clock.Advance(time.Hour)
	if ts, err := e.svc.UsableHostTokens(e.ctx); err != nil || len(ts) != 0 {
		t.Errorf("UsableHostTokens after they expired = %d, %v", len(ts), err)
	}
	if _, _, err := e.svc.CreateToken(e.ctx, n); err != nil {
		t.Errorf("a token once the others expired = %v", err)
	}
}

func TestRevokeToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.vmToken(t, "vm1")
	if err := e.svc.RevokeToken(e.ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	// Again changes nothing.
	if err := e.svc.RevokeToken(e.ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RevokeToken(e.ctx, "missing"); !errors.Is(err, enroll.ErrNotFound) {
		t.Errorf("RevokeToken(missing) = %v", err)
	}
	// Tokens of one server: unused ones are revoked; used and other
	// servers' aren't.
	used, _ := e.vmToken(t, "vm2")
	if _, err := e.svc.Join(t.Context(), used, newCSR(t)); err != nil {
		t.Fatal(err)
	}
	e.vmToken(t, "vm2")
	e.vmToken(t, "vm2")
	e.vmToken(t, "vm3")
	n, err := e.svc.RevokeTokensFor(e.ctx, pki.KindVM, "vm2")
	if err != nil || n != 2 {
		t.Fatalf("RevokeTokensFor = %d, %v", n, err)
	}
	var revoked int
	_ = e.st.ReadDB().QueryRowContext(t.Context(), `SELECT count(*) FROM join_tokens WHERE revoked_at IS NOT NULL`).Scan(&revoked)
	if revoked != 3 {
		t.Errorf("revoked tokens = %d", revoked)
	}
	var entries int
	_ = e.st.ReadDB().QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action = 'join_token.revoke'`).Scan(&entries)
	if entries != 3 {
		t.Errorf("join_token.revoke entries = %d", entries)
	}
}

func TestRevokeServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, cert := e.join(t, "vm1")
	e.vmToken(t, "vm1")
	_, other := e.join(t, "vm2")
	tokens, certs, err := e.svc.RevokeServer(e.ctx, "vm1")
	if err != nil || tokens != 1 || certs != 1 {
		t.Fatalf("RevokeServer = %d, %d, %v", tokens, certs, err)
	}
	if _, err := e.svc.Authenticate(t.Context(), cert); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("Authenticate(revoked) = %v", err)
	}
	if _, err := e.svc.Authenticate(t.Context(), other); err != nil {
		t.Errorf("another server's certificate: %v", err)
	}
	var reason string
	_ = e.st.ReadDB().QueryRowContext(t.Context(), `SELECT revoke_reason FROM agent_certs WHERE agent_id = 'vm1'`).Scan(&reason)
	if reason != enroll.ReasonTerminated {
		t.Errorf("revoke_reason = %q", reason)
	}
	// Again revokes nothing.
	if tokens, certs, err := e.svc.RevokeServer(e.ctx, "vm1"); err != nil || tokens != 0 || certs != 0 {
		t.Errorf("RevokeServer again = %d, %d, %v", tokens, certs, err)
	}
}

func (e *env) join(t *testing.T, id string) (enroll.Enrollment, *x509.Certificate) {
	t.Helper()
	v, _ := e.vmToken(t, id)
	en, err := e.svc.Join(t.Context(), v, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	return en, parse(t, en.Cert)
}

func TestRenew(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, cert := e.join(t, "vm1")
	a, err := e.svc.Authenticate(t.Context(), cert)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Renew(t.Context(), a, newCSR(t)); !errors.Is(err, enroll.ErrTooSoon) {
		t.Errorf("Renew at once = %v", err)
	}
	e.clock.Advance(pki.AgentCertLifetime / 2)
	next, err := e.svc.Renew(t.Context(), a, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	if !next.NotAfter.Equal(e.clock.Now().Add(pki.AgentCertLifetime)) {
		t.Errorf("renewed NotAfter = %v", next.NotAfter)
	}
	// The old certificate stops working, and can't renew again.
	if _, err := e.svc.Authenticate(t.Context(), cert); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("Authenticate(old) = %v", err)
	}
	e.clock.Advance(time.Hour)
	if _, err := e.svc.Renew(t.Context(), a, newCSR(t)); !errors.Is(err, enroll.ErrNotNewest) {
		t.Errorf("Renew(old) = %v", err)
	}
	if _, err := e.svc.Authenticate(t.Context(), parse(t, next)); err != nil {
		t.Errorf("Authenticate(new) = %v", err)
	}
	var reason, replaced string
	_ = e.st.ReadDB().QueryRowContext(t.Context(), `SELECT revoke_reason, replaced_by FROM agent_certs WHERE serial = ?`, a.Serial).Scan(&reason, &replaced)
	if reason != enroll.ReasonRenewed || replaced != next.Serial {
		t.Errorf("old cert = %q, %q", reason, replaced)
	}
	got := e.actions(t)
	// The second refusal is merged into the first's entry, as repeated
	// failures are.
	for _, w := range []string{"agent_cert.renew success agent", `agent_cert.renew failure agent {"reason":"too soon"}`} {
		if !strings.Contains(strings.Join(got, "\n"), w) {
			t.Errorf("audit has no %q:\n%s", w, strings.Join(got, "\n"))
		}
	}
}

func TestRenewAfterRevoke(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, cert := e.join(t, "vm1")
	a, _ := e.svc.Authenticate(t.Context(), cert)
	n, err := e.svc.RevokeAgent(e.ctx, a.Identity, enroll.ReasonTerminated)
	if err != nil || n != 1 {
		t.Fatalf("RevokeAgent = %d, %v", n, err)
	}
	if _, err := e.svc.Authenticate(t.Context(), cert); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("Authenticate(revoked) = %v", err)
	}
	e.clock.Advance(time.Hour)
	if _, err := e.svc.Renew(t.Context(), a, newCSR(t)); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("Renew(revoked) = %v", err)
	}
}

func TestRejoinRevokesOldCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, first := e.join(t, "vm1")
	_, second := e.join(t, "vm1")
	if _, err := e.svc.Authenticate(t.Context(), first); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("Authenticate(first) = %v", err)
	}
	if _, err := e.svc.Authenticate(t.Context(), second); err != nil {
		t.Errorf("Authenticate(second) = %v", err)
	}
}

func TestAuthenticateRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, cert := e.join(t, "vm1")
	// Expired.
	e.clock.Advance(pki.AgentCertLifetime)
	if _, err := e.svc.Authenticate(t.Context(), cert); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("Authenticate(expired) = %v", err)
	}
	// Not an agent's certificate.
	if _, err := e.svc.Authenticate(t.Context(), e.pki.TLSCA()); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("Authenticate(CA) = %v", err)
	}
	// Signed for an agent but never stored.
	other, err := e.pki.IssueAgent(pki.Identity{Kind: pki.KindVM, ID: "vm9"}, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(t.Context(), parse(t, other)); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("Authenticate(unknown) = %v", err)
	}
}

// TestPurgeAndRun checks the ticker purges what expired more than
// Retention ago and keeps the rest.
func TestPurgeAndRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// Expired long ago by the time of the purge: a used token, its
	// certificate and an unused token.
	e.join(t, "vm1")
	e.vmToken(t, "vm2")
	e.clock.Advance(enroll.Retention + pki.AgentCertLifetime + time.Hour)
	// Expired, but within Retention: kept.
	e.join(t, "vm3")
	e.clock.Advance(pki.AgentCertLifetime + time.Hour)
	// Still valid: kept.
	e.join(t, "vm4")

	purged := make(chan struct{}, 1)
	enroll.OnPurge(e.svc, func() {
		select {
		case purged <- struct{}{}:
		default:
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { e.svc.Run(ctx); close(done) }()
	if err := e.clock.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Hour)
	<-purged
	cancel()
	<-done
	var tokens, certs int
	_ = e.st.ReadDB().QueryRowContext(t.Context(), `SELECT count(*) FROM join_tokens`).Scan(&tokens)
	_ = e.st.ReadDB().QueryRowContext(t.Context(), `SELECT count(*) FROM agent_certs`).Scan(&certs)
	if tokens != 2 || certs != 2 {
		t.Errorf("after purge: %d tokens, %d certs, want 2 and 2", tokens, certs)
	}
	var old int
	_ = e.st.ReadDB().QueryRowContext(t.Context(), `SELECT count(*) FROM agent_certs WHERE agent_id IN ('vm1', 'vm2')`).Scan(&old)
	if old != 0 {
		t.Errorf("%d expired certificates kept", old)
	}
}

func TestStoreErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, tok := e.vmToken(t, "vm1")
	en, _ := e.join(t, "vm2")
	cert := parse(t, en.Cert)
	a, err := e.svc.Authenticate(t.Context(), cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	ctx := e.ctx
	if _, _, err := e.svc.CreateToken(ctx, enroll.NewToken{Kind: pki.KindVM, TargetID: "x"}); err == nil {
		t.Error("CreateToken succeeded")
	}
	if _, err := e.svc.UsableHostTokens(ctx); err == nil {
		t.Error("UsableHostTokens succeeded")
	}
	if _, err := e.svc.GetToken(ctx, tok.ID); err == nil || errors.Is(err, enroll.ErrNotFound) {
		t.Errorf("GetToken = %v", err)
	}
	if err := e.svc.RevokeToken(ctx, tok.ID); err == nil || errors.Is(err, enroll.ErrNotFound) {
		t.Errorf("RevokeToken = %v", err)
	}
	if _, err := e.svc.RevokeTokensFor(ctx, pki.KindVM, "vm1"); err == nil {
		t.Error("RevokeTokensFor succeeded")
	}
	if _, err := e.svc.Join(ctx, v, newCSR(t)); err == nil || errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("Join = %v", err)
	}
	if _, err := e.svc.Authenticate(ctx, cert); err == nil || errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("Authenticate = %v", err)
	}
	if _, err := e.svc.Renew(ctx, a, newCSR(t)); err == nil {
		t.Error("Renew succeeded")
	}
	if _, err := e.svc.RevokeAgent(ctx, a.Identity, enroll.ReasonTerminated); err == nil {
		t.Error("RevokeAgent succeeded")
	}
	if _, _, err := e.svc.RevokeServer(ctx, "vm2"); err == nil {
		t.Error("RevokeServer succeeded")
	}
	if err := e.svc.Purge(ctx); err == nil {
		t.Error("Purge succeeded")
	}
}
