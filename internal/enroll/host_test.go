package enroll_test

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// hostsFunc is a HostEnroller. internal/hosts tests the real one.
type hostsFunc func(t enroll.Token, f enroll.HostFacts) (string, error)

func (h hostsFunc) EnrollHostTx(_ context.Context, _ *sql.Tx, t enroll.Token, f enroll.HostFacts) (enroll.EnrolledHost, error) {
	id, err := h(t, f)
	return enroll.EnrolledHost{ID: id, Name: "name-" + id}, err
}

func (e *env) withHosts(h hostsFunc) {
	e.svc = enroll.New(enroll.Options{Store: e.st, Recorder: e.rec, PKI: e.pki, Clock: e.clock, Hosts: h})
}

func (e *env) hostToken(t *testing.T, target string) string {
	t.Helper()
	v, _, err := e.svc.CreateToken(e.ctx, enroll.NewToken{Kind: pki.KindHost, ProfileID: "p1", TargetID: target})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestEnroll(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withHosts(func(tok enroll.Token, f enroll.HostFacts) (string, error) {
		if tok.ProfileID != "p1" {
			t.Errorf("token = %+v", tok)
		}
		if f.Name == "taken" {
			return "", enroll.ErrHostNameTaken
		}
		return f.Name, nil
	})
	v := e.hostToken(t, "")
	// A refused name leaves the token usable.
	if _, err := e.svc.Enroll(t.Context(), v, newCSR(t), enroll.HostFacts{Name: "taken"}); !errors.Is(err, enroll.ErrHostNameTaken) {
		t.Fatalf("a taken name = %v", err)
	}
	got, err := e.svc.Enroll(t.Context(), v, newCSR(t), enroll.HostFacts{Name: "h1"})
	if err != nil || got.Identity != (pki.Identity{Kind: pki.KindHost, ID: "h1"}) || got.HostName != "name-h1" || len(got.CAPEM) == 0 {
		t.Fatalf("Enroll = %+v, %v", got, err)
	}
	first := parse(t, got.Cert)
	if _, err := e.svc.Authenticate(t.Context(), first); err != nil {
		t.Errorf("the host's certificate = %v", err)
	}
	if _, err := e.svc.Enroll(t.Context(), v, newCSR(t), enroll.HostFacts{Name: "h2"}); !errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("a used token = %v", err)
	}
	// Enrolling again revokes the first certificate.
	if _, err := e.svc.Enroll(t.Context(), e.hostToken(t, "h1"), newCSR(t), enroll.HostFacts{Name: "h1"}); err != nil {
		t.Fatal(err)
	}
	if ds := e.details(t, "agent_cert.issue"); !strings.Contains(ds[len(ds)-1], got.Cert.Serial) {
		t.Errorf("the new certificate doesn't name the one it replaces: %q", ds)
	}
	if _, err := e.svc.Authenticate(t.Context(), first); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("the first certificate = %v", err)
	}
	// Each kind of token has its own exchange.
	vm, _ := e.vmToken(t, "vm1")
	if _, err := e.svc.Enroll(t.Context(), vm, newCSR(t), enroll.HostFacts{Name: "h3"}); !errors.Is(err, enroll.ErrTokenKind) {
		t.Errorf("a server's token = %v", err)
	}
	if _, err := e.svc.Join(t.Context(), e.hostToken(t, ""), newCSR(t)); !errors.Is(err, enroll.ErrTokenKind) {
		t.Errorf("a host's token at Join = %v", err)
	}
	e.rec.Flush()
	if ds := e.details(t, "join_token.use"); !slices.ContainsFunc(ds, func(d string) bool { return strings.Contains(d, "another host has that name") }) {
		t.Errorf("the refusals audited = %q", ds)
	}
}

func TestEnrollWriteFailures(t *testing.T) {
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
			e.withHosts(func(enroll.Token, enroll.HostFacts) (string, error) { return "h1", nil })
			if _, err := e.svc.Enroll(t.Context(), e.hostToken(t, ""), newCSR(t), enroll.HostFacts{}); err != nil {
				t.Fatal(err)
			}
			v := e.hostToken(t, "")
			e.failOn(t, c.op, c.table)
			if _, err := e.svc.Enroll(t.Context(), v, newCSR(t), enroll.HostFacts{}); !injected(err) {
				t.Errorf("Enroll = %v", err)
			}
		})
	}
	// A token used between the first check and the transaction.
	e := newEnv(t)
	e.withHosts(nil)
	v := e.hostToken(t, "")
	if _, err := e.st.DB().ExecContext(t.Context(), `UPDATE join_tokens SET used_at = created_at`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Enroll(t.Context(), v, newCSR(t), enroll.HostFacts{}); !errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("a used token = %v", err)
	}
}

// TestEnrollOtherHost: an agent that holds a host's identity enrolls only
// as that host, and the token it was refused stays usable.
func TestEnrollOtherHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withHosts(func(tok enroll.Token, f enroll.HostFacts) (string, error) { return cmp.Or(tok.TargetID, f.Name), nil })
	for _, target := range []string{"", "h2"} {
		v := e.hostToken(t, target)
		if _, err := e.svc.Enroll(t.Context(), v, newCSR(t), enroll.HostFacts{Name: "h2", HostID: "h1"}); !errors.Is(err, enroll.ErrEnrolled) {
			t.Errorf("a token for %q = %v", target, err)
		}
		if _, err := e.svc.Enroll(t.Context(), v, newCSR(t), enroll.HostFacts{Name: "h2", HostID: target}); err != nil {
			t.Errorf("the token then = %v", err)
		}
	}
	if got, err := e.svc.Enroll(t.Context(), e.hostToken(t, "h1"), newCSR(t), enroll.HostFacts{HostID: "h1"}); err != nil || got.Identity.ID != "h1" {
		t.Errorf("the same host = %+v, %v", got, err)
	}
}

// TestNameRefusalsRevoke: a token can't be used to try out hosts' names.
func TestNameRefusalsRevoke(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	taken := enroll.ErrHostNameTaken
	e.withHosts(func(enroll.Token, enroll.HostFacts) (string, error) { return "", taken })
	other, v := e.hostToken(t, ""), e.hostToken(t, "")
	refuse := func(v string) error {
		_, err := e.svc.Enroll(t.Context(), v, newCSR(t), enroll.HostFacts{Name: "x"})
		return err
	}
	for i := range enroll.MaxNameRefusals {
		if i%2 == 1 {
			taken = enroll.ErrTokenNameTaken
		} else {
			taken = enroll.ErrHostNameTaken
		}
		if err := refuse(v); !errors.Is(err, taken) {
			t.Fatalf("refusal %d = %v", i, err)
		}
	}
	if err := refuse(v); !errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("after %d refusals = %v", enroll.MaxNameRefusals, err)
	}
	if err := refuse(other); !errors.Is(err, taken) {
		t.Errorf("another token = %v", err)
	}
	if ds := e.details(t, "join_token.revoke"); len(ds) != 1 || !strings.Contains(ds[0], "too many names refused") {
		t.Errorf("revocations = %q", ds)
	}
	// A failed revocation is logged and tried at the next refusal.
	for range enroll.MaxNameRefusals - 2 {
		_ = refuse(other)
	}
	e.failOn(t, "UPDATE", "join_tokens")
	if err := refuse(other); !errors.Is(err, taken) {
		t.Errorf("the refusal whose revocation failed = %v", err)
	}
}

func TestRevokeHostTokensBy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.withHosts(func(_ enroll.Token, f enroll.HostFacts) (string, error) { return f.Name, nil })
	by := func(id string) string {
		v, _, err := e.svc.CreateToken(audit.WithActor(t.Context(), audit.Actor{Kind: audit.KindUser, ID: id}), enroll.NewToken{Kind: pki.KindHost, ProfileID: "p1"})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	mine, theirs := by("u1"), by("u2")
	if n, err := e.svc.RevokeHostTokensBy(t.Context(), "u1", "gone"); n != 1 || err != nil {
		t.Fatalf("revoked %d, %v", n, err)
	}
	if ds := e.details(t, "join_token.revoke"); len(ds) != 1 || !strings.Contains(ds[0], `"reason":"gone"`) {
		t.Errorf("revocations = %q", ds)
	}
	if _, err := e.svc.Enroll(t.Context(), mine, newCSR(t), enroll.HostFacts{Name: "a"}); !errors.Is(err, enroll.ErrTokenInvalid) {
		t.Errorf("a disabled user's token = %v", err)
	}
	if _, err := e.svc.Enroll(t.Context(), theirs, newCSR(t), enroll.HostFacts{Name: "b"}); err != nil {
		t.Errorf("another's token = %v", err)
	}
}
