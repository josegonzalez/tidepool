package enroll_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// insertVM adds a server row in the state.
func (e *env) insertVM(t *testing.T, id, state string) {
	t.Helper()
	if _, err := e.st.DB().ExecContext(t.Context(), `INSERT INTO vms (id, seq, owner_id, name, template_id, template_version,
		provider_id, region, arch, state, created_at, updated_at) VALUES (?, 1, 'u1', ?, 't', 1, 'p', 'r', 'amd64', ?, ?, ?)`,
		id, id, state, start, start); err != nil {
		t.Fatal(err)
	}
}

func TestJoinRefusesTerminatedServers(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"terminating", "terminated"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.insertVM(t, "vm1", state)
			v, _ := e.vmToken(t, "vm1")
			if _, err := e.svc.Join(t.Context(), v, newCSR(t)); !errors.Is(err, enroll.ErrTokenInvalid) {
				t.Fatalf("Join = %v, want ErrTokenInvalid", err)
			}
			got := e.actions(t)
			if last := got[len(got)-1]; !strings.Contains(last, "join_token.use failure") || !strings.Contains(last, "server terminated") {
				t.Errorf("last audit entry = %q", last)
			}
		})
	}
}

func TestJoinAcceptsLiveServers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.insertVM(t, "vm1", "provisioning")
	v, _ := e.vmToken(t, "vm1")
	if _, err := e.svc.Join(t.Context(), v, newCSR(t)); err != nil {
		t.Fatal(err)
	}
}

// TestRenewRefusesTerminatingServers: a terminating server's agent keeps
// its certificate only to unmount a network home (§7.9.6), and can't
// renew it.
func TestRenewRefusesTerminatingServers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.insertVM(t, "vm1", "running")
	_, cert := e.join(t, "vm1")
	a, err := e.svc.Authenticate(t.Context(), cert)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().ExecContext(t.Context(), `UPDATE vms SET state = 'terminating' WHERE id = 'vm1'`); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(pki.AgentCertLifetime / 2)
	if _, err := e.svc.Renew(t.Context(), a, newCSR(t)); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Fatalf("Renew = %v, want ErrCertInvalid", err)
	}
	got := e.actions(t)
	if last := got[len(got)-1]; !strings.Contains(last, "agent_cert.renew failure") || !strings.Contains(last, "server terminating") {
		t.Errorf("last audit entry = %q", last)
	}
	// A store that can't be read fails the renewal.
	if _, err := e.st.DB().ExecContext(t.Context(), `DROP TABLE vms`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Renew(t.Context(), a, newCSR(t)); err == nil || errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("Renew = %v, want a database error", err)
	}
}

func TestJoinFailsWhenTheServerCantBeRead(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, _ := e.vmToken(t, "vm1")
	if _, err := e.st.DB().ExecContext(t.Context(), `DROP TABLE vms`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Join(t.Context(), v, newCSR(t)); err == nil || errors.Is(err, enroll.ErrTokenInvalid) {
		t.Fatalf("Join = %v, want a database error", err)
	}
}

func TestJoinAuditsAnAddressMismatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, addresses, ip string
		audited             bool
	}{
		{"another address", `{"public":["203.0.113.5"],"private":["10.0.0.5"]}`, "198.51.100.9", true},
		{"a public address", `{"public":["203.0.113.5"]}`, "203.0.113.5", false},
		{"a private address", `{"public":["203.0.113.5"],"private":["10.0.0.5"]}`, "10.0.0.5", false},
		{"no addresses yet", `{}`, "198.51.100.9", false},
		{"no client address", `{"public":["203.0.113.5"]}`, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.insertVM(t, "vm1", "bootstrapping")
			if _, err := e.st.DB().ExecContext(t.Context(), `UPDATE vms SET addresses = ? WHERE id = 'vm1'`, tc.addresses); err != nil {
				t.Fatal(err)
			}
			v, _ := e.vmToken(t, "vm1")
			if _, err := e.svc.Join(fromIP(t.Context(), tc.ip), v, newCSR(t)); err != nil {
				t.Fatal(err)
			}
			got := strings.Join(e.actions(t), "\n")
			if strings.Contains(got, "agent.join_address_mismatch success") != tc.audited {
				t.Errorf("audit log:\n%s", got)
			}
		})
	}
}

func TestJoinFailsWhenTheMismatchCantBeAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.insertVM(t, "vm1", "bootstrapping")
	if _, err := e.st.DB().ExecContext(t.Context(), `UPDATE vms SET addresses = '{"public":["203.0.113.5"]}' WHERE id = 'vm1'`); err != nil {
		t.Fatal(err)
	}
	v, _ := e.vmToken(t, "vm1")
	if _, err := e.st.DB().ExecContext(t.Context(), `CREATE TRIGGER fault BEFORE INSERT ON audit_events
		WHEN NEW.action = 'agent.join_address_mismatch' BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Join(fromIP(t.Context(), "198.51.100.9"), v, newCSR(t)); err == nil {
		t.Fatal("joined without its audit entry")
	}
}
