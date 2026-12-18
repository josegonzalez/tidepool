package hostkeys

import (
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// count is the number of the machine's keys in the state.
func (e *env) count(state string) int {
	e.t.Helper()
	var n int
	if err := e.st.ReadDB().QueryRow(`SELECT count(*) FROM host_keys WHERE target_id = ? AND state = ?`, vmID, state).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) updates() int {
	e.t.Helper()
	n := 0
	for _, a := range e.audited() {
		if strings.HasPrefix(a, auditUpdate+" ") {
			n++
		}
	}
	return n
}

// TestReportChangesAtMostOnceAnInterval: an agent's report changes the
// pinned keys at most once each ReportInterval; a change sooner is
// ignored until a later report.
func TestReportChangesAtMostOnceAnInterval(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, b := line(edKey(t)), line(edKey(t))
	if err := e.svc.Report(e.ctx, vm, []string{a}); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(ReportInterval - 1)
	if err := e.svc.Report(e.ctx, vm, []string{b}); err != nil {
		t.Fatal(err)
	}
	if got := e.list(); len(got) != 1 || got[0].PublicKey != a || e.updates() != 1 {
		t.Fatalf("keys after a change too soon = %v, %d updates", states(got), e.updates())
	}
	e.clock.Advance(1)
	if err := e.svc.Report(e.ctx, vm, []string{b}); err != nil {
		t.Fatal(err)
	}
	if got := e.list(); len(got) != 1 || got[0].PublicKey != b || e.updates() != 2 {
		t.Errorf("keys after the interval = %v, %d updates", states(got), e.updates())
	}
}

// TestReportKeepsTheNewestRetired: an agent reporting new keys over and
// over leaves at most MaxRetired retired keys.
func TestReportKeepsTheNewestRetired(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var last []string
	for range MaxRetired/MaxReported + 3 {
		last = last[:0]
		for range MaxReported {
			last = append(last, line(edKey(t)))
		}
		if err := e.svc.Report(e.ctx, vm, last); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(ReportInterval)
	}
	if n := e.count(StateRetired); n != MaxRetired {
		t.Errorf("%d retired keys, want %d", n, MaxRetired)
	}
	if n := e.count(StatePinned); n != MaxReported {
		t.Errorf("%d pinned keys", n)
	}
	// Deciding on keys prunes too.
	for range MaxOpen {
		_ = e.svc.Check(e.ctx, vm, edKey(t))
	}
	ks, _ := e.svc.List(e.ctx, pki.KindVM, vmID)
	for _, k := range ks {
		if k.State == StateChanged {
			if _, err := e.svc.Dismiss(e.admin, pki.KindVM, vmID, k.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := e.count(StateRetired); n != MaxRetired {
		t.Errorf("%d retired keys after dismissing, want %d", n, MaxRetired)
	}
}

// TestReportResendIsARead: an unchanged report writes nothing.
func TestReportResendIsARead(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := line(edKey(t))
	if err := e.svc.Report(e.ctx, vm, []string{a}); err != nil {
		t.Fatal(err)
	}
	e.fault("w1", "BEFORE INSERT ON host_keys")
	e.fault("w2", "BEFORE UPDATE ON host_keys")
	e.fault("w3", "BEFORE INSERT ON audit_events")
	if err := e.svc.Report(e.ctx, vm, []string{a}); err != nil {
		t.Errorf("an unchanged report = %v", err)
	}
}

// TestReportForAnUnknownServer is ignored.
func TestReportForAnUnknownServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	other := pki.Identity{Kind: pki.KindVM, ID: "bbbbbbbbbbbbbbbbbbbbbbbbbb"}
	if err := e.svc.Report(e.ctx, other, []string{line(edKey(t))}); err != nil {
		t.Fatal(err)
	}
	if ks, _ := e.svc.List(e.ctx, pki.KindVM, other.ID); len(ks) != 0 {
		t.Errorf("keys of an unknown server = %v", states(ks))
	}
}

// TestLimitFaults: failures pruning retired keys and reading the last
// change fail the report or the decision.
func TestLimitFaults(t *testing.T) {
	t.Parallel()
	full := func(t *testing.T) *env {
		e := newEnv(t)
		for range MaxRetired + 1 {
			e.exec(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint, source, state, seen_at,
				decided_by, decided_at) VALUES (lower(hex(randomblob(8))), 'vm', ?, 'ssh-ed25519', 'x', lower(hex(randomblob(8))),
				'agent', 'retired', ?, 'agent', ?)`, vmID, start, start.Add(-ReportInterval))
		}
		e.fault("f", "BEFORE DELETE ON host_keys")
		return e
	}
	e := full(t)
	injected(t, "Report", e.svc.Report(e.ctx, vm, []string{line(edKey(t))}))
	e = full(t)
	_ = e.svc.Check(e.ctx, vm, edKey(t))
	_, err := e.svc.Dismiss(e.admin, pki.KindVM, vmID, e.list()[0].ID)
	injected(t, "Dismiss", err)

	// The last change can't be read.
	e = newEnv(t)
	if err := e.svc.Report(e.ctx, vm, []string{line(edKey(t))}); err != nil {
		t.Fatal(err)
	}
	e.exec(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint, source, state, seen_at,
		decided_by, decided_at) VALUES ('bad', 'vm', ?, 'ssh-ed25519', 'x', 'SHA256:bad', 'agent', 'retired', ?, 'agent', 'not a time')`,
		vmID, start)
	if err := e.svc.Report(e.ctx, vm, []string{line(edKey(t))}); err == nil {
		t.Error("Report succeeded without the last change")
	}
}

// TestReopenCountsAgainstTheWaiting: a retired key presented again
// waits only while the machine has room for another waiting key.
func TestReopenCountsAgainstTheWaiting(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if err := e.svc.Report(e.ctx, vm, []string{line(edKey(t))}); err != nil {
		t.Fatal(err)
	}
	dismissed := edKey(t)
	_ = e.svc.Check(e.ctx, vm, dismissed)
	ks := e.list()
	if _, err := e.svc.Dismiss(e.admin, pki.KindVM, vmID, ks[1].ID); err != nil {
		t.Fatal(err)
	}
	for range MaxOpen {
		_ = e.svc.Check(e.ctx, vm, edKey(t))
	}
	if err := e.svc.Check(e.ctx, vm, dismissed); err == nil {
		t.Fatal("the dismissed key passed")
	}
	if n := e.count(StateChanged); n != MaxOpen {
		t.Errorf("%d waiting keys, want %d", n, MaxOpen)
	}
	if n := e.count(StateRetired); n != 1 {
		t.Errorf("the dismissed key was reopened")
	}
}
