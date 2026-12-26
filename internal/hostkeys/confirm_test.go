package hostkeys

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// TestAcceptNeedsWhatWasSeen: accepting a host's own key names every key it
// pins, and confirms each machine that has one, also one whose key only
// waits (PRD §7.11.7).
func TestAcceptNeedsWhatWasSeen(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x, victim := e.host("x", false, false), e.host("victim", false, false)
	own, k := ecKey(t), edKey(t)
	e.report(victim, k)
	e.report(x, own, k)
	e.is(x, pendingKey(own), pendingKey(k))
	e.is(victim, pendingKey(k))
	accept := func(c Confirm) error {
		_, err := e.svc.Accept(e.admin, pki.KindHost, "x", e.keyOf(x, own), c)
		return err
	}
	for name, fps := range map[string][]string{"none": nil, "one": {Fingerprint(own)},
		"another": {Fingerprint(own), Fingerprint(k), Fingerprint(edKey(t))}} {
		if err := accept(Confirm{Fingerprints: fps}); !errors.Is(err, ErrKeysChanged) {
			t.Errorf("Accept naming %s = %v", name, err)
		}
	}
	seen := e.seen(x, own)
	if len(seen.Fingerprints) != 2 || seen.Sharing == "" {
		t.Fatalf("seen = %+v", seen)
	}
	shared := func(err error, want ...string) {
		t.Helper()
		se, ok := errors.AsType[*SharedError](err)
		if !ok {
			t.Fatalf("Accept = %v", err)
		}
		if names, n := se.Names(); !slices.Equal(names, want) || n != len(want) {
			t.Errorf("shared with %v, %d", names, n)
		}
	}
	shared(accept(Confirm{Fingerprints: seen.Fingerprints}), "name-victim")
	// Another machine turned out to have it between the page and the click.
	third := e.host("third", false, false)
	e.report(third, k)
	shared(accept(seen), "name-third", "name-victim")
	e.is(x, pendingKey(own), pendingKey(k))
	// So did a key more in the agent's report.
	seen = e.seen(x, own)
	e.clock.Advance(ReportInterval)
	more := rsaKey(t)
	e.report(x, own, k, more)
	if err := accept(seen); !errors.Is(err, ErrKeysChanged) {
		t.Errorf("Accept after another report = %v", err)
	}
	if err := accept(e.seen(x, own)); err != nil {
		t.Fatal(err)
	}
	e.is(x, pinnedKey(own), pinnedKey(k), pinnedKey(more))
	e.is(victim, pendingKey(k))
	// The machines that had it are gone: what was confirmed no longer holds.
	seen = e.seen(victim, k)
	e.exec(`DELETE FROM hosts WHERE id IN ('x', 'third')`)
	_, err := e.svc.Accept(e.admin, pki.KindHost, "victim", e.keyOf(victim, k), seen)
	shared(err)
}

// TestAcceptVouchesForBoth: accepting a key another host has pinned on its
// agent's word keeps it there too, against any later report.
func TestAcceptVouchesForBoth(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := edKey(t)
	x, y := e.host("x", false, false), e.host("y", true, false)
	e.report(y, k)
	e.report(x, k)
	e.is(y, pinnedKey(k))
	if _, err := e.accept(x, k); err != nil {
		t.Fatal(err)
	}
	third := e.host("third", true, false)
	e.report(third, k)
	e.is(third, pendingKey(k))
	e.is(x, pinnedKey(k))
	e.is(y, pinnedKey(k))
}

// TestPastedSharedKey: pasting a key another machine has needs the same
// confirmation, and the audit entry can say with whom.
func TestPastedSharedKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := edKey(t)
	y, bare := e.host("y", true, false), e.host("bare", true, true)
	e.report(y, k)
	pin := func(k ssh.PublicKey, confirm string) (also []Known, err error) {
		err = e.st.Tx(e.ctx, func(tx *sql.Tx) error {
			_, also, err = e.svc.PinTx(e.ctx, tx, bare.ID, k, "admin-id", false, confirm)
			return err
		})
		return also, err
	}
	_, err := pin(k, "")
	se, ok := errors.AsType[*SharedError](err)
	if !ok {
		t.Fatalf("PinTx = %v", err)
	}
	if _, err := pin(edKey(t), se.Sharing); !errors.As(err, new(*SharedError)) {
		t.Errorf("a code for a key nobody has = %v", err)
	}
	e.is(bare)
	also, err := pin(k, se.Sharing)
	if err != nil || len(also) != 1 || also[0].ID != "y" {
		t.Fatalf("PinTx confirmed = %+v, %v", also, err)
	}
	e.is(bare, pinnedKey(k))
	e.is(y, pendingKey(k))
	d := map[string]any{}
	if SharedDetails(d, nil); len(d) != 0 {
		t.Errorf("details of a key nobody shares = %v", d)
	}
	if SharedDetails(d, also); d["shared_total"] != 1 || len(d["shared_with"].([]map[string]any)) != 1 {
		t.Errorf("details = %v", d)
	}
}

// TestDeregisteredHostPins: a host keeps its pinned key when another that
// reported it is deregistered, whoever does that, and also when the other
// was an admin's or reported it while it was live only.
func TestDeregisteredHostPins(t *testing.T) {
	t.Parallel()
	for name, accepted := range map[string]bool{"on its agent's word": false, "accepted": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			k := edKey(t)
			v, h := e.host("v", true, false), e.host("h", false, false)
			e.report(v, k)
			if accepted {
				if _, err := e.accept(v, k); err != nil {
					t.Fatal(err)
				}
			}
			e.report(h, k)
			e.is(h, pendingKey(k))
			e.exec(`UPDATE hosts SET deregistered_at = ? WHERE id = 'h'`, start)
			n := len(e.audited())
			for range 2 {
				e.clock.Advance(ReportInterval)
				e.report(v, k)
				e.is(v, pinnedKey(k))
			}
			if held, err := e.svc.Held(e.ctx, v, Fingerprint(k)); err != nil || held {
				t.Errorf("Held = %v, %v", held, err)
			}
			if got := e.audited(); len(got) != n {
				t.Errorf("audited %q", got[n:])
			}
			// Nor does its count against an admin's host change by who
			// enrolled it, once the key is pinned.
			e.exec(`UPDATE hosts SET enrolled_by_admin = 1 WHERE id = 'h'`)
			e.clock.Advance(ReportInterval)
			e.report(v, k)
			e.is(v, pinnedKey(k))
			// Another key with it changes nothing for the pinned one.
			more := ecKey(t)
			e.clock.Advance(ReportInterval)
			e.report(v, k, more)
			e.is(v, pinnedKey(k), pinnedKey(more))
		})
	}
}

// TestDeregisteredHostRank: a key first pinned is held for a deregistered
// host as for a live one.
func TestDeregisteredHostRank(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		old, again, accepted, pinned bool
	}{
		{old: false, again: false},
		{old: true, again: false},
		{old: true, again: true},
		{old: false, again: true, pinned: true},
		{old: false, again: true, accepted: true},
	} {
		e := newEnv(t)
		k := edKey(t)
		old := e.host("old", c.old, false)
		e.report(old, k)
		if c.accepted {
			if _, err := e.accept(old, k); err != nil {
				t.Fatal(err)
			}
		}
		e.exec(`UPDATE hosts SET deregistered_at = ? WHERE id = 'old'`, start)
		again := e.host("again", c.again, false)
		e.report(again, k)
		want := pendingKey(k)
		if c.pinned {
			want = pinnedKey(k)
		}
		e.is(again, want)
	}
}

// TestDeregisteredHostsKeys: a deregistered host's sshd may trust the CA
// still, so its key waits for an admin, also when it is the same machine.
func TestDeregisteredHostsKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := edKey(t)
	old := e.host("old", true, false)
	e.report(old, k)
	e.exec(`UPDATE hosts SET deregistered_at = ? WHERE id = 'old'`, start)
	again := e.host("again", true, false)
	e.report(again, k)
	e.is(again, pendingKey(k))
	// Nothing changes at the host that is gone.
	e.is(old, pinnedKey(k))
	ds, err := e.svc.Decisions(e.ctx, "again")
	if err != nil || len(ds) != 1 || len(ds[0].Known) != 1 || !ds[0].Known[0].Deregistered || ds[0].Known[0].ID != "old" {
		t.Fatalf("Decisions = %+v, %v", ds, err)
	}
	if _, err := e.accept(again, k); err != nil {
		t.Fatal(err)
	}
	e.is(again, pinnedKey(k))
	if got := strings.Join(e.audited(), "\n"); !strings.Contains(got, `"deregistered":true`) {
		t.Errorf("audited %s", got)
	}
}

// TestHeldConnections: connections made with a key go on after the key is
// replaced, though the machine presents it again, and close once another
// machine turns out to have it.
func TestHeldConnections(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h, k := e.host("h", false, false), edKey(t)
	held := func(want bool) {
		t.Helper()
		if got, err := e.svc.Held(e.ctx, h, Fingerprint(k)); err != nil || got != want {
			t.Errorf("Held = %v, %v; want %v", got, err, want)
		}
	}
	e.report(h, k)
	held(false)
	e.clock.Advance(ReportInterval)
	e.report(h, ecKey(t))
	held(false)
	_ = e.svc.Check(e.ctx, h, k)
	held(false)
	changes := make(chan pki.Identity, 4)
	e.svc.OnChange(func(id pki.Identity) { changes <- id })
	owner := e.host("owner", true, false)
	e.report(owner, k)
	told := []string{(<-changes).ID, (<-changes).ID}
	if slices.Sort(told); !slices.Equal(told, []string{"h", "owner"}) {
		t.Errorf("told of %v", told)
	}
	held(true)
	// An admin who accepts it after all clears that.
	if _, err := e.accept(h, k); err != nil {
		t.Fatal(err)
	}
	held(false)
}

// TestEnrolledAgainByAUser: a host keeps its keys when it is enrolled
// again, but they are judged by who did.
func TestEnrolledAgainByAUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := edKey(t)
	x, y := e.host("x", false, false), e.host("y", true, false)
	e.report(x, k)
	e.report(y, k)
	e.is(y, pinnedKey(k))
	e.is(x, pendingKey(k))
	e.clock.Advance(ReportInterval)
	e.report(y, k)
	e.is(y, pinnedKey(k))
	e.exec(`UPDATE hosts SET enrolled_by_admin = 0 WHERE id = 'y'`)
	e.report(y, k)
	e.is(y, pendingKey(k))
	// The other way around, a held host's report is heard once an admin
	// enrolls it.
	e.exec(`UPDATE hosts SET enrolled_by_admin = 1 WHERE id = 'x'`)
	e.clock.Advance(ReportInterval)
	e.report(x, k)
	e.is(x, pinnedKey(k))
}

// TestDismissedKeysAreKept: a key an admin dismissed isn't forgotten,
// however many keys are retired after it or whether the machine presents
// it again.
func TestDismissedKeysAreKept(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := edKey(t)
	x, y := e.host("x", false, false), e.host("y", true, false)
	e.report(y, k)
	e.report(x, k)
	dismiss := func() {
		t.Helper()
		if _, err := e.svc.Dismiss(e.admin, pki.KindHost, "x", e.keyOf(x, k)); err != nil {
			t.Fatal(err)
		}
	}
	dismiss()
	_ = e.svc.Check(e.ctx, x, k)
	dismiss()
	e.exec(`DELETE FROM hosts WHERE id = 'y'`)
	for range MaxRetired + 3 {
		e.clock.Advance(ReportInterval)
		e.report(x, edKey(t))
	}
	e.clock.Advance(ReportInterval)
	last := ecKey(t)
	e.report(x, k, last)
	e.is(x, pendingKey(last))
	w, _, err := e.svc.Attention(e.ctx)
	if err != nil || len(w) != 1 || !w[0].Dismissed {
		t.Errorf("Attention = %+v, %v", w, err)
	}
}

// TestAttentionOfManyHosts: hosts from one image have one entry each that
// names a few of the others, and a user with many can't push a changed key
// or another owner's host off the list.
func TestAttentionOfManyHosts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := edKey(t)
	const n = ListLimit + 20
	for i := range n {
		id := fmt.Sprintf("h%03d", i)
		e.host(id, false, false)
		e.exec(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint, source, state, seen_at, decided_by, decided_at)
			VALUES (?, 'host', ?, 'ssh-ed25519', ?, ?, 'agent', 'pending', ?, 'agent', ?)`, "k"+id, id, line(k), Fingerprint(k), start, start)
	}
	e.clock.Advance(ReportInterval)
	changed := e.host("changed", false, false)
	e.report(changed, edKey(t))
	_ = e.svc.Check(e.ctx, changed, edKey(t))
	other := e.host("other", true, true)
	e.exec(`INSERT INTO users (id, username, role, source, uid, gid, created_at) SELECT 'u9', 'wes', role, source, uid + 100, gid + 100, created_at FROM users WHERE id = 'u1'`)
	e.exec(`UPDATE hosts SET enrolled_by = 'u9' WHERE id = 'other'`)
	_ = e.svc.Check(e.ctx, other, ecKey(t))
	w, total, err := e.svc.Attention(e.ctx)
	if err != nil || total != n+2 || len(w) != ListLimit {
		t.Fatalf("Attention = %d of %d, %v", len(w), total, err)
	}
	if w[0].TargetID != "changed" || w[1].TargetID != "h000" || w[2].TargetID != "other" {
		t.Errorf("first are %s, %s, %s", w[0].TargetID, w[1].TargetID, w[2].TargetID)
	}
	d := w[1].Decisions[0]
	if len(d.Known) != MaxKnown || d.Totals[Fingerprint(k)] != n-1 || len(d.At(Fingerprint(k))) != MaxKnown || len(d.At("x")) != 0 {
		t.Errorf("decision = %d known of %v", len(d.Known), d.Totals)
	}
	// The code the page has is the one accepting takes, and the audit entry
	// names a part of them.
	if _, err := e.svc.Accept(e.admin, pki.KindHost, "h000", d.Key.ID,
		Confirm{Fingerprints: []string{Fingerprint(k)}, Sharing: d.Sharing}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(e.audited(), "\n"); strings.Count(got, `"name":"name-h`) != maxDetails || !strings.Contains(got, fmt.Sprintf(`"shared_total":%d`, n-1)) {
		t.Errorf("audited %s", got)
	}
}

// TestAcceptReportedTx: with the confirmation of a host, all its agent
// reported is accepted at once, and nothing when a part of it fails.
func TestAcceptReportedTx(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x, y := e.host("x", true, false), e.host("y", true, false)
	a, b := edKey(t), ecKey(t)
	accept := func(id pki.Identity, c Confirm) (some bool, err error) {
		err = e.st.Tx(e.admin, func(tx *sql.Tx) error {
			some, err = e.svc.AcceptReportedTx(e.admin, tx, id.ID, c)
			return err
		})
		return some, err
	}
	if some, err := accept(x, Confirm{}); some || err != nil {
		t.Errorf("without keys = %v, %v", some, err)
	}
	if _, err := accept(x, Confirm{Fingerprints: []string{Fingerprint(a)}}); !errors.Is(err, ErrKeysChanged) {
		t.Errorf("naming one without keys = %v", err)
	}
	e.report(x, a, b)
	seen := e.seen(x, a)
	e.exec(`CREATE TRIGGER boom BEFORE UPDATE ON host_keys BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	if _, err := accept(x, seen); err == nil {
		t.Error("a failed write was accepted")
	}
	e.exec(`DROP TRIGGER boom`)
	if some, err := accept(x, seen); !some || err != nil {
		t.Fatalf("= %v, %v", some, err)
	}
	if got := strings.Join(e.audited(), "\n"); !strings.Contains(got, auditAccept) {
		t.Errorf("audited %s", got)
	}
	// They are the admin's now, so another host's report waits alone.
	e.report(y, a)
	e.is(x, pinnedKey(a), pinnedKey(b))
	e.is(y, pendingKey(a))
	// Accepting takes a live host and the database.
	c := e.seen(y, a)
	e.exec(`UPDATE hosts SET deregistered_at = '2026-01-01T00:00:00Z' WHERE id = 'y'`)
	if _, err := accept(y, c); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deregistered host's = %v", err)
	}
	e.exec(`ALTER TABLE host_keys RENAME TO host_keys_gone`)
	if _, err := accept(x, Confirm{}); err == nil {
		t.Error("accepted without the table")
	}
	for name, err := range map[string]error{
		"List":      func() error { _, err := e.svc.List(e.ctx, pki.KindHost, "x"); return err }(),
		"Decisions": func() error { _, err := e.svc.Decisions(e.ctx, "x"); return err }(),
		"Attention": func() error { _, _, err := e.svc.Attention(e.ctx); return err }(),
		"OfHost":    func() error { _, err := e.svc.OfHost(e.ctx, "x"); return err }(),
		"Report":    e.svc.Report(e.ctx, x, []string{"ssh-ed25519 x"}),
	} {
		if err == nil {
			t.Errorf("%s succeeded without the table", name)
		}
	}
}
