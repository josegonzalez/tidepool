package hostkeys

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/pki"
)

func hostID(id string) pki.Identity { return pki.Identity{Kind: pki.KindHost, ID: id} }

// host adds a registered host that an admin or vera enrolled, with an
// agent or without.
func (e *env) host(id string, admin, agentless bool) pki.Identity {
	e.t.Helper()
	mode := "agent"
	if agentless {
		mode = "agentless"
	}
	e.exec(`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at, named_by_admin, enrolled_by_admin)
		VALUES (?, 'name-' || ?, 'p', ?, 'active', 'u1', ?, ?, ?, ?)`, id, id, mode, start, start, admin, admin)
	return hostID(id)
}

func (e *env) report(id pki.Identity, ks ...ssh.PublicKey) {
	e.t.Helper()
	lines := make([]string, len(ks))
	for i, k := range ks {
		lines[i] = line(k)
	}
	if err := e.svc.Report(e.ctx, id, lines); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) pin(id pki.Identity, k ssh.PublicKey, replace bool) error {
	return e.st.Tx(e.ctx, func(tx *sql.Tx) error {
		_, _, err := e.svc.PinTx(e.ctx, tx, id.ID, k, "admin-id", replace, "")
		if se, ok := errors.AsType[*SharedError](err); ok {
			_, _, err = e.svc.PinTx(e.ctx, tx, id.ID, k, "admin-id", replace, se.Sharing)
		}
		return err
	})
}

// seen is what an admin sees before they accept a host's key.
func (e *env) seen(id pki.Identity, k ssh.PublicKey) Confirm {
	e.t.Helper()
	ds, err := e.svc.Decisions(e.ctx, id.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, d := range ds {
		if fps := fingerprints(d.Keys); slices.Contains(fps, Fingerprint(k)) {
			return Confirm{Fingerprints: fps, Sharing: d.Sharing}
		}
	}
	return Confirm{Fingerprints: []string{Fingerprint(k)}}
}

// accept accepts a host's key as an admin who confirms all they see.
func (e *env) accept(id pki.Identity, k ssh.PublicKey) (Key, error) {
	e.t.Helper()
	return e.svc.Accept(e.admin, pki.KindHost, id.ID, e.keyOf(id, k), e.seen(id, k))
}

// is checks the states of a machine's keys that aren't retired.
func (e *env) is(id pki.Identity, want ...string) {
	e.t.Helper()
	ks, err := e.svc.List(e.ctx, id.Kind, id.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	got := states(ks)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		e.t.Errorf("%s: keys = %v, want %v", id, got, want)
	}
}

func (e *env) keyOf(id pki.Identity, k ssh.PublicKey) string {
	e.t.Helper()
	var out string
	if err := e.st.DB().QueryRow(`SELECT id FROM host_keys WHERE target_id = ? AND fingerprint = ?`, id.ID, Fingerprint(k)).Scan(&out); err != nil {
		e.t.Fatal(err)
	}
	return out
}

func pinnedKey(k ssh.PublicKey) string  { return "pinned:" + Fingerprint(k) }
func pendingKey(k ssh.PublicKey) string { return "pending:" + Fingerprint(k) }
func changedKey(k ssh.PublicKey) string { return "changed:" + Fingerprint(k) }

// TestCopiedHostKey: which of two machines that have one key keeps it
// (PRD §7.11.7). y has it first, and x's agent reports it too.
func TestCopiedHostKey(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		xAdmin, yAdmin bool
		// y is how y came by the key: agent, accepted, pasted, or
		// presented to the gateway and waiting.
		y            string
		xHas, yKeeps bool
	}{
		"both users'":                    {false, false, "agent", false, false},
		"both admins'":                   {true, true, "agent", false, false},
		"an admin's host over a user's":  {true, false, "agent", true, false},
		"a user's host after an admin's": {false, true, "agent", false, true},
		"accepted, against an admin's":   {true, false, "accepted", false, true},
		"accepted, against a user's":     {false, true, "accepted", false, true},
		"pasted, against an admin's":     {true, true, "pasted", false, true},
		"presented and waiting":          {true, true, "presented", false, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			k, own := edKey(t), ecKey(t)
			y := e.host("y", c.yAdmin, c.y == "pasted" || c.y == "presented")
			switch c.y {
			case "agent":
				e.report(y, k)
			case "accepted":
				_ = e.svc.Check(e.ctx, y, k)
				if _, err := e.accept(y, k); err != nil {
					t.Fatal(err)
				}
			case "pasted":
				if err := e.pin(y, k, false); err != nil {
					t.Fatal(err)
				}
			case "presented":
				_ = e.svc.Check(e.ctx, y, k)
			}
			changes := make(chan pki.Identity, 4)
			e.svc.OnChange(func(id pki.Identity) { changes <- id })
			x := e.host("x", c.xAdmin, false)
			// One known key holds back all of what x reports.
			e.report(x, own, k)
			if c.xHas {
				e.is(x, pinnedKey(k), pinnedKey(own))
			} else {
				e.is(x, pendingKey(k), pendingKey(own))
			}
			if c.yKeeps {
				e.is(y, pinnedKey(k))
			} else {
				e.is(y, pendingKey(k))
			}
			told := map[string]bool{(<-changes).ID: true}
			lost := c.y == "agent" && !c.yKeeps
			// So is y when a key waits there that x turns out to have.
			yTold := lost || c.y == "presented"
			if yTold {
				told[(<-changes).ID] = true
			}
			if !told["x"] || told["y"] != yTold {
				t.Errorf("told of %v", told)
			}
			// Connections that took the key close only where it is held.
			for id, want := range map[pki.Identity]bool{x: !c.xHas, y: !c.yKeeps} {
				if held, err := e.svc.Held(e.ctx, id, Fingerprint(k)); err != nil || held != want {
					t.Errorf("Held(%s) = %v, %v", id, held, err)
				}
			}
			// The same reports again change nothing.
			n := len(e.audited())
			e.clock.Advance(ReportInterval)
			e.report(x, own, k)
			if lost {
				e.report(y, k)
			}
			if got := e.audited(); len(got) != n {
				t.Errorf("the reports again were audited: %q", got[n:])
			}
			held := strings.Count(strings.Join(e.audited(), "\n"), "host_key.held failure")
			want := 0
			if !c.xHas {
				want++
			}
			if lost {
				want++
			}
			if held != want {
				t.Errorf("%d held entries, want %d: %q", held, want, e.audited())
			}
			waiting, _, err := e.svc.Attention(e.ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range waiting {
				other := "name-x"
				if w.TargetID == "x" {
					other = "name-y"
				}
				if len(w.Decisions) != 1 || len(w.Decisions[0].Known) != 1 || w.Decisions[0].Known[0].Name != other ||
					w.Decisions[0].Known[0].By != "vera" || w.Name == other || w.Owner != "vera" {
					t.Errorf("waiting = %+v", w)
				}
			}
		})
	}
}

// TestServersAndHostKeys: a server's key holds back a host another user
// enrolled, but not an admin's, and a server's report never costs a host
// its keys.
func TestServersAndHostKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := edKey(t)
	e.report(vm, k)
	user, admin := e.host("user", false, false), e.host("admin", true, false)
	e.report(user, k)
	e.is(user, pendingKey(k))
	e.report(vm, ecKey(t))
	e.clock.Advance(ReportInterval)
	e.report(vm, k)
	e.exec(`DELETE FROM hosts WHERE id = 'user'`)
	e.report(admin, k)
	e.is(admin, pinnedKey(k))
	e.is(vm, pinnedKey(k))
	// A key the server retired is known still.
	e.clock.Advance(ReportInterval)
	e.report(vm, rsaKey(t))
	e.exec(`DELETE FROM hosts`)
	again := e.host("again", false, false)
	e.report(again, k)
	e.is(again, pendingKey(k))
	// One of a terminated server isn't.
	e.server(vmID, "brave-otter", true)
	e.clock.Advance(ReportInterval)
	e.report(again, k)
	e.is(again, pinnedKey(k))
}

// TestHostKeyRotation: a host's agent replaces the keys it reported, not
// those an admin accepted that it reports still.
func TestHostKeyRotation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := e.host("h", false, false)
	one, two, three := edKey(t), ecKey(t), edKey(t)
	e.report(h, one)
	e.is(h, pinnedKey(one))
	// Too soon after the last change.
	e.report(h, two)
	e.is(h, pinnedKey(one))
	e.clock.Advance(ReportInterval)
	_ = e.svc.Check(e.ctx, h, three)
	e.is(h, pinnedKey(one), changedKey(three))
	e.report(h, two)
	e.is(h, pinnedKey(two), changedKey(three))
	// The old key isn't held, so connections made with it go on.
	if held, err := e.svc.Held(e.ctx, h, Fingerprint(one)); err != nil || held {
		t.Errorf("Held(replaced) = %v, %v", held, err)
	}
	if _, err := e.accept(h, three); err != nil {
		t.Fatal(err)
	}
	e.is(h, pinnedKey(three))
	e.clock.Advance(ReportInterval)
	e.report(h, three, two)
	e.is(h, pinnedKey(three), pinnedKey(two))
	ks, _ := e.svc.List(e.ctx, pki.KindHost, "h")
	for _, k := range ks {
		if (k.Fingerprint == Fingerprint(three)) != (k.DecidedBy == "admin-id") {
			t.Errorf("%s decided by %q", k.Fingerprint, k.DecidedBy)
		}
	}
	// A host without an agent, or gone, pins nothing by report.
	e.report(e.host("bare", true, true), one)
	e.is(hostID("bare"))
	e.report(hostID("nobody"), one)
	e.is(hostID("nobody"))
}

// TestAcceptHeldKeys: an admin accepts all a host's agent reported at
// once, and a key another host has pinned only on purpose.
func TestAcceptHeldKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x, y := e.host("x", true, false), e.host("y", true, false)
	k, own := edKey(t), ecKey(t)
	e.report(y, k)
	e.report(x, k, own)
	if _, err := e.accept(x, own); err != nil {
		t.Fatal(err)
	}
	e.is(x, pinnedKey(k), pinnedKey(own))
	_, err := e.svc.Accept(e.admin, pki.KindHost, "y", e.keyOf(y, k), Confirm{Fingerprints: []string{Fingerprint(k)}})
	se, ok := errors.AsType[*SharedError](err)
	if !ok || !strings.Contains(se.Error(), "1 other machines have the key: name-x") {
		t.Fatalf("Accept(shared) = %v", err)
	}
	waiting, _, _ := e.svc.Attention(e.ctx)
	if len(waiting) != 1 || waiting[0].Decisions[0].Sharing != se.Sharing || !waiting[0].ByAdmin || waiting[0].Agentless {
		t.Errorf("waiting = %+v", waiting)
	}
	if _, err := e.accept(y, k); err != nil {
		t.Fatal(err)
	}
	// Both keep it, whatever is reported after.
	e.clock.Advance(ReportInterval)
	e.report(y, k)
	e.report(x, k, own)
	third := e.host("third", true, false)
	e.report(third, k)
	e.is(x, pinnedKey(k), pinnedKey(own))
	e.is(y, pinnedKey(k))
	e.is(third, pendingKey(k))
	if got := strings.Join(e.audited(), "\n"); !strings.Contains(got, `"shared_with":[{`) || !strings.Contains(got, `"accepted":["SHA256:`) {
		t.Errorf("audited %s", got)
	}
}

// TestConfirmHostKeys: an admin can accept what a host's agent reported
// before anyone else reports it, and it then stays with the host.
func TestConfirmHostKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x, y := e.host("x", true, false), e.host("y", true, false)
	k, own := edKey(t), ecKey(t)
	e.report(y, k, own)
	if _, err := e.svc.Dismiss(e.admin, pki.KindHost, "y", e.keyOf(y, k)); !errors.Is(err, ErrState) {
		t.Errorf("Dismiss(pinned) = %v", err)
	}
	got, err := e.accept(y, k)
	if err != nil || got.DecidedBy != "admin-id" || got.State != StatePinned {
		t.Fatalf("Accept(pinned) = %+v, %v", got, err)
	}
	if _, err := e.accept(y, own); !errors.Is(err, ErrState) {
		t.Errorf("Accept(accepted) = %v", err)
	}
	e.report(x, own)
	e.is(y, pinnedKey(k), pinnedKey(own))
	e.is(x, pendingKey(own))
	// A server's keys are its agent's to report.
	e.report(vm, rsaKey(t))
	if _, err := e.svc.Accept(e.admin, pki.KindVM, vmID, e.list()[0].ID, Confirm{}); !errors.Is(err, ErrState) {
		t.Errorf("Accept(a server's pinned key) = %v", err)
	}
}

// TestDismissHeldKeys: a host's keys an admin dismissed aren't pinned by
// its reports, until the admin accepts it after all.
func TestDismissHeldKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x, y := e.host("x", false, false), e.host("y", true, false)
	k, own := edKey(t), ecKey(t)
	e.report(y, k)
	e.report(x, k, own)
	// Not when the admin saw only one of them.
	if _, err := e.svc.DismissShown(e.admin, pki.KindHost, "x", e.keyOf(x, k), []string{Fingerprint(k)}); !errors.Is(err, ErrKeysChanged) {
		t.Errorf("DismissShown(one of two) = %v", err)
	}
	if _, err := e.svc.DismissShown(e.admin, pki.KindHost, "x", e.keyOf(x, k), nil); !errors.Is(err, ErrKeysChanged) {
		t.Errorf("DismissShown(none) = %v", err)
	}
	if _, err := e.svc.DismissShown(e.admin, pki.KindHost, "x", e.keyOf(x, k), []string{Fingerprint(own), Fingerprint(k)}); err != nil {
		t.Fatal(err)
	}
	e.is(x)
	e.clock.Advance(ReportInterval)
	e.report(x, k, own)
	e.is(x)
	// The dismissed key stays out though the machine it is known for is
	// gone, and holds back a new one reported with it.
	e.exec(`DELETE FROM hosts WHERE id = 'y'`)
	more := rsaKey(t)
	e.report(x, k, own, more)
	e.is(x, pendingKey(more))
	e.clock.Advance(ReportInterval)
	// Without the dismissed keys the host's new one is pinned.
	e.report(x, more)
	e.is(x, pinnedKey(more))
	// A dismissed key the host presents waits, and accepting it clears
	// what was dismissed.
	_ = e.svc.Check(e.ctx, x, k)
	if _, err := e.accept(x, k); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(ReportInterval)
	e.report(x, k, own)
	e.is(x, pinnedKey(k))
	_ = e.svc.Check(e.ctx, x, own)
	e.is(x, pinnedKey(k), changedKey(own))
	if _, err := e.accept(x, own); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(ReportInterval)
	e.report(x, k, own)
	e.is(x, pinnedKey(k), pinnedKey(own))
	if got := strings.Join(e.audited(), "\n"); !strings.Contains(got, `"dismissed":["SHA256:`) {
		t.Errorf("audited %s", got)
	}
}

// TestHeldKeysChange: a host whose keys are held and reports others then
// has only those waiting.
func TestHeldKeysChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x, y := e.host("x", false, false), e.host("y", true, false)
	k, own, other := edKey(t), ecKey(t), rsaKey(t)
	e.report(y, k)
	e.report(x, own)
	e.is(x, pinnedKey(own))
	e.clock.Advance(ReportInterval)
	e.report(x, own, k)
	e.is(x, pendingKey(own), pendingKey(k))
	e.clock.Advance(ReportInterval)
	e.report(x, k, other)
	e.is(x, pendingKey(k), pendingKey(other))
	e.clock.Advance(ReportInterval)
	e.report(x, k)
	e.is(x, pendingKey(k))
	// Its own again: nothing holds it back.
	e.clock.Advance(ReportInterval)
	e.report(x, own)
	e.is(x, pinnedKey(own))
}

// TestLateKnownKey: a key Tidepool learns of later is compared with what
// other hosts reported before.
func TestLateKnownKey(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"presented", "pasted"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			x, y := e.host("x", true, false), e.host("y", true, true)
			k, own := edKey(t), ecKey(t)
			e.report(x, k, own)
			e.is(x, pinnedKey(k), pinnedKey(own))
			if how == "presented" {
				_ = e.svc.Check(e.ctx, y, k)
				e.is(y, pendingKey(k))
			} else {
				if err := e.pin(y, k, false); err != nil {
					t.Fatal(err)
				}
				e.is(y, pinnedKey(k))
			}
			e.is(x, pendingKey(k), pendingKey(own))
		})
	}
}

func TestPinTx(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := e.host("h", true, true)
	one, two, three := edKey(t), ecKey(t), rsaKey(t)
	for _, k := range []ssh.PublicKey{one, one, two} {
		if err := e.pin(h, k, false); err != nil {
			t.Fatal(err)
		}
	}
	e.is(h, pinnedKey(one), pinnedKey(two))
	_ = e.svc.Check(e.ctx, h, three)
	if err := e.pin(h, three, true); err != nil {
		t.Fatal(err)
	}
	e.is(h, pinnedKey(three))
	ks, _ := e.svc.List(e.ctx, pki.KindHost, "h")
	if ks[0].Source != SourcePasted || ks[0].DecidedBy != "admin-id" {
		t.Errorf("key = %+v", ks[0])
	}
}

// TestHostKeyFaults: a failure anywhere leaves the hosts' keys as they
// were.
func TestHostKeyFaults(t *testing.T) {
	t.Parallel()
	dismissFlag := "BEFORE UPDATE ON host_keys WHEN NEW.dismissed = 1"
	for name, c := range map[string]struct {
		fault, do string
	}{
		"contest":        {"BEFORE UPDATE ON host_keys WHEN NEW.target_id = 'y' AND NEW.state = 'pending'", "report"},
		"contest audit":  {"BEFORE INSERT ON audit_events WHEN NEW.target_id = 'y'", "report"},
		"held insert":    {"BEFORE INSERT ON host_keys WHEN NEW.target_id = 'x'", "report"},
		"held audit":     {"BEFORE INSERT ON audit_events WHEN NEW.target_id = 'x'", "report"},
		"pin":            {"BEFORE INSERT ON host_keys WHEN NEW.target_id = 'bare'", "pin"},
		"pin contest":    {"BEFORE UPDATE ON host_keys WHEN NEW.target_id = 'y' AND NEW.state = 'pending'", "pin"},
		"pin replace":    {"BEFORE UPDATE ON host_keys WHEN NEW.target_id = 'bare' AND NEW.state = 'retired'", "pin"},
		"pin relabel":    {"BEFORE UPDATE ON host_keys WHEN NEW.target_id = 'bare' AND NEW.state = 'changed'", "pin"},
		"check contest":  {"BEFORE UPDATE ON host_keys WHEN NEW.target_id = 'y' AND NEW.state = 'pending'", "check"},
		"dismiss flag":   {dismissFlag, "dismiss"},
		"dismiss retire": {"BEFORE UPDATE ON host_keys WHEN NEW.state = 'retired'", "dismiss"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			x, y, bare := e.host("x", true, false), e.host("y", true, false), e.host("bare", true, true)
			k := edKey(t)
			e.report(y, k)
			if err := e.pin(bare, ecKey(t), false); err != nil {
				t.Fatal(err)
			}
			_ = e.svc.Check(e.ctx, bare, rsaKey(t))
			if c.do == "dismiss" {
				e.report(x, k)
			}
			e.fault("f", c.fault)
			var err error
			switch c.do {
			case "report":
				err = e.svc.Report(e.ctx, x, []string{line(k)})
			case "pin":
				err = e.pin(bare, k, true)
			case "check":
				err = e.svc.Check(e.ctx, bare, k)
			case "dismiss":
				_, err = e.svc.Dismiss(e.admin, pki.KindHost, "x", e.keyOf(x, k))
			}
			injected(t, name, err)
			if c.do != "dismiss" {
				e.is(y, pinnedKey(k))
				e.is(x)
			}
		})
	}
	// The other machines, or this one, can't be read.
	e := newEnv(t)
	x, bare := e.host("x", true, false), e.host("bare", true, true)
	k := edKey(t)
	_ = e.svc.Check(e.ctx, bare, k)
	e.report(x, ecKey(t))
	barePending, seen := e.keyOf(bare, k), Confirm{Fingerprints: []string{Fingerprint(k)}}
	e.exec(`ALTER TABLE vms RENAME TO vms_gone`)
	e.clock.Advance(ReportInterval)
	if err := e.svc.Report(e.ctx, x, []string{line(edKey(t))}); err == nil {
		t.Error("Report succeeded without the servers")
	}
	if err := e.pin(bare, edKey(t), false); err == nil {
		t.Error("PinTx succeeded without the servers")
	}
	if err := e.svc.Check(e.ctx, bare, edKey(t)); err == nil || errors.As(err, new(*Mismatch)) {
		t.Errorf("Check without the servers = %v", err)
	}
	if _, err := e.svc.Accept(e.admin, pki.KindHost, "bare", barePending, seen); err == nil {
		t.Error("Accept succeeded without the servers")
	}
	e.exec(`ALTER TABLE hosts RENAME TO hosts_gone`)
	if err := e.pin(bare, edKey(t), false); err == nil {
		t.Error("PinTx succeeded without the hosts")
	}
	if err := e.svc.Check(e.ctx, bare, edKey(t)); err == nil || errors.As(err, new(*Mismatch)) {
		t.Errorf("Check without the hosts = %v", err)
	}
	if _, err := e.svc.Accept(e.admin, pki.KindHost, "bare", barePending, seen); err == nil {
		t.Error("Accept succeeded without the hosts")
	}
	_ = e.st.Close()
	if _, err := e.svc.Held(e.ctx, x, "x"); err == nil {
		t.Error("Held succeeded on a closed store")
	}
}

// TestOfHost checks one host's keys and every decision an admin can make
// about them, also when none waits.
func TestOfHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := e.host("h", false, false)
	a, b := edKey(t), edKey(t)
	w, err := e.svc.OfHost(e.ctx, "h")
	if err != nil || w.Name != "name-h" || w.Owner != "vera" || w.Agentless || w.ByAdmin || len(w.Pinned)+len(w.Decisions) != 0 {
		t.Fatalf("without keys = %+v, %v", w, err)
	}
	// Pinned on the agent's word, an admin can still accept it.
	e.report(h, a)
	w, err = e.svc.OfHost(e.ctx, "h")
	if err != nil || len(w.Pinned) != 1 || len(w.Decisions) != 1 || w.Decisions[0].Waits() {
		t.Fatalf("a reported key = %+v, %v", w, err)
	}
	// Another key it presents waits.
	_ = e.svc.Check(e.ctx, h, b)
	w, err = e.svc.OfHost(e.ctx, "h")
	if err != nil || len(w.Decisions) != 2 || w.Decisions[0].Waits() || !w.Decisions[1].Waits() {
		t.Fatalf("a presented key = %+v, %v", w, err)
	}
	e.exec(`UPDATE hosts SET deregistered_at = '2026-01-01T00:00:00Z'`)
	for _, id := range []string{"h", "none"} {
		if _, err := e.svc.OfHost(e.ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("OfHost(%s) = %v", id, err)
		}
	}
	e.exec(`ALTER TABLE hosts RENAME TO hosts_gone`)
	if _, err := e.svc.OfHost(e.ctx, "h"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("OfHost without the table = %v", err)
	}
}
