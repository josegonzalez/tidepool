package recording

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// adminUser adds the user who places holds.
func (e *archiveEnv) adminUser() {
	e.t.Helper()
	e.exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('A1', 'vera', 'admin', 'builtin', 0, 10001, 10001, ?)`, start)
}

func TestPlaceAndLiftHold(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	e.adminUser()
	rid := e.add("s1", start, "hello", Retention{})
	sess, changed, err := e.svc.PlaceHold(e.ctx, rid, "  case 42  ", "A1")
	if err != nil || !changed {
		t.Fatalf("PlaceHold = %v, %v", changed, err)
	}
	r := sess.Recording
	if !r.LegalHold || r.Hold.Reason != "case 42" || r.Hold.ByID != "A1" || r.Hold.ByName != "vera" || !r.Hold.At.Equal(start) {
		t.Fatalf("hold = %v %+v", r.LegalHold, r.Hold)
	}
	if sch := e.svc.Schedule(sess); !sch.DeleteAt.IsZero() || !sch.LocalDeleteAt.IsZero() {
		t.Errorf("a held recording is scheduled: %+v", sch)
	}
	// The same reason again changes nothing and isn't audited.
	e.clock.Advance(time.Hour)
	if _, changed, err := e.svc.PlaceHold(e.ctx, rid, "case 42", "A1"); err != nil || changed {
		t.Fatalf("PlaceHold again = %v, %v", changed, err)
	}
	// A new reason keeps who and when.
	sess, changed, err = e.svc.PlaceHold(e.ctx, rid, "case 43", "U9")
	if err != nil || !changed || sess.Recording.Hold.Reason != "case 43" || sess.Recording.Hold.ByID != "A1" ||
		!sess.Recording.Hold.At.Equal(start) {
		t.Fatalf("PlaceHold with a new reason = %v, %v, %+v", changed, err, sess.Recording.Hold)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'recording.hold' AND target_id = 'vm-1'
		AND json_extract(details, '$.recording_id') = ? AND json_extract(details, '$.session') = 's1'`, rid); n != 2 {
		t.Errorf("%d hold entries, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'recording.hold'
		AND json_extract(details, '$.previous_reason') = 'case 42'`); n != 1 {
		t.Errorf("%d entries with the previous reason, want 1", n)
	}
	sess, err = e.svc.LiftHold(e.ctx, rid, "settled")
	if err != nil || sess.Recording.LegalHold || sess.Recording.Hold != (Hold{}) {
		t.Fatalf("LiftHold = %+v, %v", sess.Recording, err)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'recording.release'
		AND json_extract(details, '$.reason') = 'settled' AND json_extract(details, '$.hold_reason') = 'case 43'`); n != 1 {
		t.Errorf("%d release entries, want 1", n)
	}
	if _, err := e.svc.LiftHold(e.ctx, rid, "again"); !errors.Is(err, ErrNotHeld) {
		t.Errorf("LiftHold of a recording not held = %v", err)
	}
	// A release needs a reason, as a hold does.
	if _, _, err := e.svc.PlaceHold(e.ctx, rid, "again", "A1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.LiftHold(e.ctx, rid, " "); !errors.Is(err, ErrHoldReason) {
		t.Errorf("LiftHold without a reason = %v", err)
	}
}

func TestHoldRefusals(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	rid := e.add("s1", start, "hello", Retention{})
	for _, reason := range []string{"", "   ", strings.Repeat("x", MaxHoldReason+1)} {
		if _, _, err := e.svc.PlaceHold(e.ctx, rid, reason, "A1"); !errors.Is(err, ErrHoldReason) {
			t.Errorf("PlaceHold(%q) = %v", reason[:min(len(reason), 10)], err)
		}
	}
	if _, _, err := e.svc.PlaceHold(e.ctx, rid, strings.Repeat("é", MaxHoldReason), "A1"); err != nil {
		t.Errorf("a reason of %d characters: %v", MaxHoldReason, err)
	}
	if _, err := e.svc.LiftHold(e.ctx, rid, strings.Repeat("x", MaxHoldReason+1)); !errors.Is(err, ErrHoldReason) {
		t.Errorf("LiftHold with a long reason = %v", err)
	}
	if _, _, err := e.svc.PlaceHold(e.ctx, "nope", "why", "A1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("PlaceHold of a missing recording = %v", err)
	}
	if _, err := e.svc.LiftHold(e.ctx, "nope", "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("LiftHold of a missing recording = %v", err)
	}
	// An archive delete that claimed the recording keeps going, so a
	// hold is refused.
	claimed := e.add("s2", start, "bye", Retention{})
	e.exec(`UPDATE recordings SET state = 'archived', deleting_at = ? WHERE id = ?`, start, claimed)
	if _, _, err := e.svc.PlaceHold(e.ctx, claimed, "why", "A1"); !errors.Is(err, ErrDeleting) {
		t.Errorf("PlaceHold of a claimed recording = %v", err)
	}
	gone := e.add("s3", start, "bye", Retention{})
	e.exec(`UPDATE recordings SET state = 'deleted', local_path = NULL, deleted_at = ? WHERE id = ?`, start, gone)
	if _, _, err := e.svc.PlaceHold(e.ctx, gone, "why", "A1"); !errors.Is(err, ErrDeleted) {
		t.Errorf("PlaceHold of a deleted recording = %v", err)
	}
	if n := e.count(`SELECT count(*) FROM recordings WHERE legal_hold = 1`); n != 1 {
		t.Errorf("%d recordings held, want 1", n)
	}
}

// TestHoldStopsDeletion holds a recording whose every deletion is due:
// the sweep deletes neither copy until the hold is lifted.
func TestHoldStopsDeletion(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	rid := e.add("s1", start, "hello", Retention{})
	if _, _, err := e.svc.PlaceHold(e.ctx, rid, "case 42", "A1"); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(400 * day)
	e.sweep()
	for range 3 {
		_ = e.run(KindArchive)
	}
	e.sweep()
	e.sweep()
	if len(e.pending(KindArchiveDelete)) != 0 {
		t.Fatal("an archive delete was queued for a held recording")
	}
	r := e.get(rid)
	if r.State != StateArchived || !r.OnDisk() {
		t.Fatalf("held recording = %s, on disk %v", r.State, r.OnDisk())
	}
	if _, err := e.svc.LiftHold(e.ctx, rid, "x"); err != nil {
		t.Fatal(err)
	}
	e.sweep()
	if r := e.get(rid); r.OnDisk() {
		t.Error("the local copy was kept after the hold was lifted")
	}
	if len(e.pending(KindArchiveDelete)) != 1 {
		t.Error("no archive delete was queued after the hold was lifted")
	}
}

func TestHoldMatching(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	a := e.add("s1", start, "one", Retention{})
	b := e.add("s2", start.Add(time.Hour), "two", Retention{})
	c := e.add("s3", start.Add(2*time.Hour), "three", Retention{})
	e.exec(`UPDATE recordings SET state = 'archived', deleting_at = ? WHERE id = ?`, start, c)
	// A session without a recording is never counted.
	e.exec(`INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, kind, path, pty, started_at)
		VALUES ('s4', 99, 'vm', 'vm-1', 'brave-otter', 'u1', 'ssh', 'gateway', 1, ?)`, start)
	f := Filter{TargetKind: "vm", TargetID: "vm-1"}
	res, err := e.svc.HoldMatching(e.ctx, HoldRequest{Filter: f, Hold: true, Reason: "case", DryRun: true})
	if err != nil || res != (HoldResult{Matched: 2}) {
		t.Fatalf("dry run = %+v, %v", res, err)
	}
	if n := e.count(`SELECT count(*) FROM recordings WHERE legal_hold = 1`); n != 0 {
		t.Fatalf("a dry run held %d recordings", n)
	}
	var mismatch *CountMismatchError
	if _, err := e.svc.HoldMatching(e.ctx, HoldRequest{Filter: f, Hold: true, Reason: "case", Expected: 3}); !errors.As(err, &mismatch) ||
		mismatch.Matched != 2 || !strings.Contains(err.Error(), "2 recordings match now, not the 3") {
		t.Fatalf("a mismatched count = %v", err)
	}
	if _, err := e.svc.HoldMatching(e.ctx, HoldRequest{Filter: f, Hold: true, Expected: 2}); !errors.Is(err, ErrHoldReason) {
		t.Fatalf("a hold without a reason = %v", err)
	}
	if _, _, err := e.svc.PlaceHold(e.ctx, a, "earlier", "A1"); err != nil {
		t.Fatal(err)
	}
	res, err = e.svc.HoldMatching(e.ctx, HoldRequest{Filter: f, Hold: true, Reason: "case", ByID: "A1", Expected: 1})
	if err != nil || res != (HoldResult{Matched: 1, Changed: 1}) {
		t.Fatalf("hold = %+v, %v", res, err)
	}
	if r := e.get(a); r.Hold.Reason != "earlier" {
		t.Errorf("a recording already held got reason %q", r.Hold.Reason)
	}
	if r := e.get(b); !r.LegalHold || r.Hold.Reason != "case" {
		t.Errorf("b = %+v", r)
	}
	// Release by search, with a narrower filter.
	f.Where, f.Args = "s.id = ?", []any{"s2"}
	res, err = e.svc.HoldMatching(e.ctx, HoldRequest{Filter: f, Reason: "done", Expected: 1})
	if err != nil || res != (HoldResult{Matched: 1, Changed: 1}) {
		t.Fatalf("release = %+v, %v", res, err)
	}
	if e.get(b).LegalHold || !e.get(a).LegalHold {
		t.Error("the release changed the wrong recordings")
	}
}

func TestHoldMatchingLimit(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	e.add("s1", start, "one", Retention{})
	const series = `WITH RECURSIVE n(value) AS (SELECT 1 UNION ALL SELECT value + 1 FROM n WHERE value < ?) `
	e.exec(series+`INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, kind, path, pty, started_at)
		SELECT 'b' || value, 100 + value, 'vm', 'vm-1', 'brave-otter', 'u1', 'ssh', 'gateway', 1, ? FROM n`,
		MaxHoldBatch, start)
	e.exec(series+`INSERT INTO recordings (id, session_id, policy, state) SELECT 'rb' || value, 'b' || value, 'output', 'local'
		FROM n`, MaxHoldBatch)
	for _, dry := range []bool{true, false} {
		if _, err := e.svc.HoldMatching(e.ctx, HoldRequest{Hold: true, Reason: "all", DryRun: dry}); !errors.Is(err, ErrTooMany) {
			t.Errorf("dry run %v past the limit = %v", dry, err)
		}
	}
}

func TestHoldMatchingFailures(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	e.add("s1", start, "one", Retention{})
	e.exec(`CREATE TRIGGER fail BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'broken'); END`)
	for _, hold := range []bool{true, false} {
		if !hold {
			e.exec(`UPDATE recordings SET legal_hold = 1`)
		}
		res, err := e.svc.HoldMatching(e.ctx, HoldRequest{Hold: hold, Reason: "x", Expected: 1})
		if err == nil || res.Changed != 0 {
			t.Errorf("hold %v with a failing audit = %+v, %v", hold, res, err)
		}
	}
	if _, _, err := e.svc.PlaceHold(e.ctx, "r-s1", "y", "A1"); err == nil {
		t.Error("PlaceHold with a failing audit succeeded")
	}
	if _, err := e.svc.LiftHold(e.ctx, "r-s1", "x"); err == nil {
		t.Error("LiftHold with a failing audit succeeded")
	}
	if _, err := e.svc.HoldMatching(e.ctx, HoldRequest{Hold: true, Reason: "x", Filter: Filter{Where: "nope("}}); err == nil {
		t.Error("a broken condition succeeded")
	}
}
