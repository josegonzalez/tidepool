package recording

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
)

func TestRelatedAuditAndExport(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	rid := e.add("s1", start, "hello", Retention{})
	other := e.add("s2", start, "bye", Retention{})
	sess := e.session(rid)
	// An entry from before the session started isn't related.
	e.clock.Advance(time.Hour)
	if _, _, err := e.svc.PlaceHold(e.ctx, rid, "case", "A1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.PlaceHold(e.ctx, other, "case", "A1"); err != nil {
		t.Fatal(err)
	}
	actor := &audit.Actor{Kind: audit.KindUser, ID: "u1", Name: "vera"}
	e.svc.AuditExport(e.ctx, sess, actor, "abc", nil)
	e.svc.AuditExport(e.ctx, sess, actor, "", errors.New("broken"))
	if err := e.rec.Record(e.ctx, audit.Entry{Action: "session.watch", Actor: actor, Target: sessionTarget(sess),
		Details: map[string]any{"session": sess.ID}}); err != nil {
		t.Fatal(err)
	}
	e.rec.Flush()
	read := func(view AuditView, through int64) ([]string, int64) {
		t.Helper()
		var actions []string
		last, more, err := e.svc.RelatedAudit(e.ctx, sess, view, through, func(ev audit.Event) error {
			actions = append(actions, ev.Action+" "+ev.Outcome)
			return nil
		})
		if err != nil || more {
			t.Fatalf("RelatedAudit = %v, %v", more, err)
		}
		return actions, last
	}
	actions, last := read(AuditAdmin, 0)
	if strings.Join(actions, ",") != "recording.hold success,recording.export success,session.watch success,recording.export failure" {
		t.Errorf("related = %v", actions)
	}
	// Someone who doesn't see the whole audit gets only the session's
	// own entries: none of these.
	if actions, _ := read(AuditSession, 0); len(actions) != 0 {
		t.Errorf("related without the whole audit = %v", actions)
	}
	// Silent watches are for admins only.
	if actions, _ := read(AuditAll, 0); len(actions) != 3 || strings.Contains(strings.Join(actions, ","), "session.watch") {
		t.Errorf("related for who exports all = %v", actions)
	}
	// A second reading through the first's last entry sees the same.
	e.svc.AuditExport(e.ctx, sess, actor, "def", nil)
	e.rec.Flush()
	if actions, _ := read(AuditAdmin, last); len(actions) != 4 {
		t.Errorf("related through %d = %v", last, actions)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'recording.export' AND actor_id = 'u1'
		AND json_extract(details, '$.manifest_sha256') = 'abc'`); n != 1 {
		t.Errorf("%d successful export entries", n)
	}
	// A session without a recording is found by its id.
	sess.Recording = nil
	if _, _, err := e.svc.RelatedAudit(e.ctx, sess, AuditAdmin, 0, func(audit.Event) error { return nil }); err != nil {
		t.Error(err)
	}
}

func TestAuditExportFails(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	sess := e.session(e.add("s1", start, "hello", Retention{}))
	e.exec(`CREATE TRIGGER fail BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'broken'); END`)
	// The export already happened, so the failure is only logged.
	e.svc.AuditExport(e.ctx, sess, nil, "abc", nil)
}

func TestHoldReadFailures(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	rid := e.add("s1", start, "hello", Retention{})
	e.exec(`UPDATE recordings SET legal_hold = 1 WHERE id = ?`, rid)
	sess := e.session(rid)
	e.exec(`ALTER TABLE recordings RENAME COLUMN legal_hold_reason TO gone`)
	if _, _, err := e.svc.PlaceHold(e.ctx, rid, "x", "A1"); err == nil {
		t.Error("PlaceHold without its column succeeded")
	}
	if _, err := e.svc.HoldMatching(e.ctx, HoldRequest{Reason: "x", Expected: 1}); err == nil {
		t.Error("a release without its column succeeded")
	}
	if err := e.st.Tx(e.ctx, func(tx *sql.Tx) error {
		_, err := e.svc.releaseTx(e.ctx, tx, sess, "")
		return err
	}); err == nil {
		t.Error("releaseTx without its column succeeded")
	}
	e.exec(`ALTER TABLE recordings RENAME COLUMN state TO gone2`)
	if err := e.st.Tx(e.ctx, func(tx *sql.Tx) error { return e.svc.unholdable(e.ctx, tx, rid) }); err == nil ||
		errors.Is(err, ErrDeleting) {
		t.Errorf("unholdable without its column = %v", err)
	}
}
