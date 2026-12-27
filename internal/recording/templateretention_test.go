package recording

import (
	"bytes"
	"database/sql"
	"io"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// storedRetention reads the retention stored with the session's
// recording, in seconds, 0 for null.
func storedRetention(t *testing.T, e *env, sessionID string) [3]int64 {
	t.Helper()
	var a, l, r sql.NullInt64
	if err := e.st.ReadDB().QueryRow(`SELECT archive_after, local_retention, archive_retention FROM recordings
		WHERE session_id = ?`, sessionID).Scan(&a, &l, &r); err != nil {
		t.Fatal(err)
	}
	return [3]int64{a.Int64, l.Int64, r.Int64}
}

// A session's recording stores its template's retention, with the
// global values for those it doesn't set (§7.16).
func TestRecordingStoresTemplateRetention(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	id := e.server(ana, "dev", PolicyOutput)
	e.lookupFn = func(gateway.Target) (TargetInfo, error) {
		return TargetInfo{OwnerID: ana.ID, Policy: PolicyOutput, Retention: Retention{Local: 90 * 24 * time.Hour,
			Archive: 2 * 365 * 24 * time.Hour}}, nil
	}
	c := e.dial(ana, "dev")
	s, in, _ := shell(t, c, 80, 24)
	_, _ = io.WriteString(in, "exit")
	if err := s.Wait(); err != nil {
		t.Fatalf("Wait = %v", err)
	}
	sess := e.session(e.waitEnded(1)[0])
	if sess.TargetID != id || sess.Recording == nil {
		t.Fatalf("session = %+v", sess)
	}
	if got := storedRetention(t, e, sess.ID); got != [3]int64{7 * 86400, 90 * 86400, 2 * 365 * 86400} {
		t.Errorf("stored = %v", got)
	}
	want := Retention{ArchiveAfter: 7 * 24 * time.Hour, Local: 90 * 24 * time.Hour, Archive: 2 * 365 * 24 * time.Hour}
	if sess.Recording.Retention != want {
		t.Errorf("read back = %+v", sess.Recording.Retention)
	}
}

// A direct session's recording stores its template's retention too.
func TestDirectRecordingStoresTemplateRetention(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("ada")
	vm := e.server(u, "box", PolicyOutput)
	e.lookupFn = func(gateway.Target) (TargetInfo, error) {
		return TargetInfo{OwnerID: u.ID, Policy: PolicyOutput, Retention: Retention{ArchiveAfter: time.Hour}}, nil
	}
	s, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "ret1", Kind: KindSSH, Login: directLogin(u), PTY: true})
	if err != nil {
		t.Fatal(err)
	}
	cast := []byte(`{"version":2,"width":80,"height":24}` + "\n")
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, bytes.NewReader(cast), int64(len(cast))); err != nil {
		t.Fatal(err)
	}
	if got := storedRetention(t, e, s.ID); got != [3]int64{3600, 30 * 86400, 0} {
		t.Errorf("stored = %v", got)
	}
}

// A floor raised after a recording was made under shorter template
// values still holds its deletions, and legal hold wins over both
// (§7.16).
func TestStoredRetentionUnderARaisedFloorAndHold(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	rid := e.add("s1", start, "x\n", Retention{ArchiveAfter: day, Local: 2 * day, Archive: 3 * day})
	e.setConfig(func(c *config.Config) {
		c.Retention.Recordings.Floor.Local = config.Duration(4 * day)
		c.Retention.Recordings.Floor.Archive = config.Duration(6 * day)
	})
	e.clock.Advance(day)
	e.sweep()
	if err := e.run(KindArchive); err != nil {
		t.Fatal(err)
	}
	if sch := e.svc.Schedule(e.session(rid)); !sch.LocalDeleteAt.Equal(start.Add(4*day)) || !sch.DeleteAt.Equal(start.Add(6*day)) {
		t.Errorf("schedule = %+v", sch)
	}
	e.clock.Advance(2 * day)
	e.sweep()
	if !e.get(rid).OnDisk() {
		t.Fatal("the local copy went before the floor")
	}
	e.clock.Advance(day)
	e.sweep()
	if e.get(rid).OnDisk() {
		t.Fatal("the local copy outlived the floor")
	}
	e.clock.Advance(day)
	e.sweep()
	if n := len(e.pending(KindArchiveDelete)); n != 0 {
		t.Fatalf("%d archive deletions before the floor", n)
	}
	if _, err := e.st.DB().Exec(`UPDATE recordings SET legal_hold = 1 WHERE id = ?`, rid); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(10 * day)
	e.sweep()
	if n := len(e.pending(KindArchiveDelete)); n != 0 {
		t.Fatalf("%d archive deletions of a held recording", n)
	}
	if _, err := e.st.DB().Exec(`UPDATE recordings SET legal_hold = 0 WHERE id = ?`, rid); err != nil {
		t.Fatal(err)
	}
	e.sweep()
	if n := len(e.pending(KindArchiveDelete)); n != 1 {
		t.Fatalf("%d archive deletions once the hold is lifted", n)
	}
}

func TestRetentionOf(t *testing.T) {
	t.Parallel()
	r := RetentionOf(config.RetentionTimes{ArchiveAfter: config.Duration(time.Hour), Local: config.Duration(2 * time.Hour),
		Archive: config.Duration(3 * time.Hour)})
	if r != (Retention{ArchiveAfter: time.Hour, Local: 2 * time.Hour, Archive: 3 * time.Hour}) {
		t.Errorf("RetentionOf = %+v", r)
	}
	if got := (Retention{Local: time.Minute}).or(r); got != (Retention{ArchiveAfter: time.Hour, Local: time.Minute, Archive: 3 * time.Hour}) {
		t.Errorf("or = %+v", got)
	}
}
