package recording

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/josegonzalez/tidepool/internal/gateway"
)

// goneDirect starts a direct session on a server of its own whose
// recording ends in a partial line, then terminates the server. It
// returns the server, the session's id and the recording's whole lines.
func goneDirect(t *testing.T, e *env, name string) (string, string, []byte) {
	t.Helper()
	u := e.user(name)
	vm := e.server(u, name, PolicyOutput)
	s, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "a", Kind: KindSSH, Login: directLogin(u), StartedAt: start})
	if err != nil {
		t.Fatal(err)
	}
	whole := []byte(`{"version":2,"width":80,"height":24}` + "\n" + `[0.5, "o", "hi"]` + "\n")
	cast := append(append([]byte{}, whole...), `[0.6, "o", "cu`...)
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, bytes.NewReader(cast), int64(len(cast))); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, vm); err != nil {
		t.Fatal(err)
	}
	return vm, s.ID, whole
}

// endAudits counts the session.end audit entries of the server's
// sessions.
func endAudits(t *testing.T, e *env, vm string) int {
	t.Helper()
	var n int
	if err := e.st.ReadDB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'session.end'
		AND target_id = ?`, vm).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestCloseGoneDirectFailedFinish fails the transaction that finishes a
// swept session and checks it stays open, recording and all, and that
// the next sweep closes it.
func TestCloseGoneDirectFailedFinish(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vm, id, whole := goneDirect(t, e, "ada")
	for i, tc := range []struct{ event, table string }{{"UPDATE", "sessions"}, {"UPDATE", "recordings"}, {"INSERT", "audit_events"}} {
		name := fmt.Sprint("fail", i)
		if _, err := e.st.DB().Exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE %s ON %s BEGIN SELECT RAISE(ABORT, 'broken'); END`,
			name, tc.event, tc.table)); err != nil {
			t.Fatal(err)
		}
		if n, err := e.svc.CloseGoneDirect(e.ctx); err == nil || n != 0 {
			t.Errorf("%s %s failing: close = %d, %v", tc.event, tc.table, n, err)
		}
		if _, err := e.st.DB().Exec(`DROP TRIGGER ` + name); err != nil {
			t.Fatal(err)
		}
		got := e.session(id)
		if !got.Live() || got.Recording.State != StateRecording || got.Recording.SHA256 != "" || got.Recording.Incomplete {
			t.Errorf("%s %s failing: left %+v %+v", tc.event, tc.table, got, got.Recording)
		}
	}
	if n, err := e.svc.CloseGoneDirect(e.ctx); err != nil || n != 1 {
		t.Errorf("close = %d, %v", n, err)
	}
	got := e.session(id)
	if got.Live() || got.EndReason != gateway.EndTarget || got.Recording.State != StateLocal || !got.Recording.Incomplete ||
		got.Recording.Size != int64(len(whole)) || got.Recording.SHA256 != sum(whole) {
		t.Errorf("swept %+v %+v", got, got.Recording)
	}
	if n := endAudits(t, e, vm); n != 1 {
		t.Errorf("%d session.end entries", n)
	}
}

// TestRecoverFailedFinish is the same for Recover.
func TestRecoverFailedFinish(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, id, _ := goneDirect(t, e, "ada")
	if _, err := e.st.DB().Exec(`CREATE TRIGGER fail BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'broken'); END`); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.Recover(e.ctx); err == nil || n != 0 {
		t.Errorf("Recover = %d, %v", n, err)
	}
	if got := e.session(id); !got.Live() || got.Recording.State != StateRecording {
		t.Errorf("left %+v %+v", got, got.Recording)
	}
	if _, err := e.st.DB().Exec(`DROP TRIGGER fail`); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.Recover(e.ctx); err != nil || n != 1 {
		t.Errorf("Recover = %d, %v", n, err)
	}
	if got := e.session(id); got.Live() || got.EndReason != EndServerRestart || got.Recording.State != StateLocal {
		t.Errorf("recovered %+v %+v", got, got.Recording)
	}
}

// TestCloseGoneDirectRacesEnd ends a session through its agent after a
// sweep found it open and before it closes it: the sweep leaves it as
// the agent ended it, repaired and audited once.
func TestCloseGoneDirectRacesEnd(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	vm, id, whole := goneDirect(t, e, "ada")
	e.svc.beforeClose = func(sid string) {
		if err := e.svc.EndDirect(e.ctx, vmID(vm), sid, DirectEnd{Reason: EndExit,
			Recording: &DirectRecording{Size: int64(len(whole)), SHA256: sum(whole)}}); err != nil {
			t.Error(err)
		}
	}
	if n, err := e.svc.CloseGoneDirect(e.ctx); err != nil || n != 0 {
		t.Errorf("close = %d, %v", n, err)
	}
	got := e.session(id)
	if got.EndReason != EndExit || got.Recording.State != StateLocal || got.Recording.Incomplete || got.Recording.SHA256 != sum(whole) {
		t.Errorf("ended %+v %+v", got, got.Recording)
	}
	if n := endAudits(t, e, vm); n != 1 {
		t.Errorf("%d session.end entries", n)
	}
	// One the sweep can't read again is an error.
	_, id2, _ := goneDirect(t, e, "bo")
	e.svc.beforeClose = func(string) { _ = e.st.Close() }
	if _, err := e.svc.CloseGoneDirect(e.ctx); err == nil {
		t.Errorf("closed %s with no database", id2)
	}
}

// TestSessionLocks checks a session's lock is held by one caller at a
// time and forgotten once no one holds or waits for it.
func TestSessionLocks(t *testing.T) {
	t.Parallel()
	var l sessionLocks
	var wg sync.WaitGroup
	n := 0
	for range 8 {
		wg.Go(func() {
			defer l.lock("a")()
			n++
		})
	}
	wg.Wait()
	if n != 8 || len(l.m) != 0 {
		t.Errorf("n = %d, %d locks kept", n, len(l.m))
	}
}

// sweepOnce runs RunDirectSweep for one tick.
func sweepOnce(t *testing.T, e *env) {
	t.Helper()
	ctx, cancel := context.WithCancel(e.ctx)
	done := make(chan struct{})
	n := e.clock.Waiters()
	go func() { e.svc.RunDirectSweep(ctx); close(done) }()
	if err := e.clock.BlockUntil(e.ctx, n+1); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(DirectSweepEvery)
	cancel()
	<-done
}

func TestCloseGoneDirect(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("ada")
	vm := e.server(u, "box", PolicyOutput)
	s, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "a", Kind: KindSSH, Login: directLogin(u), StartedAt: start})
	if err != nil {
		t.Fatal(err)
	}
	cast := []byte(`{"version":2,"width":80,"height":24}` + "\n" + `[0.5, "o", "hi"]` + "\n" + `[0.6, "o", "cu`)
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, bytes.NewReader(cast), int64(len(cast))); err != nil {
		t.Fatal(err)
	}
	// A live server's sessions are its agent's to end.
	if n, err := e.svc.CloseGoneDirect(e.ctx); err != nil || n != 0 {
		t.Fatalf("close = %d, %v", n, err)
	}
	sweepOnce(t, e)
	if got, _ := e.svc.Get(e.ctx, s.ID); !got.Live() {
		t.Fatal("ended a live server's session")
	}
	if _, err := e.st.DB().Exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, vm); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.CloseGoneDirect(e.ctx); err != nil || n != 1 {
		t.Fatalf("close = %d, %v", n, err)
	}
	got, _ := e.svc.Get(e.ctx, s.ID)
	if got.Live() || got.EndReason != gateway.EndTarget || !got.Recording.Incomplete || got.Recording.State != StateLocal {
		t.Errorf("closed = %+v %+v", got, got.Recording)
	}
	// The sweep logs what fails.
	_ = e.st.Close()
	sweepOnce(t, e)
	if _, err := e.svc.CloseGoneDirect(e.ctx); err == nil {
		t.Error("closed with no database")
	}
}
