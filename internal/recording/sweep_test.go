package recording

import (
	"bytes"
	"context"
	"testing"

	"github.com/josegonzalez/tidepool/internal/gateway"
)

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
	s, err := e.svc.StartDirect(e.ctx, vm, DirectStart{Ref: "a", Kind: KindSSH, Login: directLogin(u), StartedAt: start})
	if err != nil {
		t.Fatal(err)
	}
	cast := []byte(`{"version":2,"width":80,"height":24}` + "\n" + `[0.5, "o", "hi"]` + "\n" + `[0.6, "o", "cu`)
	if _, err := e.svc.AppendDirect(e.ctx, vm, s.ID, 0, bytes.NewReader(cast), int64(len(cast))); err != nil {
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
