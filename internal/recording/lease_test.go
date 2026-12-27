package recording

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
)

func hostID(id string) pki.Identity { return pki.Identity{Kind: pki.KindHost, ID: id} }

// leaseSpool is a registered host's spool, whose leases are recorded as
// policies say.
func leaseSpool(t *testing.T, dir string, clk *clock.Fake, policies map[string]string) *Spool {
	t.Helper()
	sp, err := NewSpool(SpoolOptions{Dir: dir, Policy: func() string { return "" }, LeasePolicy: func(l string) string { return policies[l] },
		ResumeWindow: time.Minute, Clock: clk, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func leaseInfo(lease string) gateway.TapInfo {
	i := directInfo()
	i.Target.Agent, i.Lease = hostID("h1"), lease
	return i
}

func TestSpoolLeasePolicy(t *testing.T) {
	t.Parallel()
	sp := leaseSpool(t, filepath.Join(t.TempDir(), "spool"), clock.NewFake(start),
		map[string]string{"off": PolicyOff, "out": PolicyOutput, "all": PolicyOutputInput, "new": "a policy from later"})
	for lease, want := range map[string]string{"out": PolicyOutput, "all": PolicyOutputInput, "new": PolicyOutputInput} {
		tp := sp.Open(t.Context(), leaseInfo(lease))
		if err := tp.Request(true, "shell", nil); err != nil {
			t.Fatalf("%s: %v", lease, err)
		}
		if got := tp.(*tap).sess.Recording; got == nil || got.Policy != want {
			t.Errorf("%s recorded as %+v", lease, got)
		}
		tp.Close(gateway.EndClient)
	}
	tp := sp.Open(t.Context(), leaseInfo("off"))
	if err := tp.Request(true, "shell", nil); err != nil || tp.(*tap).sess.Recording != nil {
		t.Errorf("off = %v, %+v", err, tp.(*tap).sess.Recording)
	}
	tp.Close(gateway.EndClient)
	tp = sp.Open(t.Context(), leaseInfo("gone"))
	if err := tp.Request(true, "shell", nil); err == nil {
		t.Error("a lease nobody knows started")
	}
	tp.Close(gateway.EndClient)
	list, err := sp.List()
	if err != nil || len(list) != 4 {
		t.Fatalf("%d entries, %v", len(list), err)
	}
	for _, e := range list {
		if e.Lease == "" {
			t.Errorf("no lease in %+v", e)
		}
	}
}

// TestEndHeldLeases: a session that waits to be resumed ends with its lease,
// and one that is resumed knows it.
func TestEndHeldLeases(t *testing.T) {
	t.Parallel()
	dir, clk := filepath.Join(t.TempDir(), "spool"), clock.NewFake(start)
	policies := map[string]string{"l1": PolicyOutput}
	sp := leaseSpool(t, dir, clk, policies)
	open := func() (string, string) {
		tp := sp.Open(context.Background(), leaseInfo("l1")).(*tap)
		if err := tp.Request(true, "shell", nil); err != nil {
			t.Fatal(err)
		}
		id, token, _ := tp.Resumable()
		if err := tp.Suspend(0); err != nil {
			t.Fatal(err)
		}
		tp.Close(gateway.EndGateway)
		return id, token
	}
	id, _ := open()
	other, token := open()
	sp = leaseSpool(t, dir, clk, policies)
	if err := sp.Recover(); err != nil {
		t.Fatal(err)
	}
	tp, _, err := sp.Resume(t.Context(), other, token, "ada")
	if err != nil || tp.(*tap).Lease() != "l1" {
		t.Fatalf("resumed = %+v, %v", tp, err)
	}
	if n := sp.EndHeldLeases(func(l string) bool { return l == "l2" })(); n != 0 {
		t.Errorf("ended %d of another lease", n)
	}
	if n := sp.EndHeldLeases(func(l string) bool { return l == "l1" })(); n != 1 || !ended(t, sp, id) || ended(t, sp, other) {
		t.Errorf("ended %d", n)
	}
	tp.Close(gateway.EndClient)
}

// leaseHosts is DirectHosts with the lease l1 of the host h1.
type leaseHosts struct {
	owner  DirectOwner
	opened []string
	err    error
}

func (l *leaseHosts) DirectOwner(_ context.Context, host, lease string) (DirectOwner, error) {
	if host != "h1" || lease != "l1" {
		return DirectOwner{}, ErrDirectInvalid
	}
	return l.owner, nil
}

func (l *leaseHosts) DirectOpened(_ context.Context, host, lease string) error {
	l.opened = append(l.opened, host+" "+lease)
	return l.err
}

func TestDirectHostSessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("ada")
	d := DirectStart{Ref: "a", Kind: KindSSH, Login: "deploy", Lease: "l1", StartedAt: start, PTY: true}
	if _, err := e.svc.StartDirect(e.ctx, hostID("h1"), d); !errors.Is(err, ErrDirectServer) {
		t.Errorf("without hosts = %v", err)
	}
	hs := &leaseHosts{owner: DirectOwner{HostName: "web1", UserID: u.ID, Username: "ada", Login: "deploy", Since: start, Policy: PolicyOutput}, err: errors.New("busy")}
	e.svc.o.DirectHosts = hs
	bad := func(change func(d *DirectStart)) DirectStart {
		out := d
		change(&out)
		return out
	}
	for name, tc := range map[string]struct {
		agent pki.Identity
		d     DirectStart
	}{
		"no lease":       {hostID("h1"), bad(func(d *DirectStart) { d.Lease = "" })},
		"another lease":  {hostID("h1"), bad(func(d *DirectStart) { d.Lease = "l2" })},
		"another host":   {hostID("h2"), d},
		"another login":  {hostID("h1"), bad(func(d *DirectStart) { d.Login = "root" })},
		"a server's own": {vmID("vm-1"), d},
	} {
		if _, err := e.svc.StartDirect(e.ctx, tc.agent, tc.d); !errors.Is(err, ErrDirectInvalid) {
			t.Errorf("%s = %v", name, err)
		}
	}
	if len(hs.opened) != 0 {
		t.Errorf("opened %q", hs.opened)
	}
	s, err := e.svc.StartDirect(e.ctx, hostID("h1"), d)
	if err != nil {
		t.Fatal(err)
	}
	if s.TargetKind != pki.KindHost || s.TargetName != "web1" || s.UserID != u.ID || s.OwnerID != "" || s.Login != "deploy" {
		t.Errorf("session = %+v", s)
	}
	if len(hs.opened) != 1 || hs.opened[0] != "h1 l1" || !strings.Contains(e.logs.String(), "busy") {
		t.Errorf("opened %q", hs.opened)
	}
	var lease, details string
	if err := e.st.DB().QueryRow(`SELECT direct_lease FROM sessions WHERE id = ?`, s.ID).Scan(&lease); err != nil || lease != "l1" {
		t.Errorf("lease = %q, %v", lease, err)
	}
	if err := e.st.DB().QueryRow(`SELECT details FROM audit_events WHERE action = 'session.start'`).Scan(&details); err != nil || !strings.Contains(details, `"lease":"l1"`) {
		t.Errorf("details = %s, %v", details, err)
	}
	cast := []byte(`{"version":2,"width":80,"height":24}` + "\n" + `[0.5, "o", "hi"]` + "\n" + `[0.6, "o", "cu`)
	for name, agent := range map[string]pki.Identity{"another host": hostID("h2"), "a server with its id": vmID("h1")} {
		if _, err := e.svc.AppendDirect(e.ctx, agent, s.ID, 0, bytes.NewReader(cast), int64(len(cast))); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s = %v", name, err)
		}
	}
	if _, err := e.svc.AppendDirect(e.ctx, hostID("h1"), s.ID, 0, bytes.NewReader(cast), int64(len(cast))); err != nil {
		t.Fatal(err)
	}
	// A host that is there ends its own; one that was deregistered can't.
	if _, err := e.st.DB().Exec(`INSERT INTO hosts (id, name, mode, state, profile_id, enrolled_by, enrolled_at, updated_at) VALUES ('h1', 'web1', 'agent', 'active', 'p', 'u', ?1, ?1)`, start); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.CloseGoneDirect(e.ctx); err != nil || n != 0 {
		t.Errorf("closed %d of a live host, %v", n, err)
	}
	if _, err := e.st.DB().Exec(`UPDATE hosts SET state = 'deregistered', deregistered_at = ?`, start); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.CloseGoneDirect(e.ctx); err != nil || n != 1 {
		t.Errorf("closed %d, %v", n, err)
	}
	got, err := e.svc.Get(e.ctx, s.ID)
	if err != nil || got.Live() || got.Recording == nil || !got.Recording.Incomplete || got.Recording.Policy != PolicyOutput {
		t.Errorf("closed = %+v, %v", got, err)
	}
}
