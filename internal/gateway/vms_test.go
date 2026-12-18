package gateway

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestConnectorWithServers runs the connect flow against the real
// servers service: a create on connect and a start on connect go
// through its jobs and its agent's bootstrap, with their progress from
// its hub, and are audited as the user's.
func TestConnectorWithServers(t *testing.T) {
	t.Parallel()
	env := vmstest.New(t, nil)
	env.Config.Connect.OnMissing = "create"
	resolve := Connector(ConnectOptions{Fleet: env.Service, Templates: env.Templates, Config: func() *config.Config { return env.Config },
		Permissions: func(context.Context, string) (permissions.Permissions, error) {
			return permissions.Permissions{Templates: []string{env.Template.ID}}, nil
		}, Clock: env.Clock})
	bob := auth.User{ID: vmstest.Bob, Username: "bob", Role: auth.RoleDeveloper, UID: 10001}
	ctx := audit.WithActor(t.Context(), audit.Actor{Kind: audit.KindUser, ID: bob.ID, Name: bob.Username})
	ctx = audit.WithRequest(ctx, audit.Request{ClientIP: "203.0.113.9", Pattern: "ssh"})

	// connect runs the route on a terminal, as the first session does,
	// bootstrapping the server once it is being made.
	connect := func(addr string, pty bool) (Target, string) {
		t.Helper()
		r, err := resolve(ctx, bob, addr)
		if err != nil || r.Connect == nil {
			t.Fatalf("%s: route %+v, %v", addr, r, err)
		}
		var out buffer
		pr, pw := io.Pipe()
		defer func() { _ = pw.Close() }()
		in := startInput(pr)
		defer in.close()
		term := newTerm(&out, in, pty, "xterm", env.Clock, DefaultIdleTimeout)
		type result struct {
			t   Target
			err error
		}
		done := make(chan result, 1)
		go func() {
			tg, err := r.Connect(ctx, term)
			done <- result{tg, err}
		}()
		var id string
		eventually(t, "the server to be bootstrapping", func() bool {
			select {
			case res := <-done:
				t.Fatalf("%s: ended early: %+v, %v; output %q", addr, res.t, res.err, out.String())
			default:
			}
			list, _ := env.Service.List(t.Context(), vms.Filter{OwnerID: bob.ID, Name: strings.TrimPrefix(addr, "bob+")})
			if len(list) == 0 {
				return false
			}
			id = list[0].ID
			_ = env.Drain()
			v, _ := env.Service.Get(t.Context(), id)
			return v.State == vms.StateBootstrapping && strings.Contains(out.String(), "its progress log follows")
		})
		if err := env.Bootstrap(id); err != nil {
			t.Fatal(err)
		}
		res := <-done
		if res.err != nil || res.t.Agent.ID != id {
			t.Fatalf("%s: %+v, %v; output %q", addr, res.t, res.err, out.String())
		}
		return res.t, out.String()
	}

	tg, out := connect("new-one", true)
	if tg.Action != ActionCreate || tg.Login != "bob" || !strings.Contains(out, `Creating server "new-one"`) ||
		!strings.Contains(out, "is running; connecting.") {
		t.Errorf("create: %+v, %q", tg, out)
	}
	if _, _, err := env.Service.Stop(env.Ctx, tg.Agent.ID); err != nil {
		t.Fatal(err)
	}
	env.RunAll()
	tg, out = connect("bob+new-one", false)
	if tg.Action != ActionStart || !strings.Contains(out, `Starting server "new-one"`) {
		t.Errorf("start: %+v, %q", tg, out)
	}
	// Running now: reached at once.
	if r, err := resolve(ctx, bob, tg.Agent.ID); err != nil || r.Connect != nil || r.Target.Agent.ID != tg.Agent.ID {
		t.Errorf("running: %+v, %v", r, err)
	}
	env.Recorder.Flush()
	var n int
	if err := env.Store.ReadDB().QueryRow(`SELECT count(*) FROM audit_events WHERE action IN ('vm.create', 'vm.start') AND actor_id = ? AND client_ip = ?`,
		bob.ID, "203.0.113.9").Scan(&n); err != nil || n != 2 {
		t.Errorf("audited %d creates and starts by bob from his address, %v", n, err)
	}
}
