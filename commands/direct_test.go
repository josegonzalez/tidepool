package commands

import (
	"context"
	"log/slog"
	"testing"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// TestForwardingOf reads what a user's direct keys may forward: all of it
// for an admin, the permissions' flags for anyone else.
func TestForwardingOf(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := storetest.New(t)
	cfg := config.Default()
	logger := slog.New(slog.DiscardHandler)
	authSvc, err := auth.New(ctx, auth.Options{Store: st, Recorder: audit.New(audit.Options{Store: st, Logger: logger}),
		Config: func() *config.Config { return cfg }, Logger: logger, HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	actx := audit.WithActor(ctx, audit.System)
	admin, err := authSvc.CreateUser(actx, auth.NewUser{Username: "root2", Role: auth.RoleAdmin, Password: "a temporary password"})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := authSvc.CreateUser(actx, auth.NewUser{Username: "dev", Role: auth.RoleDeveloper, Password: "a temporary password"})
	if err != nil {
		t.Fatal(err)
	}
	// A built-in account may log in directly; an unknown one fails.
	allowed := directAllowed(authSvc)
	if ok, err := allowed(ctx, dev.ID); err != nil || !ok {
		t.Errorf("allowed = %v %v", ok, err)
	}
	if _, err := allowed(ctx, "nobody"); err == nil {
		t.Error("an unknown user is allowed")
	}
	fwd := forwardingOf(authSvc)
	if port, agent, err := fwd(ctx, admin.ID); err != nil || !port || !agent {
		t.Errorf("admin = %v %v %v", port, agent, err)
	}
	if port, agent, err := fwd(ctx, dev.ID); err != nil || port || agent {
		t.Errorf("developer = %v %v %v", port, agent, err)
	}
	if _, _, err := fwd(ctx, "nobody"); err == nil {
		t.Error("an unknown user may forward")
	}
}
