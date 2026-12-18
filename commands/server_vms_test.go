package commands

import (
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/oidc/oidcapi"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestOIDCLookup(t *testing.T) {
	t.Parallel()
	e := vmstest.New(t, nil)
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	lookup := oidcLookup(e.Service)
	srv, err := lookup(t.Context(), v.ID)
	if err != nil || srv != (oidcapi.Server{ID: v.ID, User: "bob", Template: "go-dev"}) {
		t.Fatalf("lookup = %+v, %v", srv, err)
	}
	if _, err := lookup(t.Context(), "nope"); !errors.Is(err, oidcapi.ErrUnknownServer) {
		t.Errorf("unknown: %v", err)
	}

	// A tunnel opening makes the server running; a host's changes nothing.
	logs := &logtest.Buffer{}
	opened := agentOpened(e.Service, slog.New(slog.NewJSONHandler(logs, nil)))
	opened(t.Context(), pki.Identity{Kind: pki.KindHost, ID: v.ID})
	if got, _ := e.Service.Get(t.Context(), v.ID); got.State != vms.StateBootstrapping {
		t.Fatalf("after a host's tunnel: %s", got.State)
	}
	opened(t.Context(), pki.Identity{Kind: pki.KindVM, ID: v.ID})
	if got, _ := e.Service.Get(t.Context(), v.ID); got.State != vms.StateRunning {
		t.Fatalf("after its tunnel: %s", got.State)
	}

	if _, err := e.Store.DB().Exec(`DROP TABLE vm_events`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Store.DB().Exec(`UPDATE vms SET state = 'bootstrapping'`); err != nil {
		t.Fatal(err)
	}
	opened(t.Context(), pki.Identity{Kind: pki.KindVM, ID: v.ID})
	if !strings.Contains(logs.String(), "marking a server running") {
		t.Errorf("logs = %s", logs)
	}
	if _, err := e.Store.DB().Exec(`DROP TABLE vms`); err != nil {
		t.Fatal(err)
	}
	if _, err := lookup(t.Context(), v.ID); err == nil || errors.Is(err, oidcapi.ErrUnknownServer) {
		t.Errorf("broken store: %v", err)
	}
}
