package commands

import (
	"errors"
	"testing"

	"github.com/josegonzalez/tidepool/internal/oidc/oidcapi"
	"github.com/josegonzalez/tidepool/internal/permissions"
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

	if _, err := e.Store.DB().Exec(`DROP TABLE vms`); err != nil {
		t.Fatal(err)
	}
	if _, err := lookup(t.Context(), v.ID); err == nil || errors.Is(err, oidcapi.ErrUnknownServer) {
		t.Errorf("broken store: %v", err)
	}
}
