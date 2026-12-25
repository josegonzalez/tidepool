package commands

import (
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/oidc/oidcapi"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/secrets"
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

	// A token is issued for a secret store only to a server that uses
	// it: here, one whose owner has a secret ref naming it (§7.19.3).
	stores := oidcStores(e.Service)
	for _, name := range []string{"team", "other"} {
		if _, err := e.Secrets.CreateStore(e.Ctx, secrets.Store{Name: name, Type: secrets.TypeVault, Audience: name + "-aud",
			Address: "https://vault.example.com", Role: "r", UserRefs: true}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Secrets.CreateRef(e.Ctx, vmstest.Bob, secrets.Ref{Name: "npm", Store: "team", Path: "p", Env: "NPM_TOKEN"}); err != nil {
		t.Fatal(err)
	}
	if aud, err := stores(t.Context(), srv, "Team"); err != nil || aud != "team-aud" {
		t.Errorf("the audience of a store the server uses = %q, %v", aud, err)
	}
	for _, name := range []string{"other", "nope"} {
		if _, err := stores(t.Context(), srv, name); !errors.Is(err, oidcapi.ErrUnknownStore) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// The stores' problems are the log's at startup and a reload's.
	if w := secretStoreWarnings(t.Context(), e.Secrets); len(w) != 0 {
		t.Errorf("warnings = %q", w)
	}
	if _, err := e.Store.DB().Exec(`UPDATE secret_stores SET config = replace(config, 'https://', 'http://') WHERE name = 'team'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Store.DB().Exec(`DELETE FROM secret_stores WHERE name = 'other'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Store.DB().Exec(`UPDATE secret_refs SET store = 'other'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Secrets.CreateRef(e.Ctx, vmstest.Bob, secrets.Ref{Name: "pip", Store: "team", Path: "p"}); err != nil {
		t.Fatal(err)
	}
	w := secretStoreWarnings(t.Context(), e.Secrets)
	if len(w) != 2 || !strings.HasPrefix(w[0], "the secret store team: The address is http") ||
		!strings.HasPrefix(w[1], "No secret store is named other, but the secret refs of 1 user name it.") {
		t.Errorf("warnings = %q", w)
	}

	if _, err := e.Store.DB().Exec(`DROP TABLE vms`); err != nil {
		t.Fatal(err)
	}
	if _, err := lookup(t.Context(), v.ID); err == nil || errors.Is(err, oidcapi.ErrUnknownServer) {
		t.Errorf("broken store: %v", err)
	}
	if _, err := stores(t.Context(), srv, "team"); err == nil || errors.Is(err, oidcapi.ErrUnknownStore) {
		t.Errorf("broken store: %v", err)
	}
	if _, err := e.Store.DB().Exec(`DROP TABLE secret_refs`); err != nil {
		t.Fatal(err)
	}
	if w := secretStoreWarnings(t.Context(), e.Secrets); len(w) != 1 || !strings.HasPrefix(w[0], "checking the secret stores failed") {
		t.Errorf("warnings without the table = %q", w)
	}
}
