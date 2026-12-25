package vmstest

import (
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
)

func TestEnv(t *testing.T) {
	t.Parallel()
	e := New(t, nil)
	// The Service's object storage requests have connections of their
	// own, not the ones every test of the binary shares.
	if e.ObjectStorageHTTP == nil || e.ObjectStorageHTTP.Transport == nil || e.ObjectStorageHTTP.Transport == http.DefaultTransport {
		t.Errorf("object storage client = %+v", e.ObjectStorageHTTP)
	}
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: Ada, Username: "ada", Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Template: "go-dev"})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	if got, _ := e.Service.Get(t.Context(), v.ID); got.State != vms.StateBootstrapping {
		t.Fatalf("state = %s", got.State)
	}
	// Bootstrap has the agent's run succeed; a server with no plan is
	// its error.
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Service.Get(t.Context(), v.ID); got.State != vms.StateRunning {
		t.Fatalf("state = %s", got.State)
	}
	if err := e.Bootstrap("nope"); err == nil {
		t.Error("bootstrapped a server that doesn't exist")
	}
	if _, _, err := e.Service.Stop(e.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	e.RunAll()
	if got, _ := e.Service.Get(t.Context(), v.ID); got.State != vms.StateStopped {
		t.Fatalf("state = %s", got.State)
	}
	// Nothing left to run.
	if err := e.Drain(); err != nil {
		t.Fatal(err)
	}
	// A job that isn't a server's fails; one that doesn't exist can't be
	// read.
	if _, err := e.attempt("nope"); err == nil {
		t.Error("a missing job was read")
	}
}

func TestEnvFailures(t *testing.T) {
	t.Parallel()
	fake := &providertest.Fake{Name: "fake"}
	e := New(t, fake)
	_, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: Ada, Username: "ada", Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Template: "go-dev"})
	if err != nil {
		t.Fatal(err)
	}
	fake.FailNext(providers.ModeCreate, &providers.Error{Provider: "fake", Mode: providers.ModeCreate,
		Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
	if err := e.Drain(); err == nil {
		t.Error("a failed job drained")
	}
	if err := e.Run(job); err != nil {
		t.Errorf("the failed server's job again = %v", err)
	}
	if _, err := e.Store.DB().Exec(`DROP TABLE jobs`); err != nil {
		t.Fatal(err)
	}
	if err := e.Drain(); err == nil {
		t.Error("drained without a jobs table")
	}
}
