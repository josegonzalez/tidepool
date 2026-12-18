package commands

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mitchellh/cli"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// serversAPI serves the servers API on a vmstest env. The bearer token
// names the caller: "ada" is an admin, anything else bob. While drain is
// set, each request first runs the pending jobs, as the queue would.
type serversAPI struct {
	*vmstest.Env
	url   string
	drain atomic.Bool
}

func newServersAPI(t *testing.T) *serversAPI {
	t.Helper()
	s := &serversAPI{Env: vmstest.New(t, nil)}
	s.drain.Store(true)
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: vmstest.Bob, Username: "bob"}, Role: auth.RoleDeveloper, Method: auth.MethodToken, Scope: auth.ScopeVMControl}
			if r.Header.Get("Authorization") == "Bearer ada" {
				p.User, p.Role, p.Scope = auth.User{ID: vmstest.Ada, Username: "ada"}, auth.RoleAdmin, auth.ScopeAdmin
			}
			if s.drain.Load() {
				// A job's failure shows in the server's state.
				_ = s.Drain()
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	}
	perms := func(context.Context, string) (permissions.Permissions, error) {
		return permissions.Permissions{Templates: []string{permissions.Any}}, nil
	}
	srv := server.New(server.Options{Config: func() *config.Config { return s.Config }, Logger: slog.New(slog.DiscardHandler), Clock: s.Clock,
		Registry: prometheus.NewRegistry(), Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: func(r chi.Router) { vmsapi.Mount(vmsapi.Options{Service: s.Service, Permissions: perms})(r) }})
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	s.url = hs.URL
	return s
}

// useToken points the CLI at the server as user.
func (s *serversAPI) useToken(t *testing.T, user string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(user), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", s.url)
	t.Setenv("TIDEPOOL_TOKEN_FILE", file)
}

// TestServersCLI runs the server commands against the servers API. It
// sets the environment and swaps stdout, so it isn't parallel.
func TestServersCLI(t *testing.T) {
	s := newServersAPI(t)
	s.useToken(t, "bob")

	r := runCLI(t, "create", "brave-otter", "--template", "go-dev", "--region", "remote")
	if r.code != 0 || !strings.Contains(r.stdout, "Created server brave-otter") || !strings.Contains(r.stdout, "bootstrapping") {
		t.Fatalf("create = %d %q %q", r.code, r.stdout, r.stderr)
	}
	if out := ok(t, "create", "--no-wait", "--json"); !strings.Contains(out, `"state": "pending"`) {
		t.Errorf("create --no-wait = %q", out)
	}
	if out := fail(t, "create", "brave-otter"); !strings.Contains(out, "already have a server") {
		t.Errorf("a taken name = %q", out)
	}

	if out := ok(t, "list"); !strings.Contains(out, "brave-otter") || !strings.Contains(out, "go-dev") || !strings.Contains(out, "remote") {
		t.Errorf("list = %q", out)
	}
	if out := ok(t, "list", "--state", "bootstrapping", "--json"); strings.Count(out, `"name"`) != 2 {
		t.Errorf("list --state = %q", out)
	}
	if out := ok(t, "info", "brave-otter"); !strings.Contains(out, "State:        bootstrapping") || !strings.Contains(out, "Owner:        bob") {
		t.Errorf("show = %q", out)
	}
	if out := ok(t, "info", "brave-otter", "--events"); !strings.Contains(out, "state                provisioning") {
		t.Errorf("show --events = %q", out)
	}
	if out := ok(t, "info", "brave-otter", "--events", "--json"); !strings.Contains(out, `"events"`) {
		t.Errorf("show --events --json = %q", out)
	}
	if out := fail(t, "info", "nobody"); !strings.Contains(out, `no server "nobody"`) {
		t.Errorf("show nobody = %q", out)
	}

	if out := ok(t, "stop", "brave-otter"); !strings.Contains(out, "Stopping server brave-otter (stopping)") {
		t.Errorf("stop = %q", out)
	}
	if out := fail(t, "stop", "brave-otter"); !strings.Contains(out, "state doesn't allow") {
		t.Errorf("stopping a stopped server = %q", out)
	}
	if out := ok(t, "start", "brave-otter", "--json"); !strings.Contains(out, `"bootstrapping"`) {
		t.Errorf("start = %q", out)
	}
	if out := ok(t, "terminate", "brave-otter"); !strings.Contains(out, "Terminating server brave-otter") {
		t.Errorf("terminate = %q", out)
	}
	if out := ok(t, "list", "--state", "terminated"); !strings.Contains(out, "brave-otter") {
		t.Errorf("list terminated = %q", out)
	}
	// Names find live servers only; a terminated one is named by its id.
	var id string
	if err := s.Store.DB().QueryRow(`SELECT id FROM vms WHERE name = 'brave-otter'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if out := ok(t, "info", id); !strings.Contains(out, "Terminated:") {
		t.Errorf("info of a terminated server = %q", out)
	}
	if out := fail(t, "terminate", id); !strings.Contains(out, "state doesn't allow") {
		t.Errorf("terminating twice = %q", out)
	}

	// An admin sees bob's servers, and a name two owners use needs an id.
	s.useToken(t, "ada")
	ok(t, "create", "twin", "--no-wait")
	s.useToken(t, "bob")
	ok(t, "create", "twin", "--no-wait")
	s.useToken(t, "ada")
	if out := ok(t, "list", "--owner", "bob"); strings.Contains(out, "ada") || !strings.Contains(out, "twin") {
		t.Errorf("list --owner = %q", out)
	}
	if out := fail(t, "info", "twin"); !strings.Contains(out, "more than one server") {
		t.Errorf("an ambiguous name = %q", out)
	}
}

// TestCreateWait covers create's wait: its progress lines, a failure, a
// terminate and a timeout. The wait's clock is fake, advanced each time
// the wait sleeps.
func TestCreateWait(t *testing.T) {
	t.Parallel()
	s := newServersAPI(t)
	clk := clock.NewFake(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	newCmd := func() (*CreateCommand, *cli.MockUi) {
		ui := cli.NewMockUi()
		meta := command.NewMeta(t.Context(), "tidepool", "dev")
		meta.Ui = ui
		return &CreateCommand{apiCommand: apiCommand{Meta: *meta, server: s.url, token: "bob"},
			waitTimeout: 10 * time.Second, clock: clk}, ui
	}
	// wait creates a server named name and waits for it, advancing the
	// clock while the wait sleeps; during, when set, runs at the first
	// sleep.
	wait := func(name string, during func(id string)) (gen.VM, string, error) {
		t.Helper()
		c, ui := newCmd()
		var out gen.VMAction
		if err := c.call(http.MethodPost, "/api/vms", gen.VMCreate{Name: &name}, &out); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		var v gen.VM
		var err error
		go func() {
			defer close(done)
			v, err = c.waitProvisioned(out.Vm)
		}()
		first := true
		for {
			sleeping := make(chan error, 1)
			go func() { sleeping <- clk.BlockUntil(t.Context(), 1) }()
			select {
			case <-done:
				return v, ui.ErrorWriter.String() + ui.OutputWriter.String(), err
			case err := <-sleeping:
				if err != nil {
					t.Fatal(err)
				}
				if first && during != nil {
					during(out.Vm.Id)
				}
				first = false
				clk.Advance(pollInterval)
			}
		}
	}

	// The server provisions on the first read after the create.
	if v, out, err := wait("chatty", nil); err != nil || v.State != "bootstrapping" || !strings.Contains(out, "chatty: bootstrapping") {
		t.Errorf("progress = %+v %q %v", v, out, err)
	}

	s.Fake.FailNext(providers.ModeCreate, &providers.Error{Provider: "fake", Mode: providers.ModeCreate,
		Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
	if _, _, err := wait("doomed", nil); err == nil || !strings.Contains(err.Error(), "server doomed failed") {
		t.Errorf("a failure = %v", err)
	}

	terminate := func(id string) {
		if _, _, err := s.Service.Terminate(s.Ctx, id); err != nil {
			t.Error(err)
		}
	}
	if _, _, err := wait("gone", terminate); err == nil || !strings.Contains(err.Error(), "was terminated") {
		t.Errorf("a terminate = %v", err)
	}

	s.drain.Store(false)
	if _, _, err := wait("slow", nil); err == nil || !strings.Contains(err.Error(), "still pending after 10s") {
		t.Errorf("a timeout = %v", err)
	}
}
