package commands

import (
	"bufio"
	"context"
	"errors"
	"io"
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
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hostkeys/hostkeysapi"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/hosts/hostsapi"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/previews"
	"github.com/josegonzalez/tidepool/internal/previews/previewsapi"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/quotas/quotasapi"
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
	// keys are the servers' host keys.
	keys *hostkeys.Service
	// auth is the auth service of an API made with sharing
	// (share_test.go): its callers read their grants from it, and the
	// token "gus" names a third user.
	auth *auth.Service
}

func newServersAPI(t *testing.T) *serversAPI { t.Helper(); return newServersAPIOn(t, nil) }

// newServersAPIOn serves the servers API on a vmstest env on the
// provider p, the Fake when nil.
func newServersAPIOn(t *testing.T, p providers.Provider) *serversAPI {
	t.Helper()
	return newServersAPIWith(t, p, false)
}

// gusID is the user the token "gus" names on an API with sharing.
const gusID = "u3"

// newServersAPIWith is newServersAPIOn, with an auth service on the
// store and the sharing endpoints when sharing is set.
func newServersAPIWith(t *testing.T, p providers.Provider, sharing bool) *serversAPI {
	t.Helper()
	s := &serversAPI{Env: vmstest.New(t, p)}
	var grants auth.GrantReader
	var shares vmsapi.Sharing
	if sharing {
		svc, err := auth.New(t.Context(), auth.Options{Store: s.Store, Recorder: s.Recorder, Config: func() *config.Config { return s.Config },
			Clock: s.Clock})
		if err != nil {
			t.Fatal(err)
		}
		svc.SetSharingFilter(s.Service.SharingAllowedIDs)
		if _, err := s.Store.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
			VALUES (?, 'gus', 'developer', 'builtin', 0, 10002, 10002, ?)`, gusID, vmstest.Start); err != nil {
			t.Fatal(err)
		}
		s.auth, grants, shares = svc, svc, svc
	}
	s.keys = hostkeys.New(hostkeys.Options{Store: s.Store, Recorder: s.Recorder, Clock: s.Clock, Logger: slog.New(slog.DiscardHandler)})
	s.drain.Store(true)
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: vmstest.Bob, Username: "bob"}, Role: auth.RoleDeveloper, Method: auth.MethodToken, Scope: auth.ScopeVMControl,
				Grants: grants}
			switch r.Header.Get("Authorization") {
			case "Bearer ada":
				p.User, p.Role, p.Scope = auth.User{ID: vmstest.Ada, Username: "ada"}, auth.RoleAdmin, auth.ScopeAdmin
			case "Bearer gus":
				if sharing {
					p.User = auth.User{ID: gusID, Username: "gus"}
				}
			}
			if s.drain.Load() {
				// A job's failure shows in the server's state.
				_ = s.Drain()
			}
			next.ServeHTTP(w, r.WithContext(audit.WithActor(auth.WithPrincipal(r.Context(), p), p.Actor())))
		})
	}
	perms := func(context.Context, string) (permissions.Permissions, error) {
		return permissions.Permissions{Templates: []string{permissions.Any}}, nil
	}
	srv := server.New(server.Options{Config: func() *config.Config { return s.Config }, Logger: slog.New(slog.DiscardHandler), Clock: s.Clock,
		Registry: prometheus.NewRegistry(), Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: func(r chi.Router) {
			pv := previews.New(previews.Options{Store: s.Store, Recorder: s.Recorder, Feed: s.Feed, Servers: s.Service.Get,
				Versions: s.Templates.Version, Config: func() *config.Config { return s.Config }, Clock: s.Clock})
			vmsapi.Mount(vmsapi.Options{Service: s.Service, Permissions: perms, Previews: previewsapi.ListJSON(pv), Sharing: shares})(r)
			previewsapi.Mount(previewsapi.Options{Service: pv, Servers: s.Service})(r)
			vmsapi.MountVolumes(vmsapi.Options{Service: s.Service, Permissions: perms})(r)
			hostkeysapi.Mount(hostkeysapi.Options{Service: s.keys, VMs: s.Service})(r)
			hostsapi.Mount(hostsapi.Options{Service: hosts.New(hosts.Options{Store: s.Store, Recorder: s.Recorder,
				Config: func() *config.Config { return s.Config }, Clock: s.Clock, Keys: s.keys}), Keys: s.keys})(r)
			quotasapi.Mount(quotasapi.Options{Service: s.Quotas})(r)
			vmsapi.MountPools(s.Service)(r)
		},
		MountStreams: vmsapi.MountStreams(vmsapi.StreamOptions{Service: s.Service})})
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

	r := runCLI(t, "create", "brave-otter", "--template", "go-dev", "--region", "remote", "--no-wait")
	if r.code != 0 || !strings.Contains(r.stdout, "Created server brave-otter") || !strings.Contains(r.stdout, "pending") {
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
	if out := fail(t, "terminate", "--force", id); !strings.Contains(out, "Only admins can force") {
		t.Errorf("a developer's forced terminate = %q", out)
	}

	// An admin sees bob's servers, and a name two owners use needs an id.
	s.useToken(t, "ada")
	ok(t, "create", "twin", "--no-wait")
	s.useToken(t, "bob")
	ok(t, "create", "twin", "--no-wait")
	s.useToken(t, "ada")
	if out := ok(t, "list", "--owner", "bob"); strings.Contains(out, " ada ") || !strings.Contains(out, "twin") {
		t.Errorf("list --owner = %q", out)
	}
	if out := fail(t, "info", "twin"); !strings.Contains(out, "more than one server") {
		t.Errorf("an ambiguous name = %q", out)
	}

	// While the template's provider is degraded, a create is refused
	// unless --queue asks to wait for it.
	for range providers.DefaultDegradeAfter {
		s.Fake.FailNext(providers.ModeRegions, errors.New("down"))
		_, _ = s.Providers.Call(s.Ctx, "fake", "", providers.Request{Mode: providers.ModeRegions})
	}
	if out := fail(t, "create", "later", "--no-wait"); !strings.Contains(out, "degraded") {
		t.Errorf("create while degraded = %q", out)
	}
	if out := ok(t, "create", "later", "--no-wait", "--queue"); !strings.Contains(out, "Created server later") {
		t.Errorf("create --queue = %q", out)
	}
	if out := ok(t, "info", "later"); !strings.Contains(out, "Waiting:      for the template's provider to recover") {
		t.Errorf("info of a waiting server = %q", out)
	}
	if out := ok(t, "list"); !strings.Contains(out, "(waiting for provider)") {
		t.Errorf("list with a waiting server = %q", out)
	}
	_, err := s.Store.DB().Exec(`UPDATE vms SET state = 'running', agent_missing_at = ? WHERE name = 'later'`, s.Clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	for failures, want := range map[int]string{0: "", 1: "; the last scheduled refresh failed: HTTP 503",
		3: "; the last 3 scheduled refreshes failed: HTTP 503"} {
		if _, err := s.Store.DB().Exec(`UPDATE vms SET secrets_refreshed_at = ?, secrets_failures = ?, secrets_error = 'HTTP 503' WHERE name = 'later'`,
			s.Clock.Now(), failures); err != nil {
			t.Fatal(err)
		}
		if out := ok(t, "info", "later"); !strings.Contains(out, "Secrets:      last fetched ") || !strings.Contains(out, want) {
			t.Errorf("info after %d failed refreshes = %q", failures, out)
		}
	}
	if out := ok(t, "info", "later"); !strings.Contains(out, "Agent:        missing") {
		t.Errorf("info of a server whose agent is missing = %q", out)
	}
	if out := ok(t, "list"); !strings.Contains(out, "(agent missing)") {
		t.Errorf("list with a missing agent = %q", out)
	}
}

// openedStream is a server's stream that answered: its query, and a
// func that drops it.
type openedStream struct {
	query string
	drop  func()
}

// streamOpened is a transport that says on opened each time a server's
// stream answers, so a test acts once create follows it.
type streamOpened struct {
	base   http.RoundTripper
	opened chan openedStream
}

func (s *streamOpened) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := s.base.RoundTrip(r)
	if err == nil && strings.HasSuffix(r.URL.Path, "/stream") {
		body := resp.Body
		s.opened <- openedStream{query: r.URL.RawQuery, drop: func() { _ = body.Close() }}
	}
	return resp, err
}

// TestCreateWait covers create following a server's stream until it is
// running: its progress lines, a failure, a stop, a terminate, a stream
// that drops and is opened again, and a timeout. The clock is fake.
func TestCreateWait(t *testing.T) {
	t.Parallel()
	s := newServersAPI(t)
	// create's own clock, so its waits are the only timers on it.
	clk := clock.NewFake(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	opened := make(chan openedStream, 8)
	// wait creates a server named name and follows it; during, when
	// set, runs each time a stream opens.
	wait := func(name string, timeout time.Duration, during func(id string, o openedStream)) (gen.VM, string, error) {
		t.Helper()
		ui := cli.NewMockUi()
		meta := command.NewMeta(t.Context(), "tidepool", "dev")
		meta.Ui = ui
		client := &http.Client{Transport: &streamOpened{base: http.DefaultTransport, opened: opened}}
		c := &CreateCommand{apiCommand: apiCommand{Meta: *meta, server: s.url, token: "bob", httpClient: client},
			waitTimeout: timeout, clock: clk}
		var out gen.VMAction
		if err := c.call(http.MethodPost, "/api/vms", gen.VMCreate{Name: &name}, &out); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		var v gen.VM
		var err error
		go func() {
			defer close(done)
			v, err = c.follow(out.Vm)
		}()
		passWaits(t, clk, done)
		for {
			select {
			case <-done:
				return v, ui.OutputWriter.String() + ui.ErrorWriter.String(), err
			case o := <-opened:
				if during != nil {
					during(out.Vm.Id, o)
				}
			}
		}
	}
	bootstrap := func(id string, _ openedStream) {
		if err := s.Bootstrap(id); err != nil {
			t.Error(err)
		}
	}

	// Each line of the log is printed once, from the log and the
	// stream, and the wait ends at running.
	v, out, err := wait("chatty", time.Minute, bootstrap)
	if err != nil || v.State != "running" {
		t.Fatalf("chatty = %+v %v", v, err)
	}
	for _, line := range []string{"  pending\n", "  provisioning\n", "  bootstrapping\n", "  the bootstrap succeeded\n", "  running\n"} {
		if n := strings.Count(out, line); n != 1 {
			t.Errorf("%q printed %d times in %q", line, n, out)
		}
	}

	s.Fake.FailNext(providers.ModeCreate, &providers.Error{Provider: "fake", Mode: providers.ModeCreate,
		Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
	if _, _, err := wait("doomed", time.Minute, nil); err == nil || !strings.Contains(err.Error(), "server doomed failed") {
		t.Errorf("a failure = %v", err)
	}

	stop := func(id string, _ openedStream) {
		if _, _, err := s.Service.Stop(s.Ctx, id); err != nil {
			t.Error(err)
		}
	}
	if _, _, err := wait("halted", time.Minute, stop); err == nil || !strings.Contains(err.Error(), "was stopped") {
		t.Errorf("a stop = %v", err)
	}

	terminate := func(id string, _ openedStream) {
		if _, _, err := s.Service.Terminate(s.Ctx, id); err != nil {
			t.Error(err)
		}
	}
	if _, _, err := wait("gone", time.Minute, terminate); err == nil || !strings.Contains(err.Error(), "was terminated") {
		t.Errorf("a terminate = %v", err)
	}

	// A stream that drops is opened again.
	opens := 0
	again := func(id string, o openedStream) {
		opens++
		if opens == 1 {
			o.drop()
			return
		}
		bootstrap(id, o)
	}
	if v, _, err := wait("again", time.Minute, again); err != nil || v.State != "running" || opens != 2 {
		t.Errorf("again = %+v %v after %d streams", v, err, opens)
	}

	s.drain.Store(false)
	timeout := func(string, openedStream) { clk.Advance(10 * time.Second) }
	if _, _, err := wait("slow", 10*time.Second, timeout); err == nil || !strings.Contains(err.Error(), "still pending after 10s") {
		t.Errorf("a timeout = %v", err)
	}
}

// passWaits moves clk past each wait create makes before it opens a
// stream again, until done closes. While it reads a stream create has
// two timers on clk, the wait's timeout and the read deadline, and while
// it waits a third.
func passWaits(t *testing.T, clk *clock.Fake, done <-chan struct{}) {
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		<-done
		cancel()
	}()
	go func() {
		for clk.BlockUntil(ctx, 3) == nil {
			clk.Advance(maxRetry)
		}
	}()
}

// followPassing runs c.follow, passing its waits on clk.
func followPassing(t *testing.T, c *CreateCommand, clk *clock.Fake, v gen.VM) (gen.VM, error) {
	t.Helper()
	done := make(chan struct{})
	var err error
	go func() {
		defer close(done)
		v, err = c.follow(v)
	}()
	passWaits(t, clk, done)
	<-done
	return v, err
}

// TestCreateFollowResets covers a stream that starts with a reset, and a
// failure to read the server again, against canned answers.
func TestCreateFollowResets(t *testing.T) {
	t.Parallel()
	var streams, reads atomic.Int32
	failReads := atomic.Bool{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/vms/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		switch streams.Add(1) {
		case 1:
			// A line may come after one with a higher id.
			_, _ = io.WriteString(w, "retry: 3000\n\n: open\n\nid: e-1\nevent: progress\ndata: {\"id\":1,\"at\":\"2026-12-17T12:00:00Z\",\"kind\":\"provision\",\"detail\":\"one\"}\n\n"+
				"id: e-2\nevent: progress\ndata: {\"id\":4,\"at\":\"2026-12-17T12:00:04Z\",\"kind\":\"provision\",\"detail\":\"four\"}\n\n"+
				"id: e-3\nevent: progress\ndata: {\"id\":3,\"at\":\"2026-12-17T12:00:03Z\",\"kind\":\"provision\",\"detail\":\"three\"}\n\n")
		case 2:
			if r.URL.Query().Get("after") != "e-3" {
				t.Errorf("reopened with %q", r.URL.RawQuery)
			}
			_, _ = io.WriteString(w, "id: e-9\nevent: reset\ndata: {}\n\nevent: state\ndata: not json\n\n")
		default:
			_, _ = io.WriteString(w, "id: e-10\nevent: state\ndata: {\"id\":\"v1\",\"name\":\"n\",\"state\":\"running\"}\n\n")
		}
	})
	mux.HandleFunc("GET /api/vms/v1/events", func(w http.ResponseWriter, _ *http.Request) {
		if failReads.Load() {
			http.Error(w, `{"error":{"code":"internal_error","message":"the log is gone"}}`, http.StatusInternalServerError)
			return
		}
		reads.Add(1)
		_, _ = io.WriteString(w, `{"items":[{"id":1,"at":"2026-12-17T12:00:00Z","kind":"provision","detail":"one"},`+
			`{"id":2,"at":"2026-12-17T12:00:01Z","kind":"step","step":"sshd","status":"failed","detail":"two"}]}`)
	})
	mux.HandleFunc("GET /api/vms/v1", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"id":"v1","name":"n","state":"bootstrapping"}`)
	})
	hs := httptest.NewServer(mux)
	defer hs.Close()
	// The lines go to stderr, through a terminal UI.
	var stdout, stderr strings.Builder
	run := func(id string) (gen.VM, string, error) {
		meta := command.NewMeta(t.Context(), "tidepool", "dev")
		meta.Ui = &command.TerminalUi{Writer: &stdout, ErrorWriter: &stderr}
		clk := clock.NewFake(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
		c := &CreateCommand{apiCommand: apiCommand{Meta: *meta, server: hs.URL, token: "t"}, waitTimeout: time.Hour, clock: clk}
		v, err := followPassing(t, c, clk, gen.VM{Id: id, Name: "n", State: "pending"})
		return v, stderr.String(), err
	}
	v, out, err := run("v1")
	if err != nil || v.State != "running" || streams.Load() != 3 || reads.Load() != 2 {
		t.Errorf("follow = %+v %v, %d streams, %d reads: %q", v, err, streams.Load(), reads.Load(), out)
	}
	for _, line := range []string{"  one\n", "  sshd failed: two\n", "  four\n", "  three\n"} {
		if n := strings.Count(out, line); n != 1 {
			t.Errorf("%q printed %d times in %q", line, n, out)
		}
	}
	if stdout.Len() != 0 {
		t.Errorf("progress lines on stdout: %q", stdout.String())
	}

	failReads.Store(true)
	streams.Store(0)
	if _, _, err := run("v1"); err == nil || !strings.Contains(err.Error(), "the log is gone") {
		t.Errorf("a failed read = %v", err)
	}
	// A stream refused is the wait's end.
	if _, _, err := run("gone"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("a refused stream = %v", err)
	}
}

// cannedStreams is a server whose stream answers as the test says and
// whose server and log reads answer a bootstrapping server with no log.
// opens gets create's clock's time at each stream opened.
type cannedStreams struct {
	clk    *clock.Fake
	opens  chan time.Time
	answer atomic.Value // func(w http.ResponseWriter, r *http.Request)
	url    string
}

func newCannedStreams(t *testing.T) *cannedStreams {
	t.Helper()
	cs := &cannedStreams{clk: clock.NewFake(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)), opens: make(chan time.Time, 16)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/vms/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		answer := cs.answer.Load().(func(http.ResponseWriter, *http.Request))
		cs.opens <- cs.clk.Now()
		answer(w, r)
	})
	mux.HandleFunc("GET /api/vms/v1/events", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"items":[]}`)
	})
	mux.HandleFunc("GET /api/vms/v1", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"id":"v1","name":"n","state":"bootstrapping"}`)
	})
	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)
	cs.url = hs.URL
	return cs
}

// set makes the stream answer with f from its next open.
func (cs *cannedStreams) set(f func(w http.ResponseWriter, r *http.Request)) { cs.answer.Store(f) }

// follow starts following v1 and returns a channel with the result.
func (cs *cannedStreams) follow(t *testing.T) <-chan error {
	t.Helper()
	meta := command.NewMeta(t.Context(), "tidepool", "dev")
	meta.Ui = cli.NewMockUi()
	c := &CreateCommand{apiCommand: apiCommand{Meta: *meta, server: cs.url, token: "t"}, waitTimeout: time.Hour, clock: cs.clk}
	done := make(chan error, 1)
	go func() {
		_, err := c.follow(gen.VM{Id: "v1", Name: "n", State: "pending"})
		done <- err
	}()
	return done
}

// expectWaits checks that create opens the stream again after each of
// waits, no sooner, starting from the open at prev.
func (cs *cannedStreams) expectWaits(t *testing.T, prev time.Time, waits ...time.Duration) {
	t.Helper()
	for i, want := range waits {
		if err := cs.clk.BlockUntil(t.Context(), 3); err != nil {
			t.Fatal(err)
		}
		cs.clk.Advance(want - time.Millisecond)
		cs.clk.Advance(time.Millisecond)
		at := <-cs.opens
		if got := at.Sub(prev); got != want {
			t.Errorf("wait %d = %s, want %s", i+1, got, want)
		}
		prev = at
	}
}

func running(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = io.WriteString(w, "id: e-1\nevent: state\ndata: {\"id\":\"v1\",\"name\":\"n\",\"state\":\"running\"}\n\n")
}

func refuse(status int) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":{"code":"busy","message":"not now"}}`)
	}
}

// TestCreateFollowBacksOff covers the waits between streams: a stream
// that answers and ends at once is opened again after a wait that
// doubles up to maxRetry, and one that sends an event starts the waits
// again at the server's retry.
func TestCreateFollowBacksOff(t *testing.T) {
	t.Parallel()
	cs := newCannedStreams(t)
	empty := func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Content-Type", "text/event-stream") }
	cs.set(empty)
	done := cs.follow(t)
	first := <-cs.opens
	cs.expectWaits(t, first, 3*time.Second, 6*time.Second, 12*time.Second, 24*time.Second, 30*time.Second, 30*time.Second)
	prev := cs.clk.Now()

	// An event, with a retry of 5 seconds, starts the waits again.
	cs.set(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "retry: 5000\n\nid: e-1\nevent: progress\ndata: {\"id\":1,\"at\":\"2026-12-17T12:00:00Z\",\"kind\":\"provision\",\"detail\":\"one\"}\n\n")
	})
	cs.expectWaits(t, prev, 30*time.Second)
	cs.set(empty)
	cs.expectWaits(t, prev.Add(30*time.Second), 5*time.Second, 10*time.Second)
	cs.set(running)
	cs.expectWaits(t, prev.Add(45*time.Second), 20*time.Second)
	if err := <-done; err != nil {
		t.Errorf("follow = %v", err)
	}
}

// TestCreateFollowRetries covers a server that restarts: refusals as
// busy or unavailable and a dropped connection are waited out, and other
// refusals and a stream that isn't one end the wait at once.
func TestCreateFollowRetries(t *testing.T) {
	t.Parallel()
	cs := newCannedStreams(t)
	answers := []func(http.ResponseWriter, *http.Request){
		refuse(http.StatusServiceUnavailable),
		refuse(http.StatusTooManyRequests),
		func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		},
		running,
	}
	var n atomic.Int32
	cs.set(func(w http.ResponseWriter, r *http.Request) { answers[n.Add(1)-1](w, r) })
	done := cs.follow(t)
	first := <-cs.opens
	cs.expectWaits(t, first, 3*time.Second, 6*time.Second, 12*time.Second)
	if err := <-done; err != nil {
		t.Errorf("follow = %v", err)
	}

	for _, tc := range []struct {
		name   string
		answer func(http.ResponseWriter, *http.Request)
		want   string
	}{
		{"unauthorized", refuse(http.StatusUnauthorized), "not now"},
		{"forbidden", refuse(http.StatusForbidden), "not now"},
		{"not found", refuse(http.StatusNotFound), "not now"},
		{"not a stream", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<p>hi</p>")
		}, `answered with "text/html" rather than an event stream`},
	} {
		cs.set(tc.answer)
		done := cs.follow(t)
		<-cs.opens
		if err := <-done; err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s = %v", tc.name, err)
		}
	}
}

// TestCreateFollowHalfOpen covers a stream that goes quiet: after three
// heartbeats with nothing read, create opens another.
func TestCreateFollowHalfOpen(t *testing.T) {
	t.Parallel()
	cs := newCannedStreams(t)
	cs.set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	done := cs.follow(t)
	first := <-cs.opens
	cs.clk.Advance(readTimeout)
	cs.set(running)
	cs.expectWaits(t, first.Add(readTimeout), 3*time.Second)
	if err := <-done; err != nil {
		t.Errorf("follow = %v", err)
	}
}

// TestReadEvent covers the stream parser's fields.
func TestReadEvent(t *testing.T) {
	t.Parallel()
	r := bufio.NewReader(strings.NewReader(": comment\r\nretry: 3000\n\nid: 7\nevent: progress\ndata: a\ndata: b\n\n"))
	ev, err := readEvent(r)
	if err != nil || ev.id != "7" || ev.typ != "progress" || ev.data != "a\nb" || ev.retry != 3*time.Second {
		t.Errorf("event = %+v %v", ev, err)
	}
	if _, err := readEvent(r); err != io.EOF {
		t.Errorf("at the end = %v", err)
	}
}
