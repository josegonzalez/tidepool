package commands

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/keys"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/script"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// serverTest runs a ServerCommand against a temporary data directory,
// with listeners on free loopback ports and SIGHUP delivered by the test.
type serverTest struct {
	t       *testing.T
	dir     string
	config  string
	logs    *logtest.Buffer
	cmd     *ServerCommand
	mu      sync.Mutex
	addrs   map[string]string // configured address -> real address
	hup     chan chan<- os.Signal
	listens chan string
}

func newServerTest(t *testing.T, yaml string) *serverTest {
	t.Helper()
	dir := t.TempDir()
	st := &serverTest{
		t:       t,
		dir:     dir,
		config:  filepath.Join(dir, "tidepool.yml"),
		logs:    &logtest.Buffer{},
		addrs:   map[string]string{},
		hup:     make(chan chan<- os.Signal, 1),
		listens: make(chan string, 4),
	}
	st.writeConfig(yaml)
	// The data directory's keys folder starts with the test binary's
	// shared OIDC signing key, since making an RSA key on each server's
	// first start is most of a server test's CPU time, and with an SSH
	// CA key and a gateway host key of its own.
	pkitest.Into(t, keys.DirIn(filepath.Join(dir, "data")))
	// The database starts with every migration applied, as a copy of the
	// one storetest migrates once: applying them on each server's first
	// start was close to half of these tests' CPU time. internal/store
	// tests the migrations themselves.
	storetest.Seed(t, filepath.Join(dir, "data", databaseFile))
	st.cmd = &ServerCommand{
		Meta:       *command.NewMeta(t.Context(), "tidepool", "1.2.3"),
		configPath: st.config,
		stdout:     st.logs,
		lookupEnv:  func(string) (string, bool) { return "", false },
		clock:      clock.NewFake(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)),
		// Cheap password hashing keeps sign-in fast in tests.
		hashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1},
		listen: func(network, addr string) (net.Listener, error) {
			ln, err := net.Listen(network, "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			st.mu.Lock()
			st.addrs[addr] = ln.Addr().String()
			st.mu.Unlock()
			st.listens <- addr
			return ln, nil
		},
		notify: func(c chan<- os.Signal, sig ...os.Signal) {
			if len(sig) != 1 || sig[0] != syscall.SIGHUP {
				t.Errorf("notify for %v, want SIGHUP", sig)
			}
			st.hup <- c
		},
	}
	return st
}

// breakTable creates the database and makes inserts into table fail, for
// the startup steps that write to it.
func (st *serverTest) breakTable(table string) {
	st.t.Helper()
	if err := os.MkdirAll(filepath.Join(st.dir, "data"), 0o700); err != nil {
		st.t.Fatal(err)
	}
	db, err := store.Open(context.Background(), filepath.Join(st.dir, "data", databaseFile))
	if err != nil {
		st.t.Fatal(err)
	}
	if _, err := db.DB().Exec(`CREATE TRIGGER broken BEFORE INSERT ON ` + table + ` BEGIN SELECT RAISE(ABORT, 'broken ` + table + `'); END`); err != nil {
		st.t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		st.t.Fatal(err)
	}
}

// remove deletes a file newServerTest put in the data directory, for a
// case that starts without it.
func (st *serverTest) remove(elem ...string) {
	st.t.Helper()
	if err := os.Remove(filepath.Join(append([]string{st.dir, "data"}, elem...)...)); err != nil {
		st.t.Fatal(err)
	}
}

// exec runs a statement on the data directory's database before the
// server starts.
func (st *serverTest) exec(stmt string) {
	st.t.Helper()
	if err := os.MkdirAll(filepath.Join(st.dir, "data"), 0o700); err != nil {
		st.t.Fatal(err)
	}
	db, err := store.Open(context.Background(), filepath.Join(st.dir, "data", databaseFile))
	if err != nil {
		st.t.Fatal(err)
	}
	if _, err := db.DB().Exec(stmt); err != nil {
		st.t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		st.t.Fatal(err)
	}
}

func TestFeedViewer(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if v, err := feedViewer(r); !errors.Is(err, activity.ErrUnauthenticated) || v.SignedIn() {
		t.Errorf("viewer without a principal = %+v, %v", v, err)
	}
	p := &auth.Principal{User: auth.User{ID: "u1"}, Role: auth.RoleAdmin}
	if v, err := feedViewer(r.WithContext(auth.WithPrincipal(r.Context(), p))); err != nil || v.ID != "u1" || !v.Admin {
		t.Errorf("viewer = %+v, %v", v, err)
	}
	// An admin's token without the admin scope sees only the admin's own.
	for scope, admin := range map[string]bool{auth.ScopeRead: false, auth.ScopeVMControl: false, auth.ScopeAdmin: true} {
		tok := &auth.Principal{User: auth.User{ID: "u1"}, Role: auth.RoleAdmin, Method: auth.MethodToken, Scope: scope}
		if v, err := feedViewer(r.WithContext(auth.WithPrincipal(r.Context(), tok))); err != nil || v.Admin != admin {
			t.Errorf("%s token's viewer = %+v, %v", scope, v, err)
		}
	}
}

// writeConfig writes the configuration file, with data_dir in the test's
// directory.
func (st *serverTest) writeConfig(yaml string) {
	st.t.Helper()
	full := fmt.Sprintf("storage:\n  data_dir: %s\n%s", filepath.Join(st.dir, "data"), yaml)
	if err := os.WriteFile(st.config, []byte(full), 0o600); err != nil {
		st.t.Fatal(err)
	}
}

func (st *serverTest) addr(configured string) string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.addrs[configured]
}

func (st *serverTest) get(url string) apitest.Response {
	st.t.Helper()
	req, err := http.NewRequestWithContext(st.t.Context(), http.MethodGet, url, nil)
	if err != nil {
		st.t.Fatal(err)
	}
	return apitest.New(st.t).Send(st.t, newClient(nil), req)
}

// newClient returns a client that makes each request on a connection of
// its own, with tlsConfig when it isn't nil. A kept-alive client can
// leave a connection it dialed and never used, and the server's
// shutdown waits 5 seconds for one that hasn't sent a request.
func newClient(tlsConfig *tls.Config) *http.Client {
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: tlsConfig}}
}

// nextListen returns the configured address of the next listener the
// command opens, failing the test if the command returns first.
func (st *serverTest) nextListen(done <-chan error) string {
	st.t.Helper()
	select {
	case addr := <-st.listens:
		return addr
	case err := <-done:
		st.t.Fatalf("the server stopped before listening: %v", err)
		return ""
	}
}

func TestServerRunsReloadsAndStops(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "server:\n  http_listen: \":8181\"\n  metrics_listen: \"127.0.0.1:9191\"\nauth:\n  session:\n    secret: hunter2-session-secret-that-is-long-enough\n")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- st.cmd.run(ctx) }()

	for range 2 {
		st.nextListen(done)
	}
	resp := st.get("http://" + st.addr(":8181") + "/healthz")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(resp.Body), `"database":"ok"`) {
		t.Fatalf("GET /healthz = %d %s", resp.StatusCode, resp.Body)
	}
	// The web UI is mounted beside the API, with its security headers.
	home, err := newClient(nil).Get("http://" + st.addr(":8181") + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = home.Body.Close()
	if home.StatusCode != http.StatusOK || !strings.HasPrefix(home.Header.Get("Content-Type"), "text/html") || !strings.Contains(home.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Errorf("GET / = %d, Content-Type %q, CSP %q", home.StatusCode, home.Header.Get("Content-Type"), home.Header.Get("Content-Security-Policy"))
	}
	// The audit log is mounted, and closed without a signed-in admin.
	for _, path := range []string{"/api/admin/audit", "/api/admin/audit/export"} {
		if resp := st.get("http://" + st.addr(":8181") + path); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("GET %s = %d %s, want 401", path, resp.StatusCode, resp.Body)
		}
	}
	resp = st.get("http://" + st.addr("127.0.0.1:9191") + "/metrics")
	if !strings.Contains(string(resp.Body), `tidepool_build_info{goversion=`) || !strings.Contains(string(resp.Body), `version="1.2.3"`) {
		t.Errorf("metrics lack build_info:\n%s", resp.Body)
	}

	// SIGHUP reloads: time_zone applies, http_listen needs a restart.
	hup := <-st.hup
	st.writeConfig("server:\n  http_listen: \":8282\"\n  metrics_listen: \"127.0.0.1:9191\"\n  time_zone: Europe/Paris\nauth:\n  session:\n    secret: hunter2-session-secret-that-is-long-enough\n")
	hup <- syscall.SIGHUP
	if err := st.logs.WaitFor(t.Context(), `"msg":"configuration reloaded"`); err != nil {
		t.Fatal(err)
	}
	logs := st.logs.String()
	if !strings.Contains(logs, `"applied":["server.time_zone"]`) || !strings.Contains(logs, `"needs_restart":["server.http_listen"]`) {
		t.Errorf("the reload log doesn't name the keys:\n%s", logs)
	}

	// A reload stores the declared templates and warns about template
	// names a declared permission set gives that no template has.
	st.writeConfig("server:\n  http_listen: \":8282\"\n  metrics_listen: \"127.0.0.1:9191\"\n  time_zone: Europe/Paris\nauth:\n  session:\n    secret: hunter2-session-secret-that-is-long-enough\n" +
		"templates:\n  - name: go\n    provider: docker\npermission_sets:\n  - name: builders\n    permissions:\n      templates: [go, python]\n")
	hup <- syscall.SIGHUP
	if err := st.logs.WaitFor(t.Context(), `names template \"python\"`); err != nil {
		t.Fatal(err)
	}
	if logs := st.logs.String(); !strings.Contains(logs, `names template \"python\"`) || strings.Contains(logs, `names template \"go\"`) ||
		!strings.Contains(logs, `the declared template \"go\" can't be used: provider: no provider is named \"docker\"`) {
		t.Errorf("the reload warnings:\n%s", logs)
	}

	// An invalid reload keeps the configuration in effect.
	st.writeConfig("server:\n  time_zone: Mars/Olympus\n")
	hup <- syscall.SIGHUP
	if err := st.logs.WaitFor(t.Context(), `"msg":"configuration reload failed`); err != nil {
		t.Fatal(err)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run after cancel = %v, want nil", err)
	}
	logs = st.logs.String()
	if strings.Contains(logs, "hunter2-session-secret-that-is-long-enough") {
		t.Errorf("the log holds a secret:\n%s", logs)
	}
	for _, want := range []string{`"msg":"starting tidepool"`, `"version":"1.2.3"`, `"msg":"stopped"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %s", want)
		}
	}
	if _, err := os.Stat(filepath.Join(st.dir, "data", "tidepool.db")); err != nil {
		t.Errorf("database file: %v", err)
	}
	if info, err := os.Stat(filepath.Join(st.dir, "data")); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("data directory: %v, mode %v; want 0700", err, info.Mode().Perm())
	}
}

func TestServerRunsJobQueue(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "")
	ran := make(chan string, 1)
	st.cmd.queueHook = func(q *jobs.Queue) {
		q.Register("test.ping", func(_ context.Context, j jobs.Job) error {
			var p struct{ Msg string }
			if err := j.Decode(&p); err != nil {
				return err
			}
			ran <- p.Msg
			return nil
		})
		if _, _, err := q.Enqueue(t.Context(), "test.ping", struct{ Msg string }{"pong"}); err != nil {
			t.Errorf("Enqueue: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- st.cmd.run(ctx) }()
	select {
	case msg := <-ran:
		if msg != "pong" {
			t.Errorf("handler got %q", msg)
		}
	case err := <-done:
		t.Fatalf("the server stopped before the job ran: %v", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run = %v, want nil", err)
	}
	logs := st.logs.String()
	for _, want := range []string{`"msg":"job queue started"`, `"msg":"job queue stopped"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %s", want)
		}
	}
	if JobsShutdownTimeout*2 > ShutdownTimeout {
		t.Errorf("a queue drain (2 x %v) outlasts ShutdownTimeout %v", JobsShutdownTimeout, ShutdownTimeout)
	}
}

func TestServerJobQueueFails(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "")
	st.cmd.queueHook = func(q *jobs.Queue) {
		// A queue runs once: running it here makes the server's Run fail.
		ended, cancel := context.WithCancel(t.Context())
		cancel()
		_ = q.Run(ended)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- st.cmd.run(ctx) }()
	st.nextListen(done)
	st.nextListen(done)
	cancel()
	if err := <-done; !errors.Is(err, jobs.ErrStarted) {
		t.Fatalf("run = %v, want the queue's error", err)
	}
}

func TestServerMetricsOff(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "server:\n  http_listen: \":8181\"\n  metrics_listen: \"off\"\n")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- st.cmd.run(ctx) }()
	if addr := st.nextListen(done); addr != ":8181" {
		t.Fatalf("listened on %q first", addr)
	}
	st.get("http://" + st.addr(":8181") + "/healthz")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// The agent listener comes after the HTTP one.
	if addr := <-st.listens; addr != ":8443" {
		t.Errorf("listened on %q second", addr)
	}
	// The SSH gateway's comes last.
	if addr := <-st.listens; addr != ":22" {
		t.Errorf("listened on %q third", addr)
	}
	if len(st.listens) != 0 || strings.Contains(st.logs.String(), `"listener":"metrics"`) {
		t.Error("metrics were served with metrics_listen off")
	}
}

// TestProviderKillDelayFitsShutdown checks a script told to stop is
// killed before a shutdown gives up on the job that called it.
func TestProviderKillDelayFitsShutdown(t *testing.T) {
	t.Parallel()
	if script.DefaultKillDelay >= JobsShutdownTimeout {
		t.Errorf("the kill delay %s doesn't fit in the jobs' %s", script.DefaultKillDelay, JobsShutdownTimeout)
	}
}

func TestProviderFactory(t *testing.T) {
	t.Parallel()
	made := ""
	f := providerFactory(
		func(config.Provider) (providers.Provider, error) { made = "script"; return nil, nil },
		func(config.Provider) (providers.Provider, error) { made = "opentofu"; return nil, nil })
	for _, typ := range []string{config.ProviderTypeOpenTofu, config.ProviderTypeScript} {
		if _, _ = f(config.Provider{Type: typ}); made != typ {
			t.Errorf("%s made %s", typ, made)
		}
	}
}

func TestServerStartupErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(st *serverTest)
		want  string
	}{
		{"missing config file", func(st *serverTest) { st.cmd.configPath = filepath.Join(st.dir, "missing.yml") }, "missing.yml"},
		{"invalid config", func(st *serverTest) { st.writeConfig("server:\n  time_zone: Mars/Olympus\n") }, "server.time_zone"},
		{"data dir is a file", func(st *serverTest) {
			if err := os.RemoveAll(filepath.Join(st.dir, "data")); err != nil {
				st.t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(st.dir, "data"), nil, 0o600); err != nil {
				st.t.Fatal(err)
			}
		}, "creating the data directory"},
		{"database path is a directory", func(st *serverTest) {
			st.remove(databaseFile)
			if err := os.MkdirAll(filepath.Join(st.dir, "data", "tidepool.db"), 0o700); err != nil {
				st.t.Fatal(err)
			}
		}, "store: opening database"},
		{"session secret can't be stored", func(st *serverTest) {
			st.breakTable("auth_secrets")
		}, "auth: loading the session secret"},
		{"bootstrap admin can't be created", func(st *serverTest) {
			st.writeConfig("auth:\n  bootstrap_admin: admin\n")
			st.breakTable("users")
		}, "users"},
		{"provider run directory can't be cleared", func(st *serverTest) {
			// Root removes files from a read-only folder, and no other
			// way makes os.RemoveAll fail on a path under the data
			// directory.
			if os.Geteuid() == 0 {
				st.t.Skip("root removes files from a read-only folder")
			}
			locked := filepath.Join(st.dir, "data", "provider-runs", "locked")
			if err := os.MkdirAll(filepath.Join(locked, "left"), 0o700); err != nil {
				st.t.Fatal(err)
			}
			if err := os.Chmod(locked, 0o500); err != nil {
				st.t.Fatal(err)
			}
			st.t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
		}, "clearing the provider run directory"},
		{"provider env key readable by others", func(st *serverTest) {
			key := providers.EnvKeyPath(filepath.Join(st.dir, "data"))
			if err := os.MkdirAll(filepath.Dir(key), 0o700); err != nil {
				st.t.Fatal(err)
			}
			if err := os.WriteFile(key, []byte("x\n"), 0o644); err != nil {
				st.t.Fatal(err)
			}
			if err := os.Chmod(key, 0o644); err != nil {
				st.t.Fatal(err)
			}
		}, "make it 0600"},
		{"provider env key missing with sealed values", func(st *serverTest) {
			st.exec(`INSERT INTO providers (id, name, type, script_path, env, created_at, updated_at)
				VALUES ('P1', 'aws', 'script', 'aws.sh', 'v1:sealed', 0, 0)`)
		}, "provider-env.key is missing"},
		{"tofu state key missing with encrypted states", func(st *serverTest) {
			st.exec(`INSERT INTO provider_state (resource_key, kind, state, updated_at)
				VALUES ('P1/vm:1', 'tofu', '{"encrypted_data":"x"}', 0)`)
		}, "tofu-state.key is missing"},
		{"tofu state key invalid", func(st *serverTest) {
			st.cmd.lookupEnv = func(k string) (string, bool) { return "short", k == "TIDEPOOL_TOFU_STATE_KEY" }
		}, "TIDEPOOL_TOFU_STATE_KEY must be 32 bytes"},
		{"tofu states can't be read", func(st *serverTest) {
			st.exec(`ALTER TABLE provider_state RENAME TO gone`)
		}, "checking for encrypted OpenTofu states"},
		{"tofu locks can't be released", func(st *serverTest) {
			st.exec(`INSERT INTO provider_state (resource_key, kind, lock_id, updated_at) VALUES ('P1/vm:1', 'tofu', 'L', 0)`)
			st.exec(`CREATE TRIGGER broken BEFORE UPDATE ON provider_state BEGIN SELECT RAISE(ABORT, 'broken'); END`)
		}, "releasing OpenTofu state locks"},
		{"providers can't be read", func(st *serverTest) {
			st.exec(`ALTER TABLE providers RENAME TO gone`)
		}, "providers: checking for stored variables"},
		{"http listen fails", func(st *serverTest) {
			st.cmd.listen = func(string, string) (net.Listener, error) { return nil, errors.New("address in use") }
		}, "listening on server.http_listen: address in use"},
		{"agent listen fails", func(st *serverTest) {
			real := st.cmd.listen
			st.cmd.listen = func(network, addr string) (net.Listener, error) {
				if addr == ":8443" {
					return nil, errors.New("address in use")
				}
				return real(network, addr)
			}
		}, "listening on server.agent_listen: address in use"},
		{"ssh listen fails", func(st *serverTest) {
			real := st.cmd.listen
			st.cmd.listen = func(network, addr string) (net.Listener, error) {
				if addr == ":22" {
					return nil, errors.New("address in use")
				}
				return real(network, addr)
			}
		}, "listening on server.ssh_listen: address in use"},
		{"gateway stops serving", func(st *serverTest) {
			real := st.cmd.listen
			st.cmd.listen = func(network, addr string) (net.Listener, error) {
				ln, err := real(network, addr)
				if addr == ":22" && err == nil {
					// The gateway's listener fails at its first
					// Accept, so the server stops with its error.
					_ = ln.Close()
				}
				return ln, err
			}
		}, "gateway: "},
		{"gateway host key missing while in use", func(st *serverTest) {
			st.remove("keys", pki.GatewayHostKey)
			st.exec(`INSERT INTO pki_keys (name, generation, file, fingerprint, state, created_at) VALUES ('gateway-host.key', 1, 'gateway-host.key', 'ab', 'active', '2026-12-17 12:00:00+00:00')`)
		}, "gateway-host.key is missing"},
		{"ssh ca missing while in use", func(st *serverTest) {
			st.remove("keys", pki.SSHCAKey)
			st.exec(`INSERT INTO pki_keys (name, generation, file, fingerprint, state, created_at) VALUES ('ssh-ca.key', 1, 'ssh-ca.key', 'ab', 'active', '2026-12-17 12:00:00+00:00')`)
		}, "ssh-ca.key is missing"},
		{"metrics listen fails", func(st *serverTest) {
			real := st.cmd.listen
			st.cmd.listen = func(network, addr string) (net.Listener, error) {
				if addr == "127.0.0.1:9464" {
					return nil, errors.New("address in use")
				}
				return real(network, addr)
			}
		}, "listening on server.metrics_listen: address in use"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			st := newServerTest(t, "")
			tt.setup(st)
			// A setup that doesn't break startup leaves the server
			// running: stop it so the case fails instead of hanging.
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			err := st.cmd.run(ctx)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("run = %v, want an error containing %q", err, tt.want)
			}
		})
	}
}

func TestServerRun(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "")
	ui := cli.NewMockUi()
	ctx, cancel := context.WithCancel(t.Context())
	st.cmd.Context = ctx
	st.cmd.Ui = ui
	done := make(chan error, 1)
	code := 0
	go func() {
		code = st.cmd.Run([]string{"--debug", "--config", st.config})
		done <- fmt.Errorf("exit code %d", code)
	}()
	st.nextListen(done)
	st.nextListen(done)
	st.get("http://" + st.addr(":8080") + "/healthz")
	cancel()
	if err := <-done; code != 0 {
		t.Fatalf("Run: %v, want exit code 0; stderr: %s", err, ui.ErrorWriter)
	}

	bad := newServerTest(t, "")
	ui = cli.NewMockUi()
	bad.cmd.Ui = ui
	if code := bad.cmd.Run([]string{"--config", filepath.Join(bad.dir, "missing.yml")}); code != 1 {
		t.Errorf("Run with a missing file = %d, want 1", code)
	}
	if !strings.Contains(ui.ErrorWriter.String(), "missing.yml") {
		t.Errorf("stderr = %q", ui.ErrorWriter)
	}
}

func TestServerCommandText(t *testing.T) {
	t.Parallel()
	c := &ServerCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}
	if c.Synopsis() == "" || !strings.Contains(c.Help(), "--config") || len(c.Examples()) == 0 || len(c.Arguments()) != 0 {
		t.Error("server command help is incomplete")
	}
	if c.AutocompleteArgs() != nil || c.AutocompleteFlags()["--config"] == nil {
		t.Error("server command completion is incomplete")
	}
	if !strings.Contains(c.Help(), "TIDEPOOL_CONFIG") {
		t.Errorf("help doesn't name TIDEPOOL_CONFIG:\n%s", c.Help())
	}
}

func TestServerDefaults(t *testing.T) {
	t.Parallel()
	c := &ServerCommand{}
	c.defaults()
	if c.stdout != os.Stdout || c.lookupEnv == nil || c.listen == nil || c.notify == nil || c.clock == nil {
		t.Errorf("defaults left a seam unset: %+v", c)
	}
	if ShutdownTimeout >= command.DefaultGracePeriod {
		t.Errorf("ShutdownTimeout %v is not shorter than the grace period %v", ShutdownTimeout, command.DefaultGracePeriod)
	}
}

// TestServerAgentBinariesFail refuses to start with an agent binary it
// can't serve.
func TestServerAgentBinariesFail(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "")
	bins := t.TempDir()
	_ = os.MkdirAll(filepath.Join(bins, "linux", "amd64", "tidepool"), 0o755)
	st.cmd.lookupEnv = func(k string) (string, bool) {
		if k == "TIDEPOOL_AGENT_BINARIES_DIR" {
			return bins, true
		}
		return "", false
	}
	if err := st.cmd.run(t.Context()); err == nil || !strings.Contains(err.Error(), "agent binaries") {
		t.Fatalf("run = %v", err)
	}
}

// TestHostKeyChanged: a change of a registered host's pinned keys has its
// connections checked again; a server's doesn't.
func TestHostKeyChanged(t *testing.T) {
	t.Parallel()
	hub := tunnel.NewTunnelHub(tunnel.RegistryOptions{Logger: slog.New(slog.DiscardHandler)})
	defer hub.Close()
	var checked []string
	changed := hostKeyChanged(t.Context(), func(id string) { checked = append(checked, id) }, hub, clock.New(), slog.New(slog.DiscardHandler))
	changed(pki.Identity{Kind: pki.KindVM, ID: "v1"})
	changed(pki.Identity{Kind: pki.KindHost, ID: "h1"})
	if !slices.Equal(checked, []string{"h1"}) {
		t.Errorf("checked %q", checked)
	}
}
