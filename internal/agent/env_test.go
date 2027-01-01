package agent

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/agentbin"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/metrics"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/tunnel/tunnelapi"
)

var vm1 = pki.Identity{Kind: pki.KindVM, ID: "vm1"}

// env is the control server's agent listener, served as the server
// serves it: real TLS with the TLS CA, the agent gate, the enrollment
// routes and the tunnel, within the listener's connection limits.
type env struct {
	st      *store.Store
	rec     *audit.Recorder
	clock   *clock.Fake
	pki     *pki.PKI
	svc     *enroll.Service
	hub     *tunnel.Hub
	url     string
	logs    *logtest.Buffer
	agentLg *logtest.Buffer

	mu    sync.Mutex
	token string
	// version is the control server's version, named on each answer
	// when set; binary serves GET /agent/binary.
	version string
	binary  http.Handler
	// failRenew answers renewals 500, as a server that fails does.
	failRenew bool
	// gone answers for hostGone.
	gone func(id string, did *enroll.Cleanup) (bool, bool, error)
	// renewals are the times, on the clock, the server got renewals.
	renewals []time.Time
	// planStatus and plan answer GET /agent/bootstrap: 404
	// unknown_server when planStatus is 0, as for an agent of no server.
	planStatus int
	plan       string
	// seed answers GET /agent/home-seed and its archives, 404 when nil.
	seed *seedArchive
	// dotfiles answers GET /agent/dotfiles, 404 when nil.
	dotfiles *gen.AgentDotfiles
	// syncPush answers GET /agent/sync, 404 when empty.
	syncPush string
	// names answers POST /agent/host-names; a failure when nil.
	names func(gen.AgentHostNames) (bool, error)
	// direct hears POST /agent/host-direct.
	direct func(gen.AgentHostDirect)
	// messages are the control messages the agents sent, each its type
	// and body.
	messages []message
}

type message struct {
	typ  string
	body string
}

// setPlan sets the answer to GET /agent/bootstrap.
func (e *env) setPlan(status int, body string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.planStatus, e.plan = status, body
}

// setPlanOf has GET /agent/bootstrap answer with p.
func (e *env) setPlanOf(t *testing.T, p gen.AgentBootstrap) {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	e.setPlan(http.StatusOK, string(b))
}

// sent are the messages of type typ the agents sent.
func (e *env) sent(typ string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, m := range e.messages {
		if m.typ == typ {
			out = append(out, m.body)
		}
	}
	return out
}

// ended is the first result of the bootstrap run named that the agents
// sent, nil before there is one. How many results there are says nothing:
// a run that made the account has the plan read again, and its result is
// sent once more when that plan still names it.
func (e *env) ended(t *testing.T, run string) *gen.AgentBootstrapMessage {
	t.Helper()
	for _, b := range e.sent(tunnel.MessageBootstrap) {
		if r := result(t, b); r.Run == run {
			return &r
		}
	}
	return nil
}

// record keeps messages of type typ.
func (e *env) record(typ string) tunnel.MessageType {
	return tunnel.MessageType{MaxBody: tunnel.MaxStepBody, Handle: func(_ context.Context, _ pki.Identity, body json.RawMessage) error {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.messages = append(e.messages, message{typ: typ, body: string(body)})
		return nil
	}}
}

func (e *env) failRenewals(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		fail := e.failRenew
		if r.URL.Path == "/agent/renew" {
			e.renewals = append(e.renewals, e.clock.Now())
		}
		e.mu.Unlock()
		if fail && r.URL.Path == "/agent/renew" {
			server.WriteError(w, http.StatusInternalServerError, "internal_error", "failed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// versionHeader names e.version on each answer, as the control server
// names its own.
func (e *env) versionHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		v := e.version
		e.mu.Unlock()
		if v != "" {
			w.Header().Set(agentbin.HeaderVersion, v)
		}
		next.ServeHTTP(w, r)
	})
}

// serveBinaries has the server name version and serve, signed with
// signer (the TLS CA's key when nil), each architecture's binary
// holding data.
func (e *env) serveBinaries(t *testing.T, version string, signer crypto.Signer, data map[string]string) *agentbin.Store {
	t.Helper()
	dir := t.TempDir()
	for arch, d := range data {
		p := filepath.Join(dir, "linux", arch, "tidepool")
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(d), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if signer == nil {
		signer = e.pki.BinarySigner()
	}
	st, err := agentbin.Load(agentbin.Options{Dir: dir, Version: version, Signer: signer, Logger: slog.New(slog.NewJSONHandler(e.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	agentbin.MountAgent(agentbin.HandlerOptions{Store: st, Key: func(*http.Request) string { return "" }})(r)
	e.mu.Lock()
	e.version, e.binary = version, r
	e.mu.Unlock()
	return st
}

// hostGone answers for a host's agent that asks whether it is deregistered:
// as gone says, or no one is.
func (e *env) hostGone(id string, did *enroll.Cleanup) (removeHomes, gone bool, err error) {
	e.mu.Lock()
	f := e.gone
	e.mu.Unlock()
	if f == nil {
		return false, false, nil
	}
	return f(id, did)
}

// deregister has the control server say that the host is deregistered, and
// returns what its agent said it undid.
func (e *env) deregister(t *testing.T, id string, removeHomes bool) func() *enroll.Cleanup {
	t.Helper()
	var said *enroll.Cleanup
	e.mu.Lock()
	e.gone = func(host string, did *enroll.Cleanup) (bool, bool, error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if host == id && did != nil {
			said = did
		}
		return removeHomes, host == id, nil
	}
	e.mu.Unlock()
	if _, err := e.svc.RevokeAgent(audit.WithActor(t.Context(), audit.System), pki.Identity{Kind: pki.KindHost, ID: id}, "host_deregistered"); err != nil {
		t.Fatal(err)
	}
	return func() *enroll.Cleanup {
		e.mu.Lock()
		defer e.mu.Unlock()
		return said
	}
}

// renewedAt returns the times the server got renewals.
func (e *env) renewedAt() []time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.renewals)
}

func (e *env) setFailRenew(v bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.failRenew = v
}

// newEnv starts the server. The clock starts now, since TLS checks the
// certificates' validity against it on both sides.
func newEnv(t *testing.T, limits server.AgentLimits) *env {
	t.Helper()
	return newEnvWith(t, limits, tunnel.RegistryOptions{})
}

// newEnvWith is newEnv with the hub's options, its clock and logger
// aside.
func newEnvWith(t *testing.T, limits server.AgentLimits, ro tunnel.RegistryOptions) *env {
	t.Helper()
	e := &env{st: storetest.New(t), clock: clock.NewFake(time.Now().Truncate(time.Second)), logs: &logtest.Buffer{},
		agentLg: &logtest.Buffer{}}
	logger := slog.New(slog.NewJSONHandler(e.logs, nil))
	e.rec = audit.New(audit.Options{Store: e.st, Clock: e.clock, Logger: logger})
	var err error
	e.pki, err = pki.Load(t.Context(), pki.Options{Source: pkitest.Keys(t), Store: e.st, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	ro.Clock, ro.Logger = e.clock, logger
	e.hub = tunnel.NewTunnelHub(ro)
	e.svc = enroll.New(enroll.Options{Store: e.st, Recorder: e.rec, PKI: e.pki, Clock: e.clock, Logger: logger, Revoked: e.hub.Revoked,
		Hosts: hostsByName{}, HostGone: func(_ context.Context, id string, _ time.Time, did *enroll.Cleanup) (bool, bool, error) {
			return e.hostGone(id, did)
		}})
	cfg := config.Default()
	authSvc, err := auth.New(t.Context(), auth.Options{Store: e.st, Recorder: e.rec, Config: func() *config.Config { return cfg },
		Clock: e.clock, Logger: logger, HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	srv := server.New(server.Options{Config: func() *config.Config { return cfg }, Logger: logger, Clock: e.clock,
		Registry: metrics.NewRegistry("test"),
		AgentMiddleware: []func(http.Handler) http.Handler{
			e.failRenewals,
			e.versionHeader,
			e.rec.Middleware(audit.MiddlewareOptions{
				ClientIP:  func(r *http.Request) string { return server.ClientIP(r, config.AuthProxy{}) },
				RequestID: server.RequestID,
			}),
			authSvc.AgentGate(enrollapi.Authenticator(e.svc)),
		},
		MountAgent: enrollapi.Mount(enrollapi.Options{Service: e.svc, Logger: logger, Clock: e.clock}),
		MountAgentStreams: func(r chi.Router) {
			tunnelapi.Mount(tunnelapi.Options{Service: e.svc, Hub: e.hub, Recorder: e.rec, Logger: logger,
				Messages: map[string]tunnel.MessageType{tunnel.MessageStep: e.record(tunnel.MessageStep),
					tunnel.MessageBootstrap: e.record(tunnel.MessageBootstrap), tunnel.MessageHeartbeat: e.record(tunnel.MessageHeartbeat),
					tunnel.MessageHostKeys: e.record(tunnel.MessageHostKeys), tunnel.MessageDotfiles: e.record(tunnel.MessageDotfiles), tunnel.MessageHostTrust: e.record(tunnel.MessageHostTrust),
					tunnel.MessageHostEnforcement: e.record(tunnel.MessageHostEnforcement),
					tunnel.MessageSecrets:         e.record(tunnel.MessageSecrets)}})(r)
			r.Get("/agent/bootstrap", func(w http.ResponseWriter, r *http.Request) {
				e.mu.Lock()
				status, body := e.planStatus, e.plan
				e.mu.Unlock()
				if status == 0 {
					server.WriteError(w, http.StatusNotFound, "unknown_server", "none")
					return
				}
				w.WriteHeader(status)
				_, _ = w.Write([]byte(body))
			})
			r.Post("/agent/host-names", func(w http.ResponseWriter, r *http.Request) {
				var body gen.AgentHostNames
				_ = json.NewDecoder(r.Body).Decode(&body)
				e.mu.Lock()
				names := e.names
				e.mu.Unlock()
				ok, err := false, errors.New("no answer")
				if names != nil {
					ok, err = names(body)
				}
				if err != nil {
					server.WriteError(w, http.StatusBadGateway, "host_unanswered", err.Error())
					return
				}
				server.WriteJSON(w, http.StatusOK, gen.AgentHostNamesAnswer{Accepted: ok})
			})
			r.Post("/agent/host-direct", func(w http.ResponseWriter, r *http.Request) {
				var body gen.AgentHostDirect
				_ = json.NewDecoder(r.Body).Decode(&body)
				e.mu.Lock()
				direct := e.direct
				e.mu.Unlock()
				if direct != nil {
					direct(body)
				}
				w.WriteHeader(http.StatusNoContent)
			})
			r.Get("/agent/sync", func(w http.ResponseWriter, _ *http.Request) {
				e.mu.Lock()
				body := e.syncPush
				e.mu.Unlock()
				if body == "" {
					server.WriteError(w, http.StatusNotFound, "not_found", "none")
					return
				}
				_, _ = w.Write([]byte(body))
			})
			r.Post("/agent/sync/lease", func(w http.ResponseWriter, _ *http.Request) {
				server.WriteJSON(w, http.StatusOK, gen.AgentSyncLease{Role: gen.AgentSyncLeaseRoleWriter, Ready: true})
			})
			r.Post("/agent/sync/report", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
			r.Get("/agent/home-seed", func(w http.ResponseWriter, r *http.Request) {
				e.mu.Lock()
				s := e.seed
				e.mu.Unlock()
				if s == nil {
					server.WriteError(w, http.StatusNotFound, "unknown_server", "none")
					return
				}
				server.WriteJSON(w, http.StatusOK, s.AgentHomeSeed)
			})
			r.Get("/agent/dotfiles", func(w http.ResponseWriter, r *http.Request) {
				e.mu.Lock()
				d := e.dotfiles
				e.mu.Unlock()
				if d == nil {
					server.WriteError(w, http.StatusNotFound, "unknown_server", "none")
					return
				}
				server.WriteJSON(w, http.StatusOK, d)
			})
			r.Get("/agent/home-seed/archives/{id}", func(w http.ResponseWriter, r *http.Request) {
				e.mu.Lock()
				s := e.seed
				e.mu.Unlock()
				data, ok := []byte(nil), false
				if s != nil {
					data, ok = s.data[chi.URLParam(r, "id")]
				}
				if !ok {
					server.WriteError(w, http.StatusNotFound, "not_found", "none")
					return
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(data)
			})
			r.Post("/agent/identity-token", func(w http.ResponseWriter, r *http.Request) {
				var in gen.AgentIdentityTokenRequest
				if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Store == "unknown" {
					server.WriteError(w, http.StatusNotFound, "unknown_store", "none")
					return
				}
				server.WriteJSON(w, http.StatusOK, gen.AgentIdentityToken{Token: "token-for-" + in.Store})
			})
			r.Post("/agent/store-session", func(w http.ResponseWriter, r *http.Request) {
				var in gen.AgentIdentityTokenRequest
				if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Store != "stored" {
					server.WriteError(w, http.StatusNotFound, "unknown_store", "none")
					return
				}
				tok := "session-for-" + in.Store
				server.WriteJSON(w, http.StatusOK, gen.AgentStoreSession{Kind: gen.AgentStoreSessionKindVaultToken, Token: &tok,
					ExpiresAt: time.Unix(1700000600, 0).UTC()})
			})
			r.Get("/agent/binary", func(w http.ResponseWriter, r *http.Request) {
				e.mu.Lock()
				h := e.binary
				e.mu.Unlock()
				if h == nil {
					server.WriteError(w, http.StatusNotFound, "agent_unavailable", "none")
					return
				}
				h.ServeHTTP(w, r)
			})
		},
	})
	agentTLS, err := e.pki.AgentTLSConfig("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ls := server.Listeners{HTTP: listen(t), Agent: listen(t), AgentTLS: agentTLS, AgentLimits: limits}
	e.url = "https://" + ls.Agent.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ls, time.Second) }()
	t.Cleanup(func() {
		e.hub.Close()
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return e
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// newToken makes a join token for vm1 and has the agent read it.
func (e *env) newToken(t *testing.T) {
	t.Helper()
	v, _, err := e.svc.CreateToken(audit.WithActor(t.Context(), audit.Actor{Kind: audit.KindSystem}),
		enroll.NewToken{Kind: pki.KindVM, TargetID: vm1.ID})
	if err != nil {
		t.Fatal(err)
	}
	e.setToken(v)
}

func (e *env) setToken(v string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.token = v
}

func (e *env) joinToken() (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.token, nil
}

// newAgent returns an agent of vm1 keeping its state in dir, on a fake
// machine.
func (e *env) newAgent(t *testing.T, dir string) *Agent {
	t.Helper()
	m := agenttest.New(t)
	return e.newAgentOn(t, dir, HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
}

// newAgentOn returns an agent of vm1 keeping its state in dir, on sys.
func (e *env) newAgentOn(t *testing.T, dir string, sys System) *Agent {
	t.Helper()
	a, err := New(Options{URL: e.url + "/", CAPEM: e.pki.TLSCAPEM(), StateDir: dir, JoinToken: e.joinToken, Version: "test",
		Backoff: Backoff{Min: time.Second, Max: time.Minute, Rand: func() float64 { return 0 }},
		Clock:   e.clock, Logger: slog.New(slog.NewJSONHandler(e.agentLg, nil)), System: sys,
		DirectSocket: filepath.Join(shortDir(t), "s.sock")})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// run runs a until the test ends or stop is called.
func run(t *testing.T, a *Agent) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Run = %v", err)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// eventually waits for cond, which the agent's goroutines make true.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// tunnelSerial waits for vm1's tunnel and returns its serial.
func (e *env) tunnelSerial(t *testing.T, not string) string {
	t.Helper()
	var serial string
	eventually(t, "a tunnel", func() bool {
		tn, ok := e.hub.Get(vm1)
		if ok && tn.Serial != not {
			serial = tn.Serial
		}
		return serial != ""
	})
	return serial
}

// audited returns the audit log's actions and outcomes.
func (e *env) audited(t *testing.T) string {
	t.Helper()
	e.rec.Flush()
	rows, err := e.st.ReadDB().QueryContext(t.Context(), `SELECT action || ' ' || outcome FROM audit_events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

// advanceUntil moves the fake clock on by step at each look until cond
// holds, for an agent waiting out its backoff. It moves the clock on while the
// agent is busy too, by any number of steps on a slow machine: past a join
// token's 15 minutes, or the 12 hours after which the agent renews its
// certificate and opens its tunnel again. A test that this breaks moves the
// clock itself.
func (e *env) advanceUntil(t *testing.T, what string, step time.Duration, cond func() bool) {
	t.Helper()
	eventually(t, what, func() bool {
		if cond() {
			return true
		}
		e.clock.Advance(step)
		return false
	})
}
