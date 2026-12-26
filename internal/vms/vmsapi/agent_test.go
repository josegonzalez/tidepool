package vmsapi_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/tunnel/tunnelapi"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// agentEnv serves GET /agent/bootstrap on the agent listener as
// commands/server.go does, behind the audit log and the agent gate, over
// real TLS.
type agentEnv struct {
	*vmstest.Env
	url  string
	api  *apitest.Validator
	logs *logtest.Buffer
	// hub holds the tunnels of the servers' agents, and homes is the
	// object storage syncServer sets up.
	hub   *tunnel.Hub
	homes *objstoretest.Fake
	// fwd answers the Forwarding hook, and direct the DirectAllowed
	// hook.
	fwd    func(userID string) (bool, bool, error)
	direct func(userID string) (bool, error)
}

// newAgentEnv makes the env; burst, when given, is the sync routes'
// burst and their listing burst, smaller than the real ones.
func newAgentEnv(t *testing.T, burst ...int) *agentEnv {
	t.Helper()
	so := vmsapi.SyncOptions{}
	if len(burst) > 0 {
		so.Burst, so.ListBurst = burst[0], burst[0]
	}
	e := &agentEnv{Env: vmstest.New(t, nil), api: apitest.New(t), logs: &logtest.Buffer{}}
	logger := slog.New(slog.NewJSONHandler(e.logs, nil))
	e.hub = tunnel.NewTunnelHub(tunnel.RegistryOptions{Clock: e.Clock, Logger: logger})
	t.Cleanup(e.hub.Close)
	messages := vmsapi.AgentMessages(e.Service)
	messages[tunnel.MessageHostKeys] = tunnel.MessageType{Handle: func(context.Context, pki.Identity, json.RawMessage) error { return nil }}
	cfg := config.Default()
	authSvc, err := auth.New(t.Context(), auth.Options{Store: e.Store, Recorder: e.Recorder, Config: func() *config.Config { return cfg },
		Clock: e.Clock, Logger: logger, HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	srv := server.New(server.Options{Config: func() *config.Config { return cfg }, Logger: logger, Clock: e.Clock,
		Registry: prometheus.NewRegistry(),
		AgentMiddleware: []func(http.Handler) http.Handler{
			e.Recorder.Middleware(audit.MiddlewareOptions{
				ClientIP:  func(r *http.Request) string { return server.ClientIP(r, config.AuthProxy{}) },
				RequestID: server.RequestID,
			}),
			authSvc.AgentGate(enrollapi.Authenticator(e.Enroll)),
		},
		MountAgent: func(r chi.Router) {
			enrollapi.Mount(enrollapi.Options{Service: e.Enroll, Logger: logger, Clock: e.Clock})(r)
			vmsapi.MountAgent(vmsapi.AgentOptions{Service: e.Service, Logger: logger, Trust: func() ([]string, []byte) {
				return e.PKI.SSHCAPublicKeys(), e.PKI.TLSCAPEM()
			}, Forwarding: func(_ context.Context, userID string) (bool, bool, error) {
				if e.fwd == nil {
					return false, false, nil
				}
				return e.fwd(userID)
			}, DirectAllowed: func(_ context.Context, userID string) (bool, error) {
				if e.direct == nil {
					return true, nil
				}
				return e.direct(userID)
			}})(r)
			so.Service, so.Clock, so.Logger = e.Service, e.Clock, logger
			vmsapi.MountSync(so)(r)
		},
		MountAgentStreams: tunnelapi.Mount(tunnelapi.Options{Service: e.Enroll, Hub: e.hub, Recorder: e.Recorder, Logger: logger, Messages: messages}),
	})
	ts := httptest.NewUnstartedServer(srv.AgentHandler())
	tlsCfg, err := e.PKI.AgentTLSConfig("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ts.Listener = tls.NewListener(ts.Listener, tlsCfg)
	ts.Start()
	t.Cleanup(ts.Close)
	e.url = strings.Replace(ts.URL, "http://", "https://", 1)
	return e
}

func agentKey(t *testing.T) (*ecdsa.PrivateKey, *x509.CertificateRequest) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return k, csr
}

func (e *agentEnv) client(k *ecdsa.PrivateKey, certPEM []byte) *http.Client {
	b, _ := pem.Decode(certPEM)
	cfg := &tls.Config{RootCAs: e.PKI.CertPool(), MinVersion: tls.VersionTLS13, Time: e.Clock.Now,
		Certificates: []tls.Certificate{{Certificate: [][]byte{b.Bytes}, PrivateKey: k}}}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}

// agent joins as the server and returns a client with its certificate.
func (e *agentEnv) agent(t *testing.T, id string) *http.Client {
	t.Helper()
	tok, _, err := e.Enroll.CreateToken(audit.WithActor(context.Background(), audit.System), enroll.NewToken{Kind: pki.KindVM, TargetID: id})
	if err != nil {
		t.Fatal(err)
	}
	k, csr := agentKey(t)
	en, err := e.Enroll.Join(t.Context(), tok, csr)
	if err != nil {
		t.Fatal(err)
	}
	return e.client(k, en.Cert.PEM)
}

func (e *agentEnv) bootstrap(t *testing.T, c *http.Client) apitest.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, e.url+"/agent/bootstrap", nil)
	return e.api.Send(t, c, req)
}

func (e *agentEnv) server(t *testing.T) vms.VM { t.Helper(); return e.serverOf(t, "") }

// serverOf makes a server of the template and takes it to bootstrapping.
func (e *agentEnv) serverOf(t *testing.T, template string) vms.VM {
	t.Helper()
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Template: template})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	return v
}

func TestAgentBootstrapDirectAccess(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	e.CreateTemplate("direct", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"network": {"direct_access": true}, "recording": "off"}`)
	if _, err := e.Store.DB().Exec(`INSERT INTO ssh_keys (id, user_id, public_key, fingerprint, created_at) VALUES ('k1', ?, 'ssh-ed25519 AAAAx', 'SHA256:x', ?)`,
		vmstest.Ada, e.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Template: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	c := e.agent(t, v.ID)
	var asked string
	e.fwd = func(id string) (bool, bool, error) { asked = id; return true, false, nil }
	var p gen.AgentBootstrap
	resp := e.bootstrap(t, c)
	if json.Unmarshal(resp.Body, &p) != nil || p.DirectKeys == nil || len(*p.DirectKeys) != 1 || p.Recording == nil ||
		*p.Recording != gen.AgentBootstrapRecordingOff || !*p.DirectPortForwarding || *p.DirectAgentForwarding || asked != vmstest.Ada {
		t.Fatalf("plan = %s", resp.Body)
	}
	// Permissions that can't be read fail the request: the agent keeps
	// its last plan and asks again.
	e.fwd = func(string) (bool, bool, error) { return true, true, errors.New("down") }
	if resp = e.bootstrap(t, c); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("forwarding failed = %d %s", resp.StatusCode, resp.Body)
	}
	e.fwd = nil
	// An owner whose proxy sign-in is stale gets no keys; one whose state
	// can't be read fails the request.
	e.direct = func(string) (bool, error) { return false, nil }
	resp = e.bootstrap(t, c)
	p = gen.AgentBootstrap{}
	if json.Unmarshal(resp.Body, &p) != nil || p.DirectKeys == nil || len(*p.DirectKeys) != 0 {
		t.Errorf("not allowed = %s", resp.Body)
	}
	e.direct = func(string) (bool, error) { return true, errors.New("down") }
	if resp = e.bootstrap(t, c); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("allowed failed = %d %s", resp.StatusCode, resp.Body)
	}
	e.direct = nil
	// A server without direct access has no keys, and says nothing of
	// forwarding; an unknown policy records output.
	w, wjob, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Template: "go-dev"})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(wjob)
	resp = e.bootstrap(t, e.agent(t, w.ID))
	p = gen.AgentBootstrap{}
	if json.Unmarshal(resp.Body, &p) != nil || p.DirectKeys == nil || len(*p.DirectKeys) != 0 || p.DirectPortForwarding != nil {
		t.Errorf("no direct access = %s", resp.Body)
	}
	if out := vmsapi.PlanJSON(vms.Plan{Recording: "loud"}); *out.Recording != gen.AgentBootstrapRecordingOutput {
		t.Errorf("unknown policy = %v", *out.Recording)
	}
	// The owner's login shell, absent for the default (§7.9.2).
	if out := vmsapi.AccountJSON(vms.Account{Login: "ada", Shell: "zsh"}); out.Shell == nil || *out.Shell != "zsh" {
		t.Errorf("shell = %v", out.Shell)
	}
	if out := vmsapi.AccountJSON(vms.Account{Login: "ada"}); out.Shell != nil {
		t.Errorf("default shell = %v", *out.Shell)
	}
}

func TestAgentBootstrapRoute(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	v := e.server(t)
	resp := e.bootstrap(t, e.agent(t, v.ID))
	var p gen.AgentBootstrap
	if resp.StatusCode != http.StatusOK || json.Unmarshal(resp.Body, &p) != nil || !p.Bootstrap || p.Run == nil ||
		p.Account.Login != "ada" || p.Account.Principal != "tidepool:"+v.ID+":ada" || !p.Account.Sudo || len(p.Steps) != 2 ||
		p.Heartbeat.IntervalSeconds != 30 || len(p.Heartbeat.Signals) != 4 || p.Attempts != 5 || p.BackoffSeconds != 15 ||
		p.Offline == nil || p.Offline.GraceSeconds != 6*3600 || p.Offline.Action != gen.AgentOfflinePlanActionStop ||
		resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("bootstrap = %d %s", resp.StatusCode, resp.Body)
	}
	// A server that is gone has no plan.
	if _, _, err := e.Service.Terminate(e.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	w := e.server(t)
	c := e.agent(t, w.ID)
	e.Store.DB().Exec(`UPDATE vms SET state = 'terminating' WHERE id = ?`, w.ID) //nolint:errcheck
	if resp := e.bootstrap(t, c); resp.StatusCode != http.StatusNotFound || !strings.Contains(string(resp.Body), "unknown_server") {
		t.Errorf("terminating = %d %s", resp.StatusCode, resp.Body)
	}
	// A broken store answers 500.
	x := e.server(t)
	cx := e.agent(t, x.ID)
	e.Store.DB().Exec(`UPDATE vms SET template_version = 99 WHERE id = ?`, x.ID) //nolint:errcheck
	if resp := e.bootstrap(t, cx); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("broken = %d %s", resp.StatusCode, resp.Body)
	}
	// A host's agent isn't a server's.
	k, csr := agentKey(t)
	hc, err := e.PKI.IssueAgent(pki.Identity{Kind: pki.KindHost, ID: "h1"}, csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Store.DB().Exec(`INSERT INTO agent_certs (serial, agent_kind, agent_id, not_before, not_after, issued_at)
		VALUES (?, 'host', 'h1', ?, ?, ?)`, hc.Serial, hc.NotBefore, hc.NotAfter, e.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	if resp := e.bootstrap(t, e.client(k, hc.PEM)); resp.StatusCode != http.StatusForbidden || !strings.Contains(string(resp.Body), "not_a_server") {
		t.Errorf("host = %d %s", resp.StatusCode, resp.Body)
	}
}

// TestAgentBootstrapNamesTheTrustedKeys: the plan names the SSH CA's
// keys and the TLS CA bundle as they are now, so a rotation (§8.7.4)
// reaches agents with their next plan.
func TestAgentBootstrapNamesTheTrustedKeys(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	c := e.agent(t, e.server(t).ID)
	read := func() gen.AgentBootstrap {
		t.Helper()
		var p gen.AgentBootstrap
		if resp := e.bootstrap(t, c); resp.StatusCode != http.StatusOK || json.Unmarshal(resp.Body, &p) != nil {
			t.Fatalf("bootstrap = %d %s", resp.StatusCode, resp.Body)
		}
		return p
	}
	p := read()
	if len(p.SshCaKeys) != 1 || p.SshCaKey != p.SshCaKeys[0] || p.CaBundle != string(e.PKI.TLSCAPEM()) {
		t.Fatalf("plan before a rotation = %+v", p)
	}
	if _, err := e.PKI.Rotate(t.Context(), pki.SSHCAKey, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.PKI.Rotate(t.Context(), pki.TLSCAKey, false); err != nil {
		t.Fatal(err)
	}
	p = read()
	if len(p.SshCaKeys) != 2 || p.SshCaKey != p.SshCaKeys[0] || strings.Count(p.CaBundle, "BEGIN CERTIFICATE") != 2 {
		t.Errorf("plan during a rotation = %+v", p)
	}
	// Without Trust the plan names the service's one key.
	if got := vmsapi.PlanJSON(vms.Plan{CAKey: "k"}); len(got.SshCaKeys) != 1 || got.SshCaKeys[0] != "k" || got.CaBundle != "" {
		t.Errorf("PlanJSON = %+v", got)
	}
}

// TestPlanJSONRoundsUp: a wait of part of a second is sent as a whole
// second, not none.
func TestPlanJSONRoundsUp(t *testing.T) {
	t.Parallel()
	p := vmsapi.PlanJSON(vms.Plan{Backoff: 1500 * time.Millisecond, Heartbeat: vms.HeartbeatPlan{Interval: 30 * time.Second,
		Window: 100 * time.Millisecond}})
	if p.BackoffSeconds != 2 || p.Heartbeat.IntervalSeconds != 30 || p.Heartbeat.WindowSeconds != 1 {
		t.Errorf("plan = %+v", p)
	}
}

func TestAgentMessages(t *testing.T) {
	t.Parallel()
	e := vmstest.New(t, nil)
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	p, err := e.Service.Plan(t.Context(), v.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	msgs := vmsapi.AgentMessages(e.Service)
	for typ, limit := range map[string]int{tunnel.MessageStep: tunnel.MaxStepBody, tunnel.MessageBootstrap: tunnel.MaxBootstrapBody,
		tunnel.MessageHeartbeat: tunnel.MaxHeartbeatBody} {
		if msgs[typ].MaxBody != limit {
			t.Errorf("%s's limit = %d", typ, msgs[typ].MaxBody)
		}
	}
	vm := pki.Identity{Kind: pki.KindVM, ID: v.ID}
	send := func(agent pki.Identity, typ string, body any) error {
		b, _ := json.Marshal(body)
		return msgs[typ].Handle(t.Context(), agent, b)
	}
	detail := "ok"
	if err := send(vm, tunnel.MessageStep, gen.AgentStepMessage{Run: *ptr(p.Run), Step: gen.Sshd, Status: gen.BootstrapStatusSucceeded,
		Detail: &detail}); err != nil {
		t.Fatal(err)
	}
	evs, _ := e.Service.Events(t.Context(), v.ID)
	if last := evs[len(evs)-1]; last.Step != "sshd" || last.Status != "succeeded" || last.Detail != "ok" {
		t.Errorf("last event = %+v", last)
	}
	// A bad body, an unknown step, and a host's message break the
	// protocol.
	for name, err := range map[string]error{
		"bad body":     msgs[tunnel.MessageStep].Handle(t.Context(), vm, json.RawMessage(`[1]`)),
		"unknown step": send(vm, tunnel.MessageStep, map[string]string{"run": p.Run, "step": "rm", "status": "started"}),
		"host":         send(pki.Identity{Kind: pki.KindHost, ID: "h1"}, tunnel.MessageHeartbeat, gen.AgentHeartbeatMessage{}),
	} {
		if !errors.Is(err, tunnel.ErrProtocol) {
			t.Errorf("%s = %v", name, err)
		}
	}
	// Unknown fields are ignored.
	if err := send(vm, tunnel.MessageHeartbeat, map[string]any{"sessions": 1, "later": true}); err != nil {
		t.Error(err)
	}
	at := e.Clock.Now()
	cpu := float32(1)
	e.Clock.Advance(20e9)
	if err := send(vm, tunnel.MessageHeartbeat, gen.AgentHeartbeatMessage{Sessions: 0, InputAt: &at, CpuPercent: &cpu,
		Processes: &[]string{"make"}}); err != nil {
		t.Error(err)
	}
	got, _ := e.Service.Get(t.Context(), v.ID)
	if got.LastActivityAt.IsZero() || got.AgentLastSeenAt.IsZero() {
		t.Errorf("after heartbeats: %+v", got)
	}
	// The bootstrap's end makes the server running; a failure names
	// its step.
	if err := send(vm, tunnel.MessageBootstrap, gen.AgentBootstrapMessage{Run: p.Run, Ok: true}); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Service.Get(t.Context(), v.ID); got.State != vms.StateRunning {
		t.Errorf("state = %s", got.State)
	}
	w, wjob, _ := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{})
	e.RunOK(wjob)
	wp, _ := e.Service.Plan(t.Context(), w.ID, "")
	step, msg := gen.Account, "useradd failed"
	if err := send(pki.Identity{Kind: pki.KindVM, ID: w.ID}, tunnel.MessageBootstrap,
		gen.AgentBootstrapMessage{Run: wp.Run, Step: &step, Error: &msg}); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Service.Get(t.Context(), w.ID); got.State != vms.StateFailed || got.Error != "the bootstrap step account failed: useradd failed" {
		t.Errorf("failed = %s %q", got.State, got.Error)
	}
}

func ptr[T any](v T) *T { return &v }

// TestAgentBootstrapNetworkHome: a network home's plan names its scripts
// and network_mount step, and the step's report records the home it got
// (§7.9.6).
func TestAgentBootstrapNetworkHome(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	e.CreateTemplate("net", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "home": {"mode": "network"},
		"home_network": {"mount_script": "mount", "unmount_script": "umount", "unreachable": "local", "credentials": ["keytab", "realm"]}}`)
	if err := e.HomeCreds.Set(e.Ctx, vmstest.Ada, "keytab", []byte{0, 0xff}); err != nil {
		t.Fatal(err)
	}
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Template: "net"})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	resp := e.bootstrap(t, e.agent(t, v.ID))
	var p gen.AgentBootstrap
	if err := json.Unmarshal(resp.Body, &p); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("plan = %d %s", resp.StatusCode, resp.Body)
	}
	// The owner's credential is in the plan, in base64; the one unset
	// isn't.
	network := gen.AgentNetworkHomeModeNetwork
	want := gen.AgentNetworkHome{Home: "/home/ada", MountScript: "mount", UnmountScript: "umount",
		Unreachable: gen.AgentNetworkHomeUnreachableLocal, Credentials: []string{"keytab", "realm"},
		CredentialValues: map[string][]byte{"keytab": {0, 0xff}}, Mode: &network}
	if p.NetworkHome == nil || !reflect.DeepEqual(*p.NetworkHome, want) || !slices.Contains(p.Steps, gen.NetworkMount) || p.Run == nil {
		t.Fatalf("plan = %+v", p.NetworkHome)
	}
	if !strings.Contains(string(resp.Body), `"credential_values":{"keytab":"AP8="}`) {
		t.Errorf("body = %s", resp.Body)
	}
	got := vmsapi.PlanJSON(vms.Plan{NetworkHome: &vms.NetworkHomePlan{Home: "/home/x"}})
	if got.NetworkHome.Unreachable != gen.AgentNetworkHomeUnreachableFail || got.NetworkHome.Mode != nil ||
		got.NetworkHome.Credentials == nil || got.NetworkHome.CredentialValues == nil {
		t.Errorf("network home = %+v", got.NetworkHome)
	}
	msgs := vmsapi.AgentMessages(e.Service)
	b, _ := json.Marshal(gen.AgentStepMessage{Run: *p.Run, Step: gen.NetworkMount, Status: gen.BootstrapStatusSucceeded,
		Home: ptr(gen.AgentStepMessageHomeLocal)})
	if err := msgs[tunnel.MessageStep].Handle(t.Context(), pki.Identity{Kind: pki.KindVM, ID: v.ID}, b); err != nil {
		t.Fatal(err)
	}
	if h, err := e.Service.HomeOf(t.Context(), v.ID); err != nil || h.Mode != vms.HomeLocal {
		t.Errorf("home = %+v, %v", h, err)
	}
	// A home message from a running server records the home it has.
	if msgs[tunnel.MessageHome].MaxBody != tunnel.MaxHomeBody {
		t.Errorf("home's limit = %d", msgs[tunnel.MessageHome].MaxBody)
	}
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	// The tunnel's open lets it report once.
	tun := &tunnel.Tunnel{}
	e.Service.HomeTunnelOpened(v.ID, tun)
	b, _ = json.Marshal(gen.AgentHomeMessage{Home: gen.AgentHomeMessageHomeUnmounted, Detail: ptr("no route")})
	if err := msgs[tunnel.MessageHome].Handle(tunnel.WithTunnel(t.Context(), tun), pki.Identity{Kind: pki.KindVM, ID: v.ID}, b); err != nil {
		t.Fatal(err)
	}
	if h, err := e.Service.HomeOf(t.Context(), v.ID); err != nil || h.Mode != vms.HomeUnmounted {
		t.Errorf("home = %+v, %v", h, err)
	}
	b, _ = json.Marshal(map[string]string{"home": "volume"})
	if err := msgs[tunnel.MessageHome].Handle(t.Context(), pki.Identity{Kind: pki.KindVM, ID: v.ID}, b); !errors.Is(err, tunnel.ErrProtocol) {
		t.Errorf("unknown home = %v", err)
	}
}

func TestAgentOpened(t *testing.T) {
	t.Parallel()
	e := vmstest.New(t, nil)
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	logs := &logtest.Buffer{}
	opened := vmsapi.AgentOpened(e.Service, slog.New(slog.NewJSONHandler(logs, nil)))
	opened(t.Context(), pki.Identity{Kind: pki.KindHost, ID: v.ID}, tunnel.Hello{Version: "9"})
	if got, _ := e.Service.Get(t.Context(), v.ID); got.AgentVersion != "" {
		t.Errorf("a host's tunnel recorded %q", got.AgentVersion)
	}
	opened(t.Context(), pki.Identity{Kind: pki.KindVM, ID: v.ID}, tunnel.Hello{Version: "1.2.3"})
	if got, _ := e.Service.Get(t.Context(), v.ID); got.AgentVersion != "1.2.3" || got.State != vms.StateBootstrapping {
		t.Errorf("after its tunnel: %+v", got)
	}
	if _, err := e.Store.DB().Exec(`DROP TABLE vms`); err != nil {
		t.Fatal(err)
	}
	opened(t.Context(), pki.Identity{Kind: pki.KindVM, ID: v.ID}, tunnel.Hello{Version: "1.2.3"})
	if !strings.Contains(logs.String(), "recording a server's agent") {
		t.Errorf("logs = %s", logs)
	}
}
