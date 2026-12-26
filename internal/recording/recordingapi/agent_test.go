package recordingapi_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/recordingapi"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// agentEnv serves the direct session routes on the agent listener as
// commands/server.go does, behind the agent gate, over real TLS.
type agentEnv struct {
	*vmstest.Env
	url string
	api *apitest.Validator
	svc *recording.Service

	mu     sync.Mutex
	policy string
}

func newAgentEnv(t *testing.T) *agentEnv {
	t.Helper()
	e := &agentEnv{Env: vmstest.New(t, nil), api: apitest.New(t), policy: recording.PolicyOutput}
	logger := slog.New(slog.DiscardHandler)
	cfg := config.Default()
	authSvc, err := auth.New(t.Context(), auth.Options{Store: e.Store, Recorder: e.Recorder, Config: func() *config.Config { return cfg },
		Clock: e.Clock, Logger: logger, HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	e.svc, err = recording.New(recording.Options{Store: e.Store, Recorder: e.Recorder, Feed: e.Feed,
		Lookup: func(context.Context, gateway.TapInfo) (recording.TargetInfo, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			return recording.TargetInfo{Policy: e.policy}, nil
		},
		DirectHosts: hostLeases{}, DataDir: func() string { return dir }, Clock: e.Clock})
	if err != nil {
		t.Fatal(err)
	}
	srv := server.New(server.Options{Config: func() *config.Config { return cfg }, Logger: logger, Clock: e.Clock,
		Registry:        prometheus.NewRegistry(),
		AgentMiddleware: []func(http.Handler) http.Handler{authSvc.AgentGate(enrollapi.Authenticator(e.Enroll))},
		MountAgent: func(r chi.Router) {
			recordingapi.MountAgent(recordingapi.AgentOptions{Service: e.svc, Clock: e.Clock})(r)
		},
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

func (e *agentEnv) client(k *ecdsa.PrivateKey, certPEM []byte) *http.Client {
	b, _ := pem.Decode(certPEM)
	cfg := &tls.Config{RootCAs: e.PKI.CertPool(), MinVersion: tls.VersionTLS13, Time: e.Clock.Now,
		Certificates: []tls.Certificate{{Certificate: [][]byte{b.Bytes}, PrivateKey: k}}}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}

func csr(t *testing.T) (*ecdsa.PrivateKey, *x509.CertificateRequest) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	r, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return k, r
}

// agent joins as the server and returns a client with its certificate.
func (e *agentEnv) agent(t *testing.T, id string) *http.Client {
	t.Helper()
	tok, _, err := e.Enroll.CreateToken(audit.WithActor(context.Background(), audit.System), enroll.NewToken{Kind: pki.KindVM, TargetID: id})
	if err != nil {
		t.Fatal(err)
	}
	k, r := csr(t)
	en, err := e.Enroll.Join(t.Context(), tok, r)
	if err != nil {
		t.Fatal(err)
	}
	return e.client(k, en.Cert.PEM)
}

func (e *agentEnv) server(t *testing.T) vms.VM {
	t.Helper()
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	return v
}

func (e *agentEnv) post(t *testing.T, c *http.Client, path, ctype string, body []byte) apitest.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+path, bytes.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	return e.api.Send(t, c, req)
}

func (e *agentEnv) postJSON(t *testing.T, c *http.Client, path string, v any) apitest.Response {
	t.Helper()
	b, _ := json.Marshal(v)
	return e.post(t, c, path, "application/json", b)
}

func code(r apitest.Response) string {
	var e gen.Error
	_ = json.Unmarshal(r.Body, &e)
	return fmt.Sprintf("%d %s", r.StatusCode, e.Error.Code)
}

func TestAgentDirectSessionRoutes(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	v := e.server(t)
	c := e.agent(t, v.ID)
	start := gen.AgentSessionStart{Ref: "r1", Kind: gen.AgentSessionStartKindSsh, Login: "ada", Pty: true, StartedAt: e.Clock.Now(),
		KeyFingerprint: new("SHA256:k")}
	r := e.postJSON(t, c, "/agent/sessions", start)
	var s gen.AgentSession
	if r.StatusCode != http.StatusOK || json.Unmarshal(r.Body, &s) != nil || s.RecordingSize != 0 || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("start = %d %s", r.StatusCode, r.Body)
	}
	cast := []byte("{\"version\":2}\n[0.1, \"o\", \"hi\"]\n")
	path := "/agent/recordings/" + s.Id
	if r := e.post(t, c, path+"?offset=0", "application/octet-stream", cast[:5]); r.StatusCode != http.StatusOK {
		t.Fatalf("append = %d %s", r.StatusCode, r.Body)
	}
	// The same start again says how much the control server has.
	r = e.postJSON(t, c, "/agent/sessions", start)
	if json.Unmarshal(r.Body, &s) != nil || s.RecordingSize != 5 {
		t.Fatalf("again = %s", r.Body)
	}
	if r := e.post(t, c, path+"?offset=0", "application/octet-stream", cast); code(r) != "409 offset_mismatch" ||
		!strings.Contains(string(r.Body), `"size":5`) {
		t.Errorf("mismatch = %s", r.Body)
	}
	for name, tc := range map[string]struct{ query, ctype, want string }{
		"offset":     {"?offset=x", "application/octet-stream", "400 bad_request"},
		"media type": {"?offset=5", "text/plain", "415 unsupported_media_type"},
	} {
		if r := e.post(t, c, path+tc.query, tc.ctype, cast); code(r) != tc.want {
			t.Errorf("%s = %s", name, code(r))
		}
	}
	if r := e.post(t, c, path+"?offset=5", "application/octet-stream", make([]byte, recordingapi.MaxPiece+1)); code(r) != "413 payload_too_large" {
		t.Errorf("big = %s", code(r))
	}
	if r := e.post(t, c, "/agent/recordings/nosuch?offset=0", "application/octet-stream", cast); code(r) != "404 unknown_session" {
		t.Errorf("unknown = %s", code(r))
	}
	// A body without a length.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+path+"?offset=5", io.MultiReader(bytes.NewReader(cast)))
	req.Header.Set("Content-Type", "application/octet-stream")
	if r := e.api.Send(t, c, req); code(r) != "400 bad_request" {
		t.Errorf("chunked = %s", code(r))
	}
	if r := e.post(t, c, path+"?offset=5", "application/octet-stream", cast[5:]); r.StatusCode != http.StatusOK {
		t.Fatalf("append = %d %s", r.StatusCode, r.Body)
	}
	sum := sha256.Sum256(cast)
	exit := 0
	files := []gen.TransferFile{{Path: "/a", Direction: gen.TransferFileUpload, SizeBytes: 1, TransferredBytes: 1,
		Outcome: gen.TransferFileComplete}}
	end := gen.AgentSessionEnd{EndedAt: e.Clock.Now(), Reason: gen.AgentSessionEndReasonAccessRevoked, ExitStatus: &exit,
		Files: &files, FilesIncomplete: new(false), FilesOmitted: new(0),
		Recording: &gen.AgentRecordingResult{SizeBytes: int64(len(cast)), Sha256: hex.EncodeToString(sum[:])}}
	if r := e.postJSON(t, c, "/agent/sessions/"+s.Id+"/end", end); r.StatusCode != http.StatusNoContent {
		t.Fatalf("end = %d %s", r.StatusCode, r.Body)
	}
	if r := e.postJSON(t, c, "/agent/sessions/"+s.Id+"/end", end); code(r) != "409 session_ended" {
		t.Errorf("end again = %s", code(r))
	}
	got, _ := e.svc.Get(t.Context(), s.Id)
	if got.EndReason != recording.EndAccessRevoked || got.Recording == nil || got.Recording.Incomplete {
		t.Errorf("session = %+v %+v", got, got.Recording)
	}
	// Reports that aren't valid.
	if r := e.postJSON(t, c, "/agent/sessions", gen.AgentSessionStart{Ref: "BAD", Kind: "ssh", Login: "ada"}); code(r) != "400 bad_request" {
		t.Errorf("bad = %s", code(r))
	}
	if r := e.post(t, c, "/agent/sessions", "application/json", []byte("{")); r.StatusCode != http.StatusBadRequest {
		t.Errorf("broken = %d", r.StatusCode)
	}
	if r := e.post(t, c, "/agent/sessions/x/end", "application/json", []byte("{")); r.StatusCode != http.StatusBadRequest {
		t.Errorf("broken end = %d", r.StatusCode)
	}
	// A policy that doesn't record.
	e.mu.Lock()
	e.policy = recording.PolicyOff
	e.mu.Unlock()
	ls, full, scp := "ls", int64(5000), gen.AgentSessionStartTransferSCP
	r = e.postJSON(t, c, "/agent/sessions", gen.AgentSessionStart{Ref: "r2", Kind: "exec", Login: "ada", StartedAt: e.Clock.Now(),
		Command: &ls, CommandBytes: &full, Transfer: &scp})
	_ = json.Unmarshal(r.Body, &s)
	var kept int64
	var transfer string
	if err := e.Store.DB().QueryRow(`SELECT command_bytes, transfer FROM sessions WHERE id = ?`, s.Id).Scan(&kept, &transfer); err != nil ||
		kept != full || transfer != "scp" {
		t.Errorf("the cut command's length is %d, its transfer %q, %v", kept, transfer, err)
	}
	if r := e.post(t, c, "/agent/recordings/"+s.Id+"?offset=0", "application/octet-stream", cast); code(r) != "409 not_recorded" {
		t.Errorf("off = %s", code(r))
	}
	// A server that's gone.
	if _, err := e.Store.DB().Exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, v.ID); err != nil {
		t.Fatal(err)
	}
	if r := e.postJSON(t, c, "/agent/sessions", gen.AgentSessionStart{Ref: "r3", Kind: "ssh", Login: "ada"}); code(r) != "404 unknown_server" {
		t.Errorf("gone = %s", code(r))
	}
}

func TestAgentDirectSessionLimits(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	v := e.server(t)
	c := e.agent(t, v.ID)
	r := e.postJSON(t, c, "/agent/sessions", gen.AgentSessionStart{Ref: "r1", Kind: "ssh", Login: "ada", StartedAt: e.Clock.Now()})
	var s gen.AgentSession
	_ = json.Unmarshal(r.Body, &s)
	// The budget of pieces runs out, and comes back with time.
	limited := false
	var offset int64
	for range 40 {
		r := e.post(t, c, fmt.Sprintf("/agent/recordings/%s?offset=%d", s.Id, offset), "application/octet-stream", []byte("x\n"))
		if r.StatusCode == http.StatusTooManyRequests {
			if r.Header.Get("Retry-After") == "" {
				t.Error("no Retry-After")
			}
			limited = true
			break
		}
		offset += 2
	}
	if !limited {
		t.Fatal("never limited")
	}
	e.Clock.Advance(time.Second)
	if r := e.post(t, c, fmt.Sprintf("/agent/recordings/%s?offset=%d", s.Id, offset), "application/octet-stream", []byte("x\n")); r.StatusCode != http.StatusOK {
		t.Errorf("after the wait = %s", code(r))
	}
	// Too many open sessions.
	if _, err := e.Store.DB().Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, kind, path, started_at)
		SELECT 'd' || i, 1000 + i, 'vm', ?, 'x', ?, 'ssh', 'direct', ? FROM n`, recording.MaxDirectOpen, v.ID, vmstest.Ada, e.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	if r := e.postJSON(t, c, "/agent/sessions", gen.AgentSessionStart{Ref: "r9", Kind: "ssh", Login: "ada"}); code(r) != "429 too_many_sessions" {
		t.Errorf("too many = %s", code(r))
	}
	// Starts and ends share a budget of their own.
	limited = false
	for range 80 {
		r := e.postJSON(t, c, "/agent/sessions/"+s.Id+"/end", gen.AgentSessionEnd{Reason: "exit"})
		if r.StatusCode == http.StatusTooManyRequests {
			if code(r) != "429 rate_limited" || r.Header.Get("Retry-After") == "" {
				t.Errorf("limited = %s %q", code(r), r.Header.Get("Retry-After"))
			}
			limited = true
			break
		}
	}
	if !limited {
		t.Error("reports never limited")
	}
	if r := e.postJSON(t, c, "/agent/sessions", gen.AgentSessionStart{Ref: "r10", Kind: "ssh", Login: "ada"}); code(r) != "429 rate_limited" {
		t.Errorf("start past the budget = %s", code(r))
	}
}

// hostLeases has ada's lease l1 to deploy on the host h1.
type hostLeases struct{}

func (hostLeases) DirectOwner(_ context.Context, host, lease string) (recording.DirectOwner, error) {
	if host != "h1" || lease != "l1" {
		return recording.DirectOwner{}, recording.ErrDirectInvalid
	}
	return recording.DirectOwner{HostName: "web1", UserID: vmstest.Ada, Username: "ada", Login: "deploy", Policy: recording.PolicyOutput}, nil
}

func (hostLeases) DirectOpened(context.Context, string, string) error { return nil }

// issued is a client with a certificate for the identity.
func (e *agentEnv) issued(t *testing.T, id pki.Identity) *http.Client {
	t.Helper()
	k, r := csr(t)
	c, err := e.PKI.IssueAgent(id, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Store.DB().Exec(`INSERT INTO agent_certs (serial, agent_kind, agent_id, not_before, not_after, issued_at)
		VALUES (?, ?, ?, ?, ?, ?)`, c.Serial, id.Kind, id.ID, c.NotBefore, c.NotAfter, e.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	return e.client(k, c.PEM)
}

// TestAgentHostSessions: a registered host's agent reports the sessions of its
// leases, and no others.
func TestAgentHostSessions(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	c := e.issued(t, pki.Identity{Kind: pki.KindHost, ID: "h1"})
	lease, other := "l1", "l2"
	start := gen.AgentSessionStart{Ref: "r1", Kind: "ssh", Login: "deploy", StartedAt: e.Clock.Now(), Lease: &lease}
	for name, change := range map[string]func(*gen.AgentSessionStart){
		"no lease":      func(s *gen.AgentSessionStart) { s.Lease = nil },
		"another lease": func(s *gen.AgentSessionStart) { s.Lease = &other },
		"another login": func(s *gen.AgentSessionStart) { s.Login = "root" },
	} {
		s := start
		change(&s)
		if r := e.postJSON(t, c, "/agent/sessions", s); code(r) != "400 bad_request" {
			t.Errorf("%s = %s", name, code(r))
		}
	}
	r := e.postJSON(t, c, "/agent/sessions", start)
	var s gen.AgentSession
	if err := json.Unmarshal(r.Body, &s); err != nil || r.StatusCode != http.StatusOK {
		t.Fatalf("start = %d %s, %v", r.StatusCode, r.Body, err)
	}
	cast := []byte(`{"version":2,"width":80,"height":24}` + "\n")
	// Another host's agent has no part in it.
	h2 := e.issued(t, pki.Identity{Kind: pki.KindHost, ID: "h2"})
	if r := e.post(t, h2, "/agent/recordings/"+s.Id+"?offset=0", "application/octet-stream", cast); code(r) != "404 unknown_session" {
		t.Errorf("another host = %s", code(r))
	}
	if r := e.post(t, c, "/agent/recordings/"+s.Id+"?offset=0", "application/octet-stream", cast); r.StatusCode != http.StatusOK {
		t.Fatalf("append = %d %s", r.StatusCode, r.Body)
	}
	sum := sha256.Sum256(cast)
	if r := e.postJSON(t, c, "/agent/sessions/"+s.Id+"/end", gen.AgentSessionEnd{EndedAt: e.Clock.Now(), Reason: "exit",
		Recording: &gen.AgentRecordingResult{SizeBytes: int64(len(cast)), Sha256: hex.EncodeToString(sum[:])}}); r.StatusCode != http.StatusNoContent {
		t.Fatalf("end = %d %s", r.StatusCode, r.Body)
	}
	got, err := e.svc.Get(t.Context(), s.Id)
	if err != nil || got.TargetKind != pki.KindHost || got.TargetID != "h1" || got.UserID != vmstest.Ada || got.Recording == nil || got.Recording.Incomplete {
		t.Errorf("session = %+v, %v", got, err)
	}
}
