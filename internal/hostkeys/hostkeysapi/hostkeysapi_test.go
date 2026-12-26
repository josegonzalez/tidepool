package hostkeysapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

type harness struct {
	*vmstest.Env
	t    *testing.T
	keys *hostkeys.Service
	h    http.Handler
	v    *apitest.Validator
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	e := vmstest.New(t, nil)
	h := &harness{Env: e, t: t, v: apitest.New(t)}
	h.keys = hostkeys.New(hostkeys.Options{Store: e.Store, Recorder: e.Recorder, Clock: e.Clock, Logger: slog.New(slog.DiscardHandler)})
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: vmstest.Bob, Username: "bob"}, Role: auth.RoleDeveloper}
			if r.Header.Get("X-Test-User") == "ada" {
				p = &auth.Principal{User: auth.User{ID: vmstest.Ada, Username: "ada"}, Role: auth.RoleAdmin}
			}
			next.ServeHTTP(w, r.WithContext(audit.WithActor(auth.WithPrincipal(r.Context(), p), p.Actor())))
		})
	}
	srv := server.New(server.Options{Config: func() *config.Config { return e.Config }, Logger: slog.New(slog.DiscardHandler),
		Clock: e.Clock, Registry: prometheus.NewRegistry(), Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: Mount(Options{Service: h.keys, VMs: e.Service})})
	h.h = srv.Handler()
	return h
}

func (h *harness) send(user, method, target string, status int) apitest.Response {
	h.t.Helper()
	req := httptest.NewRequest(method, target, http.NoBody)
	req.Header.Set("X-Test-User", user)
	resp := h.v.Serve(h.t, h.h, req)
	if resp.StatusCode != status {
		h.t.Fatalf("%s %s = %d, want %d: %s", method, target, resp.StatusCode, status, resp.Body)
	}
	return resp
}

// server makes a running server of ada's.
func (h *harness) server() vms.VM {
	h.t.Helper()
	v, job, err := h.Service.Create(h.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Name: "one"})
	if err != nil {
		h.t.Fatal(err)
	}
	h.RunOK(job)
	return v
}

func edLine(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), k
}

func TestHostKeysAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	v := h.server()
	id := pki.Identity{Kind: pki.KindVM, ID: v.ID}

	// The agent reports a key over its tunnel.
	pinned, _ := edLine(t)
	handle := AgentMessages(h.keys)[tunnel.MessageHostKeys]
	if handle.MaxBody != tunnel.MaxHostKeysBody {
		t.Errorf("MaxBody = %d", handle.MaxBody)
	}
	body, _ := json.Marshal(gen.AgentHostKeysMessage{Keys: []string{pinned}})
	if err := handle.Handle(h.Ctx, id, body); err != nil {
		t.Fatal(err)
	}
	_, presented := edLine(t)
	_, other := edLine(t)
	_ = h.keys.Check(h.Ctx, id, presented)
	_ = h.keys.Check(h.Ctx, id, other)

	// Another developer doesn't see the server.
	h.send("bob", http.MethodGet, "/api/vms/"+v.ID+"/host-keys", http.StatusNotFound)
	var list gen.HostKeyList
	h.send("ada", http.MethodGet, "/api/vms/"+v.ID+"/host-keys", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 3 || list.Items[0].State != gen.HostKeyStatePinned || list.Items[0].Source != gen.HostKeySourceAgent ||
		list.Items[0].DecidedBy == nil || *list.Items[0].DecidedBy != "agent" || list.Items[1].State != gen.HostKeyStateChanged {
		t.Fatalf("list = %+v", list.Items)
	}
	waiting, dismissed := list.Items[1], list.Items[2]
	if waiting.Fingerprint != hostkeys.Fingerprint(presented) {
		waiting, dismissed = dismissed, waiting
	}

	// Only admins decide.
	h.send("bob", http.MethodPost, "/api/admin/vms/"+v.ID+"/host-keys/"+waiting.Id+"/accept", http.StatusForbidden)
	h.send("ada", http.MethodPost, "/api/admin/vms/"+v.ID+"/host-keys/nope/accept", http.StatusNotFound)
	h.send("ada", http.MethodPost, "/api/admin/vms/nope/host-keys/"+waiting.Id+"/accept", http.StatusNotFound)
	var k gen.HostKey
	h.send("ada", http.MethodPost, "/api/admin/vms/"+v.ID+"/host-keys/"+waiting.Id+"/accept", http.StatusOK).JSON(t, &k)
	if k.State != gen.HostKeyStatePinned || k.DecidedBy == nil || *k.DecidedBy != vmstest.Ada {
		t.Errorf("accepted = %+v", k)
	}
	h.send("ada", http.MethodPost, "/api/admin/vms/"+v.ID+"/host-keys/"+waiting.Id+"/accept", http.StatusConflict)
	h.send("ada", http.MethodPost, "/api/admin/vms/"+v.ID+"/host-keys/"+dismissed.Id+"/dismiss", http.StatusOK).JSON(t, &k)
	if k.State != gen.HostKeyStateRetired {
		t.Errorf("dismissed = %+v", k)
	}
	if err := h.keys.Check(h.Ctx, id, presented); err != nil {
		t.Errorf("the accepted key = %v", err)
	}

	_, err := h.Store.DB().Exec(`ALTER TABLE host_keys RENAME TO away`)
	if err != nil {
		t.Fatal(err)
	}
	h.send("ada", http.MethodGet, "/api/vms/"+v.ID+"/host-keys", http.StatusInternalServerError)
	h.send("ada", http.MethodPost, "/api/admin/vms/"+v.ID+"/host-keys/x/accept", http.StatusInternalServerError)
	if err := handle.Handle(h.Ctx, id, body); err == nil || errors.Is(err, tunnel.ErrProtocol) {
		t.Errorf("a report the store fails = %v", err)
	}
}

func TestAgentMessageRefusals(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	handle := AgentMessages(h.keys)[tunnel.MessageHostKeys].Handle
	vm := pki.Identity{Kind: pki.KindVM, ID: "aaaaaaaaaaaaaaaaaaaaaaaaaa"}
	for name, c := range map[string]struct {
		id   pki.Identity
		body string
	}{
		"host":    {pki.Identity{Kind: pki.KindHost, ID: vm.ID}, "{"},
		"garbage": {vm, "{"},
		"empty":   {vm, `{"keys": []}`},
		"bad key": {vm, `{"keys": ["nope"]}`},
	} {
		if err := handle(h.Ctx, c.id, json.RawMessage(c.body)); !errors.Is(err, tunnel.ErrProtocol) {
			t.Errorf("%s: Handle = %v", name, err)
		}
	}
}

func TestWaitingJSON(t *testing.T) {
	t.Parallel()
	key := hostkeys.Key{ID: "k1", TargetKind: pki.KindVM, TargetID: "v1", Fingerprint: "SHA256:x", State: hostkeys.StatePending}
	vm := WaitingJSON(hostkeys.Waiting{TargetKind: pki.KindVM, TargetID: "v1", Name: "one", Decisions: []hostkeys.Decision{{Key: key}, {Key: key}}})
	if len(vm) != 2 || vm[0].Pinned == nil || *vm[0].VmId != "v1" || vm[0].HostId != nil || vm[0].Decision != nil {
		t.Errorf("a server's keys = %+v", vm)
	}
	now := time.Now()
	key.TargetKind, key.DecidedBy, key.DecidedAt = pki.KindHost, "agent", &now
	out := WaitingJSON(hostkeys.Waiting{TargetKind: pki.KindHost, TargetID: "h1", Name: "db-1", ByAdmin: true, Decisions: []hostkeys.Decision{{
		Key: key, Keys: []hostkeys.Key{key}, Totals: map[string]int{"SHA256:x": 7}, Sharing: "code",
		Known: []hostkeys.Known{{Fingerprint: "SHA256:x", State: hostkeys.StatePinned, Kind: pki.KindHost, ID: "h2", Name: "db-2", By: "vera", Deregistered: true}}}}})
	if len(out) != 1 {
		t.Fatalf("a host's keys = %+v", out)
	}
	k := out[0]
	if k.VmId != nil || *k.HostId != "h1" || *k.HostName != "db-1" || !*k.EnrolledByAdmin || k.Key.DecidedBy != nil || k.Key.DecidedAt != nil {
		t.Errorf("a host's key = %+v", k)
	}
	if d := k.Decision; d.KeyId != "k1" || *d.Sharing != "code" || len(d.Keys) != 1 || d.Keys[0].KnownTotal != 7 || len(d.Keys[0].Known) != 1 ||
		d.Keys[0].Known[0].By != "vera" || !d.Keys[0].Known[0].Deregistered {
		t.Errorf("its decision = %+v", d)
	}
}
