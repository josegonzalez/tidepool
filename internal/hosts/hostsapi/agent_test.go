package hostsapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

func (h *harness) agentHost(id string) {
	h.t.Helper()
	var p gen.HostProfile
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles", `{"name":"p-`+id+`","spec":{}}`, http.StatusCreated).JSON(h.t, &p)
	if _, err := h.st.DB().Exec(`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at)
		VALUES (?, ?, ?, 'agent', 'active', 'U1', ?, ?)`, id, id, p.Id, start, start); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) breakHosts() {
	h.t.Helper()
	if _, err := h.st.DB().Exec(`ALTER TABLE host_labels RENAME TO x; ALTER TABLE hosts RENAME TO y`); err != nil {
		h.t.Fatal(err)
	}
}

func TestAgentPlan(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.agentHost("h1")
	keys := []string{"ssh-ed25519 one"}
	plan := AgentPlan(h.svc, func() ([]string, []byte) { return keys, []byte("bundle") }, slog.New(slog.DiscardHandler))
	get := func(id string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		plan(w, httptest.NewRequest(http.MethodGet, "/agent/bootstrap", nil), id)
		return w
	}
	keys = append(keys, "ssh-ed25519 two")
	w := get("h1")
	var p gen.AgentHostPlan
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &p) != nil || len(p.SshCaKeys) != 2 || p.CaBundle != "bundle" ||
		p.Heartbeat.IntervalSeconds != 30 || p.Heartbeat.Signals == nil || p.Heartbeat.Processes == nil {
		t.Errorf("plan = %d %s", w.Code, w.Body)
	}
	if w := get("gone"); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "unknown_host") {
		t.Errorf("no host = %d %s", w.Code, w.Body)
	}
	h.breakHosts()
	if w := get("h1"); w.Code != http.StatusInternalServerError {
		t.Errorf("a broken store = %d %s", w.Code, w.Body)
	}
}

func TestAgentMessagesAndOpened(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.agentHost("h1")
	host, vm := pki.Identity{Kind: pki.KindHost, ID: "h1"}, pki.Identity{Kind: pki.KindVM, ID: "v1"}
	errServers := errors.New("the servers' handler")
	servers := tunnel.MessageType{MaxBody: 7, Handle: func(context.Context, pki.Identity, json.RawMessage) error { return errServers }}
	msgs := AgentMessages(h.svc, map[string]tunnel.MessageType{tunnel.MessageHeartbeat: servers, tunnel.MessageStep: servers})
	beat := msgs[tunnel.MessageHeartbeat]
	if beat.MaxBody != 7 {
		t.Errorf("the heartbeat's limit = %d", beat.MaxBody)
	}
	if err := beat.Handle(t.Context(), vm, json.RawMessage(`{}`)); !errors.Is(err, errServers) {
		t.Errorf("a server's heartbeat = %v", err)
	}
	// A host's other messages stay the servers' to refuse.
	if err := msgs[tunnel.MessageStep].Handle(t.Context(), host, json.RawMessage(`{}`)); !errors.Is(err, errServers) {
		t.Errorf("a host's step = %v", err)
	}
	if err := beat.Handle(t.Context(), host, json.RawMessage(`[1]`)); !errors.Is(err, tunnel.ErrProtocol) {
		t.Errorf("a bad heartbeat = %v", err)
	}
	if err := beat.Handle(t.Context(), host, json.RawMessage(`{"sessions":1}`)); err != nil {
		t.Errorf("a host's heartbeat = %v", err)
	}
	trust := msgs[tunnel.MessageHostTrust]
	for _, c := range []struct {
		who  pki.Identity
		body string
	}{{vm, `{"error":""}`}, {host, `[]`}} {
		if err := trust.Handle(t.Context(), c.who, json.RawMessage(c.body)); !errors.Is(err, tunnel.ErrProtocol) {
			t.Errorf("%v's trust report %s = %v", c.who, c.body, err)
		}
	}
	if err := trust.Handle(t.Context(), host, json.RawMessage(`{"error":"no sshd"}`)); err != nil || trust.MaxBody != tunnel.MaxHostTrustBody {
		t.Errorf("a trust report = %v", err)
	}
	var n int
	if err := h.st.DB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'host.trust_failed'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d trust reports audited, %v", n, err)
	}
	var got gen.Host
	h.expect("ada", http.MethodGet, "/api/hosts/h1", "", http.StatusOK).JSON(t, &got)
	if got.CaTrust == nil || *got.CaTrust != gen.HostCaTrustFailed || got.CaTrustError == nil || *got.CaTrustError != "no sshd" || got.CaTrustChangedAt == nil ||
		got.CaTrustMatchBlock != nil {
		t.Errorf("the host's trust = %+v", got)
	}
	// Someone else who sees the host sees that, but not why.
	h.perms["vera"] = permissions.Permissions{HostLogins: []permissions.HostLogin{{Labels: permissions.Labels{"env": "*"}, Logins: []string{"x"}}}}
	if _, err := h.st.DB().Exec(`INSERT INTO host_labels (host_id, key, value, source) VALUES ('h1', 'env', 'prod', 'ui')`); err != nil {
		t.Fatal(err)
	}
	var theirs gen.Host
	h.expect("vera", http.MethodGet, "/api/hosts/h1", "", http.StatusOK).JSON(t, &theirs)
	if theirs.CaTrust == nil || *theirs.CaTrust != gen.HostCaTrustFailed || theirs.CaTrustError != nil {
		t.Errorf("a developer's view = %+v", theirs)
	}
	// Nor does she see which file a Match block names.
	if err := trust.Handle(t.Context(), host, json.RawMessage(`{"error":"","match_ca":"/etc/corp"}`)); err != nil {
		t.Fatal(err)
	}
	for user, file := range map[string]string{"ada": "/etc/corp", "vera": ""} {
		var h1 gen.Host
		h.expect(user, http.MethodGet, "/api/hosts/h1", "", http.StatusOK).JSON(t, &h1)
		if *h1.CaTrust != gen.HostCaTrustOk || h1.CaTrustMatchBlock == nil || !*h1.CaTrustMatchBlock || (h1.CaTrustMatchFile != nil) != (file != "") ||
			file != "" && *h1.CaTrustMatchFile != file {
			t.Errorf("%s sees %+v", user, h1)
		}
	}
	if got.AgentLastSeenAt == nil || got.AgentVersion != nil {
		t.Errorf("after a heartbeat = %+v", got)
	}

	logs := &logtest.Buffer{}
	var next []pki.Identity
	opened := AgentOpened(h.svc, slog.New(slog.NewTextHandler(logs, nil)), func(_ context.Context, a pki.Identity, _ tunnel.Hello) { next = append(next, a) })
	opened(t.Context(), vm, tunnel.Hello{Version: "1"})
	opened(t.Context(), host, tunnel.Hello{Version: "2.0"})
	h.expect("ada", http.MethodGet, "/api/hosts/h1", "", http.StatusOK).JSON(t, &got)
	if len(next) != 1 || next[0] != vm || got.AgentVersion == nil || *got.AgentVersion != "2.0" {
		t.Errorf("opened: next %v, host %+v", next, got)
	}
	h.breakHosts()
	opened(t.Context(), host, tunnel.Hello{})
	if !strings.Contains(logs.String(), "recording a host's agent") {
		t.Errorf("logs = %q", logs.String())
	}
}
