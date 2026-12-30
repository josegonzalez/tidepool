package hostsapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/enroll"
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
		p.Enforcement != gen.AgentHostPlanEnforcementKeep || p.HostKeys == nil || p.CertificateName != nil || p.LoginMode != gen.AgentHostPlanLoginModeMapped || p.OwnLogins == nil ||
		p.Heartbeat.IntervalSeconds != 30 || p.Heartbeat.Signals == nil || p.Heartbeat.Processes == nil {
		t.Errorf("plan = %d %s", w.Code, w.Body)
	}
	// It says who may get in when only the gateway may, also while nothing
	// may be closed, as the host may be already.
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles/p-h1/versions", `{"spec":{"login_mode":"created"}}`, http.StatusCreated)
	if w := get("h1"); !strings.Contains(w.Body.String(), `"enforcement":"keep"`) || !strings.Contains(w.Body.String(), `"own_logins":["ada"]`) {
		t.Errorf("kept = %s", w.Body)
	}
	if err := h.svc.TrustReported(t.Context(), "h1", "", "", ""); err != nil {
		t.Fatal(err)
	}
	h.expect("ada", http.MethodPost, "/api/admin/hosts/h1/confirm-gateway-only", `{"fingerprints":[]}`, http.StatusOK)
	if _, err := h.st.DB().Exec(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint, source, state, seen_at)
		VALUES ('p', 'host', 'h1', 'ssh-ed25519', 'ssh-ed25519 AAAA', 'SHA256:x', 'agent', 'pinned', ?)`, start); err != nil {
		t.Fatal(err)
	}
	if w := get("h1"); !strings.Contains(w.Body.String(), `"certificate_name":"tidepool:host:h1:"`) {
		t.Errorf("the name = %s", w.Body)
	}
	if w := get("h1"); !strings.Contains(w.Body.String(), `"enforcement":"gateway_only"`) ||
		!strings.Contains(w.Body.String(), `"login_mode":"created"`) || !strings.Contains(w.Body.String(), `"own_logins":["ada"]`) {
		t.Errorf("gateway_only = %s", w.Body)
	}
	h.usersErr = errors.New("boom")
	if w := get("h1"); w.Code != http.StatusInternalServerError {
		t.Errorf("without the users = %d %s", w.Code, w.Body)
	}
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles/p-h1/versions", `{"spec":{"enforcement":"direct_allowed"}}`, http.StatusCreated)
	if w := get("h1"); !strings.Contains(w.Body.String(), `"enforcement":"direct_allowed"`) {
		t.Errorf("direct_allowed = %s", w.Body)
	}
	if w := get("h1"); !strings.Contains(w.Body.String(), `"gateway_sshd":false`) {
		t.Errorf("without gateway_sshd = %s", w.Body)
	}
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles/p-h1/versions", `{"spec":{"enforcement":"direct_allowed","gateway_sshd":true}}`, http.StatusCreated)
	if w := get("h1"); !strings.Contains(w.Body.String(), `"gateway_sshd":true`) {
		t.Errorf("gateway_sshd = %s", w.Body)
	}
	if _, err := h.svc.GatewaySSHD(t.Context(), "gone"); err == nil {
		t.Error("a host that is gone has gateway_sshd")
	}
	if w := get("gone"); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "unknown_host") {
		t.Errorf("no host = %d %s", w.Code, w.Body)
	}
	if _, err := h.st.DB().Exec(`UPDATE hosts SET names_applied = 1; CREATE TRIGGER no BEFORE UPDATE ON hosts BEGIN SELECT RAISE(ABORT, 'boom'); END;
		DELETE FROM host_keys`); err != nil {
		t.Fatal(err)
	}
	if w := get("h1"); w.Code != http.StatusInternalServerError {
		t.Errorf("the names unkept = %d %s", w.Code, w.Body)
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
	// The same goes for its health.
	if theirs.Health == nil || theirs.Health.State != gen.HostHealthStateUnknown || theirs.Health.ChangedAt != nil {
		t.Errorf("health before a check = %+v", theirs.Health)
	}
	if _, err := h.st.DB().Exec(`UPDATE hosts SET health = 'unreachable', health_error = 'no route', health_changed_at = enrolled_at`); err != nil {
		t.Fatal(err)
	}
	for who, why := range map[string]string{"ada": "no route", "vera": ""} {
		var got gen.Host
		h.expect(who, http.MethodGet, "/api/hosts/h1", "", http.StatusOK).JSON(t, &got)
		if got.Health == nil || got.Health.State != gen.HostHealthStateUnreachable || got.Health.ChangedAt == nil ||
			(got.Health.Error != nil) != (why != "") || (why != "" && *got.Health.Error != why) {
			t.Errorf("health for %s = %+v", who, got.Health)
		}
	}
	// Nor does she see which file a Match block names.
	if err := trust.Handle(t.Context(), host, json.RawMessage(`{"error":"","match_ca":"/etc/corp","warning":"add a line"}`)); err != nil {
		t.Fatal(err)
	}
	for user, file := range map[string]string{"ada": "/etc/corp", "vera": ""} {
		var h1 gen.Host
		h.expect(user, http.MethodGet, "/api/hosts/h1", "", http.StatusOK).JSON(t, &h1)
		if *h1.CaTrust != gen.HostCaTrustOk || h1.CaTrustMatchBlock == nil || !*h1.CaTrustMatchBlock || (h1.CaTrustMatchFile != nil) != (file != "") ||
			file != "" && (*h1.CaTrustMatchFile != file || h1.SshdWarning == nil || *h1.SshdWarning != "add a line") || file == "" && h1.SshdWarning != nil {
			t.Errorf("%s sees %+v", user, h1)
		}
	}
	// How users log in is told likewise.
	enforce := msgs[tunnel.MessageHostEnforcement]
	for _, c := range []struct {
		who  pki.Identity
		body string
	}{{vm, `{"gateway_only":true}`}, {host, `[]`}} {
		if err := enforce.Handle(t.Context(), c.who, json.RawMessage(c.body)); !errors.Is(err, tunnel.ErrProtocol) {
			t.Errorf("%v's enforcement report %s = %v", c.who, c.body, err)
		}
	}
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles/p-h1/versions", `{"spec":{"enforcement":"direct_allowed"}}`, http.StatusCreated)
	if err := enforce.Handle(t.Context(), host, json.RawMessage(`{"gateway_only":true,"error":"read-only"}`)); err != nil {
		t.Fatal(err)
	}
	for user, why := range map[string]string{"ada": "read-only", "vera": ""} {
		var h1 gen.Host
		h.expect(user, http.MethodGet, "/api/hosts/h1", "", http.StatusOK).JSON(t, &h1)
		e := h1.Enforcement
		if e == nil || !e.InForce || e.Policy == nil || *e.Policy != gen.HostEnforcementPolicyDirectAllowed || e.Problem == nil ||
			*e.Problem != gen.HostEnforcementProblemFailed || e.ChangedAt == nil || (e.Error != nil) != (why != "") || why != "" && *e.Error != why {
			t.Errorf("%s sees %+v", user, e)
		}
	}
	// So is what a closed host's agent said beside another problem.
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles/p-h1/versions", `{"spec":{"enforcement":"gateway_only"}}`, http.StatusCreated)
	if err := enforce.Handle(t.Context(), host, json.RawMessage(`{"gateway_only":false,"closed":true,"error":"wasn't reloaded"}`)); err != nil {
		t.Fatal(err)
	}
	for user, admin := range map[string]bool{"ada": true, "vera": false} {
		var h1 gen.Host
		h.expect(user, http.MethodGet, "/api/hosts/h1", "", http.StatusOK).JSON(t, &h1)
		if e := h1.Enforcement; e == nil || e.Problem == nil || *e.Problem != gen.HostEnforcementProblemUnconfirmed || (e.Error != nil) != admin || admin && *e.Error != "wasn't reloaded" {
			t.Errorf("beside another problem %s sees %+v", user, e)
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

// TestConfirmGatewayOnly: an admin confirms that a host may be closed,
// and one that is closed is deregistered only by force.
func TestConfirmGatewayOnly(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.agentHost("h1")
	const confirm = "/api/admin/hosts/h1/confirm-gateway-only"
	h.expect("vera", http.MethodPost, confirm, "", http.StatusForbidden)
	h.expect("ada", http.MethodPost, "/api/admin/hosts/gone/confirm-gateway-only", `{"fingerprints":[]}`, http.StatusNotFound)
	var got gen.Host
	show := func(problem gen.HostEnforcementProblem) {
		t.Helper()
		h.expect("ada", http.MethodGet, "/api/hosts/h1", "", http.StatusOK).JSON(t, &got)
		if got.Enforcement.Problem == nil || *got.Enforcement.Problem != problem {
			t.Errorf("enforcement = %+v, want %s", got.Enforcement, problem)
		}
	}
	show(gen.HostEnforcementProblemUnconfirmed)
	h.expect("ada", http.MethodPost, confirm, `{`, http.StatusBadRequest)
	if c := code(t, h.expect("ada", http.MethodPost, confirm, `{"fingerprints":["SHA256:x"]}`, http.StatusConflict)); c != "keys_changed" {
		t.Errorf("keys the host doesn't have = %s", c)
	}
	h.expect("ada", http.MethodPost, confirm, `{"fingerprints":[]}`, http.StatusOK).JSON(t, &got)
	if e := got.Enforcement; e.ConfirmedAt == nil || e.ConfirmedByName == nil || *e.ConfirmedByName != "ada" {
		t.Errorf("confirmed = %+v", got.Enforcement)
	}
	show(gen.HostEnforcementProblemNoHostKey)
	if err := h.svc.EnforcementReported(t.Context(), "h1", true, true, ""); err != nil {
		t.Fatal(err)
	}
	if c := code(t, h.expect("ada", http.MethodPost, "/api/hosts/h1/deregister", "", http.StatusConflict)); c != "host_enforced" {
		t.Errorf("deregistering a closed host = %s", c)
	}
	h.expect("ada", http.MethodPost, "/api/hosts/h1/deregister?force=maybe", "", http.StatusBadRequest)
	h.expect("ada", http.MethodPost, "/api/hosts/h1/deregister?force=true", "", http.StatusOK)

	h.agentHost("h2")
	if _, err := h.st.DB().Exec(`UPDATE hosts SET mode = 'agentless', address = '10.0.0.9' WHERE id = 'h2'`); err != nil {
		t.Fatal(err)
	}
	if c := code(t, h.expect("ada", http.MethodPost, "/api/admin/hosts/h2/confirm-gateway-only", `{"fingerprints":[]}`, http.StatusConflict)); c != "agentless_host" {
		t.Errorf("an agentless host = %s", c)
	}

	var tok gen.HostJoinToken
	h.expect("ada", http.MethodPost, "/api/host-join-tokens", `{"profile":"p-h1","confirm_gateway_only":true}`, http.StatusCreated).JSON(t, &tok)
	var list gen.HostJoinTokenList
	h.expect("ada", http.MethodGet, "/api/admin/host-join-tokens", "", http.StatusOK).JSON(t, &list)
	if !tok.ConfirmGatewayOnly || len(list.Items) != 1 || !list.Items[0].ConfirmGatewayOnly {
		t.Errorf("a token that confirms = %+v, %+v", tok, list)
	}
	h.expect("vera", http.MethodPost, "/api/host-join-tokens", `{"profile":"p-h1","confirm_gateway_only":true}`, http.StatusForbidden)
}

// TestDeregisterCleanup: admins see what a deregistered host's agent undid.
func TestDeregisterCleanup(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.agentHost("h1")
	h.agentHost("h2")
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.st.DB().Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE hosts SET mode = 'agentless', address = '10.0.0.9' WHERE id = 'h2'`)
	for _, id := range []string{"h1", "h2"} {
		exec(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint, source, state, seen_at)
			VALUES (?, 'host', ?, 'ssh-ed25519', 'k', 'SHA256:x', 'agent', 'pinned', ?)`, id, id, start)
	}
	exec(`INSERT INTO host_accounts (host_id, user_id, login, uid, gid, made_at, created_at) VALUES ('h1', 'U1', 'ada', 10000, 10000, ?, ?)`, start, start)
	const path = "/api/hosts/h1/deregister"
	h.expect("ada", http.MethodPost, path+"?remove_homes=maybe", "", http.StatusBadRequest)
	resp := h.expect("ada", http.MethodPost, path, "", http.StatusConflict)
	if code(t, resp) != "host_shared" || !strings.Contains(string(resp.Body), "The machine is also registered as h2, ") {
		t.Errorf("shared = %s", resp.Body)
	}
	var d gen.HostDeregistered
	h.expect("ada", http.MethodPost, path+"?other_hosts=true&remove_homes=true", "", http.StatusOK).JSON(t, &d)
	if c := d.Host.Cleanup; c == nil || c.State != gen.HostCleanupStatePending || !c.RemoveHomes || d.ManualLines != nil ||
		d.OtherHosts == nil || !slices.Equal(*d.OtherHosts, []string{"h2"}) || d.MoreOtherHosts == nil || *d.MoreOtherHosts {
		t.Errorf("deregistered = %+v", d)
	}
	var got gen.Host
	h.expect("ada", http.MethodGet, "/api/hosts/h1", "", http.StatusOK).JSON(t, &got)
	if c := got.Cleanup; c == nil || c.Accounts == nil || !slices.Equal(*c.Accounts, []string{"ada"}) {
		t.Errorf("pending = %+v", c)
	}
	if _, gone, err := h.svc.CleanedUp(t.Context(), "h1", start.Add(-time.Hour), &enroll.Cleanup{Removed: []string{"the account ada"}}); err != nil || !gone {
		t.Fatalf("CleanedUp = %v, %v", gone, err)
	}
	got = gen.Host{}
	h.expect("ada", http.MethodGet, "/api/hosts/h1", "", http.StatusOK).JSON(t, &got)
	if c := got.Cleanup; c == nil || c.State != gen.HostCleanupStateDone || c.Accounts != nil || c.ReportedAt == nil || !slices.Equal(c.Removed, []string{"the account ada"}) {
		t.Errorf("done = %+v", c)
	}
	d = gen.HostDeregistered{}
	h.expect("ada", http.MethodPost, "/api/hosts/h2/deregister", "", http.StatusOK).JSON(t, &d)
	if d.Host.Cleanup != nil || d.ManualLines == nil || len(*d.ManualLines) != 3 {
		t.Errorf("without an agent = %+v", d)
	}
}
