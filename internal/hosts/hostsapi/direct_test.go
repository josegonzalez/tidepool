package hostsapi

import (
	"context"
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

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

func TestHostDirect(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id, post := h.agentAPI()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := h.st.DB().Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	show := func(user string) gen.HostDirect {
		t.Helper()
		var out gen.Host
		h.expect(user, http.MethodGet, "/api/hosts/"+id, "", http.StatusOK).JSON(t, &out)
		return *out.Direct
	}
	reason := func(want gen.HostDirectReason) {
		t.Helper()
		if d := show("ada"); d.Available || d.Reason == nil || *d.Reason != want {
			t.Errorf("direct = %+v, want %s", d, want)
		}
	}
	plan := func() (out *gen.AgentHostDirectPlan) {
		t.Helper()
		w := httptest.NewRecorder()
		AgentPlan(h.svc, func() ([]string, []byte) { return []string{"k"}, nil }, slog.New(slog.DiscardHandler))(w, httptest.NewRequest(http.MethodGet, "/agent/bootstrap", nil), id)
		var p gen.AgentHostPlan
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || w.Code != http.StatusOK {
			t.Fatalf("plan = %d %s", w.Code, w.Body)
		}
		return p.Direct
	}

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(pub)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	ask := func(user, login, key string, status int, want string) (out gen.HostDirectCertificate) {
		t.Helper()
		res := h.expect(user, http.MethodPost, "/api/hosts/"+id+"/direct-certificates", `{"login":"`+login+`","public_key":"`+key+`"}`, status)
		if status != http.StatusCreated {
			if c := code(t, res); c != want {
				t.Errorf("refused with %s, want %s", c, want)
			}
			return out
		}
		res.JSON(t, &out)
		return out
	}

	// Off, as it is until a server turns it on.
	reason(gen.HostDirectReasonOff)
	if p := plan(); p != nil {
		t.Errorf("plan = %+v", p)
	}
	ask("vera", "deploy", line, http.StatusConflict, "direct_unavailable")
	var agentErr, accountErr error
	var refused []string
	h.svc.EnableDirect(hosts.DirectOptions{Sign: h.pki.SignUserCert,
		Agent:   func(context.Context, string, tunnel.DirectSet) ([]string, error) { return refused, agentErr },
		Online:  func(string) bool { return true },
		Account: func(context.Context, string, hosts.Host, string) error { return accountErr }})
	reason(gen.HostDirectReasonGatewayOnly)

	h.expect("ada", http.MethodPost, "/api/admin/host-profiles/web/versions", `{"spec":{"enforcement":"direct_allowed","login_mode":"both"}}`, http.StatusCreated)
	reason(gen.HostDirectReasonNoAddress)
	if p := plan(); p == nil || p.Enabled {
		t.Errorf("plan = %+v", p)
	}
	h.expect("ada", http.MethodPatch, "/api/admin/hosts/"+id, `{"direct_address":"-x"}`, http.StatusBadRequest)
	h.expect("ada", http.MethodPatch, "/api/admin/hosts/"+id, `{"direct_address":"web1.example.com","direct_port":2222}`, http.StatusOK)
	reason(gen.HostDirectReasonNoHostKey)
	exec(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint, source, state, seen_at)
		VALUES ('p', 'host', ?, 'ssh-ed25519', 'ssh-ed25519 AAAA', 'SHA256:x', 'agent', 'pinned', ?)`, id, start)
	reason(gen.HostDirectReasonWaiting)
	h.perms["vera"] = permissions.Permissions{HostLogins: []permissions.HostLogin{{Labels: permissions.Labels{"os": "*"}, Logins: []string{"deploy", "@self"}}}}

	post("/agent/host-direct", `[]`, http.StatusBadRequest, "")
	post("/agent/host-direct", `{"ready":false,"problem":"a ForceCommand"}`, http.StatusNoContent, "")
	if a, v := show("ada"), show("vera"); *a.Reason != gen.HostDirectReasonFailed || *a.Error != "a ForceCommand" || v.Error != nil || *v.Address != "web1.example.com" || *v.Port != 2222 {
		t.Errorf("failed = %+v, %+v", a, v)
	}
	post("/agent/host-direct", `{"ready":true}`, http.StatusNoContent, "")
	if d := show("vera"); !d.Available || d.Reason != nil {
		t.Errorf("ready = %+v", d)
	}

	ask("vera", "deploy", "nothing", http.StatusBadRequest, "bad_request")
	ask("vera", "deploy", line, http.StatusForbidden, "unknown_key")
	exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('vera', 'vera', 'developer', 'builtin', 0, 10001, 10001, ?)`, start)
	exec(`INSERT INTO ssh_keys (id, user_id, public_key, fingerprint, created_via, created_at) VALUES ('k', 'vera', ?, ?, 'session', ?)`, line, ssh.FingerprintSHA256(key), start)
	ask("vera", "root", line, http.StatusForbidden, "login_not_allowed")
	// Another code than where they never work: a certificate from before still
	// does.
	post("/agent/host-direct", `{"ready":false}`, http.StatusNoContent, "")
	ask("vera", "deploy", line, http.StatusConflict, "direct_waiting")
	post("/agent/host-direct", `{"ready":true}`, http.StatusNoContent, "")
	ask("vera/others", "deploy", line, http.StatusForbidden, "forbidden")
	ask("vera/limited", "deploy", line, http.StatusForbidden, "forbidden")
	got := ask("vera", "deploy", line, http.StatusCreated, "")
	if !strings.HasPrefix(got.Certificate, "ssh-ed25519-cert-v01@openssh.com ") || got.Login != "deploy" || got.Address != "web1.example.com" || got.Port != 2222 ||
		len(got.HostKeys) != 1 || !got.ExpiresAt.Equal(start.Add(time.Hour)) || got.AgentForwarding {
		t.Errorf("certificate = %+v", got)
	}
	if p := plan(); p == nil || !p.Enabled || len(p.Logins) != 1 || p.Logins[0].Login != "deploy" {
		t.Errorf("plan = %+v", p)
	}
	accountErr = &hosts.DirectAccountError{Message: "taken"}
	ask("vera", "ada", line, http.StatusConflict, "account_failed")
	accountErr, agentErr = nil, errors.New("gone")
	ask("vera", "ada", line, http.StatusBadGateway, "host_unanswered")
	if !strings.Contains(h.logs.String(), "gone") {
		t.Errorf("logged %q", h.logs)
	}
	agentErr, refused = nil, []string{"ada"}
	ask("vera", "ada", line, http.StatusConflict, "root_login_refused")
	refused = nil
	for range 300 {
		_, _ = h.svc.DirectCertificate(t.Context(), "vera", id, "nothing", key)
	}
	if res := h.expect("vera", http.MethodPost, "/api/hosts/"+id+"/direct-certificates", `{"login":"deploy","public_key":"`+line+`"}`, http.StatusTooManyRequests); res.Header.Get("Retry-After") == "" || code(t, res) != "rate_limited" {
		t.Errorf("too often = %s", res.Body)
	}

	// The agent's side fails and is refused.
	exec(`UPDATE hosts SET mode = 'agentless'`)
	post("/agent/host-direct", `{"ready":true}`, http.StatusNotFound, "unknown_host")
	reason(gen.HostDirectReasonAgentless)
	exec(`UPDATE hosts SET mode = 'agent'; CREATE TRIGGER no BEFORE UPDATE ON hosts BEGIN SELECT RAISE(ABORT, 'boom'); END`)
	post("/agent/host-direct", `{"ready":true}`, http.StatusInternalServerError, "internal_error")
	for range 30 {
		_, _, _ = h.svc.DirectReported(t.Context(), id, true, "")
	}
	post("/agent/host-direct", `{"ready":true}`, http.StatusTooManyRequests, "rate_limited")
	exec(`ALTER TABLE host_direct_leases RENAME TO x`)
	w := httptest.NewRecorder()
	AgentPlan(h.svc, func() ([]string, []byte) { return nil, nil }, slog.New(slog.DiscardHandler))(w, httptest.NewRequest(http.MethodGet, "/agent/bootstrap", nil), id)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("a plan without the leases = %d", w.Code)
	}
}
