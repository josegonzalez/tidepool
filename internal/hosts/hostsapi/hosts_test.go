package hostsapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

func keyLine(t *testing.T) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func jsonString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestHosts(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var web, db gen.HostProfile
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles", `{"name":"web","spec":{"description":"Web servers"}}`, http.StatusCreated).JSON(t, &web)
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles", `{"name":"db","spec":{}}`, http.StatusCreated).JSON(t, &db)
	h.perms["vera"] = permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{
		{Profiles: []string{web.Id}, Labels: permissions.Labels{"env": "*"}}}}

	// An admin registers an agentless host, pinning its pasted key.
	var reg gen.HostRegistered
	h.expect("ada", http.MethodPost, "/api/hosts", `{"name":"nas","address":"10.0.0.5","profile":"web","labels":{"env":"prod"},"host_key":`+
		jsonString(t, keyLine(t))+`}`, http.StatusCreated).JSON(t, &reg)
	if reg.Host.Port == nil || *reg.Host.Port != 22 || reg.HostKeyFingerprint == nil || reg.Host.ProfileName != "web" || len(reg.Host.Labels) != 1 {
		t.Fatalf("registered = %+v", reg)
	}
	id := reg.Host.Id
	if c := code(t, h.expect("vera", http.MethodPost, "/api/hosts", `{"name":"x","address":"a.b","profile":"web"}`, http.StatusForbidden)); c != "forbidden" {
		t.Errorf("a developer registering = %s", c)
	}
	if c := code(t, h.expect("ada", http.MethodPost, "/api/hosts", `{"name":"NAS","address":"a.b","profile":"web"}`, http.StatusConflict)); c != "name_taken" {
		t.Errorf("a taken name = %s", c)
	}
	h.expect("ada", http.MethodPost, "/api/hosts", `{"name":"y","address":"a b","profile":"web"}`, http.StatusBadRequest)
	h.expect("ada", http.MethodPost, "/api/hosts", `{"name":`, http.StatusBadRequest)

	// Lists and reads, by what the caller can see.
	var list gen.HostList
	h.expect("ada", http.MethodGet, "/api/hosts", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 {
		t.Errorf("admin's list = %+v", list)
	}
	h.expect("vera", http.MethodGet, "/api/hosts", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 || list.Items[0].Id != id {
		t.Errorf("vera's list = %+v", list)
	}
	h.expect("bob", http.MethodGet, "/api/hosts", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 0 {
		t.Errorf("bob's list = %+v", list)
	}
	h.expect("bob", http.MethodGet, "/api/hosts/"+id, "", http.StatusNotFound)
	h.expect("broken", http.MethodGet, "/api/hosts", "", http.StatusInternalServerError)
	var got gen.Host
	h.expect("vera", http.MethodGet, "/api/hosts/"+id, "", http.StatusOK).JSON(t, &got)
	if got.Address == nil || *got.Address != "10.0.0.5" {
		t.Errorf("show = %+v", got)
	}

	// Labels: vera edits within her scope.
	h.expect("vera", http.MethodPatch, "/api/hosts/"+id+"/labels", `{"set":{"env":"staging"}}`, http.StatusOK).JSON(t, &got)
	if got.Labels[0].Value != "staging" || got.Labels[0].Source != gen.HostLabelSourceUi {
		t.Errorf("labels = %+v", got.Labels)
	}
	if c := code(t, h.expect("vera", http.MethodPatch, "/api/hosts/"+id+"/labels", `{"set":{"zone":"a"}}`, http.StatusForbidden)); c != "forbidden" {
		t.Errorf("out of scope = %s", c)
	}
	h.expect("ada", http.MethodPatch, "/api/hosts/"+id+"/labels", `{"remove":["env"],"set":{"os":"x"}}`, http.StatusBadRequest)
	h.expect("ada", http.MethodPatch, "/api/hosts/"+id+"/labels", `{"remove":["gone"]}`, http.StatusOK)
	h.expect("ada", http.MethodPatch, "/api/hosts/"+id+"/labels", `{`, http.StatusBadRequest)

	// An admin changes the host.
	h.expect("ada", http.MethodPatch, "/api/admin/hosts/"+id, `{"profile":"db","address":"nas.internal","port":2222}`, http.StatusOK).JSON(t, &got)
	if got.ProfileName != "db" || *got.Port != 2222 {
		t.Errorf("updated = %+v", got)
	}
	h.expect("vera", http.MethodPatch, "/api/admin/hosts/"+id, `{"port":22}`, http.StatusForbidden)
	h.expect("ada", http.MethodPatch, "/api/admin/hosts/"+id, `{"port":0}`, http.StatusBadRequest)
	h.expect("ada", http.MethodPatch, "/api/admin/hosts/"+id, `{`, http.StatusBadRequest)

	// Join tokens.
	var tok gen.HostJoinToken
	h.expect("vera", http.MethodPost, "/api/host-join-tokens", `{"profile":"web","labels":{"env":"dev"}}`, http.StatusCreated).JSON(t, &tok)
	if !strings.HasPrefix(tok.Token, "tpj_") || tok.ProfileName != "web" || tok.Labels["env"] != "dev" || tok.HostId != nil {
		t.Errorf("token = %+v", tok)
	}
	h.expect("vera", http.MethodPost, "/api/host-join-tokens", `{"profile":"db","labels":{"env":"dev"}}`, http.StatusForbidden)
	h.expect("vera", http.MethodPost, "/api/host-join-tokens", `{"profile":"nope"}`, http.StatusForbidden)
	var toks gen.HostJoinTokenList
	h.expect("ada", http.MethodGet, "/api/admin/host-join-tokens", "", http.StatusOK).JSON(t, &toks)
	if len(toks.Items) != 1 || toks.Items[0].Id != tok.Id || toks.Items[0].ProfileName != "web" || toks.Items[0].Labels["env"] != "dev" {
		t.Errorf("join tokens = %+v", toks)
	}
	h.expect("vera", http.MethodGet, "/api/admin/host-join-tokens", "", http.StatusForbidden)
	h.expect("vera", http.MethodPost, "/api/host-join-tokens", `{"profile":"web","host_id":"`+id+`"}`, http.StatusBadRequest)
	h.expect("vera", http.MethodPost, "/api/host-join-tokens", `{`, http.StatusBadRequest)
	h.expect("bob", http.MethodDelete, "/api/host-join-tokens/"+tok.Id, "", http.StatusNotFound)
	h.expect("vera", http.MethodDelete, "/api/host-join-tokens/"+tok.Id, "", http.StatusNoContent)
	h.expect("broken", http.MethodGet, "/api/host-profiles", "", http.StatusInternalServerError)

	var sums gen.HostProfileSummaryList
	h.expect("vera", http.MethodGet, "/api/host-profiles", "", http.StatusOK).JSON(t, &sums)
	if len(sums.Items) != 1 || sums.Items[0].Name != "web" || sums.Items[0].Description == nil {
		t.Errorf("summaries = %+v", sums)
	}
	h.expect("ada", http.MethodGet, "/api/host-profiles", "", http.StatusOK).JSON(t, &sums)
	if len(sums.Items) != 2 {
		t.Errorf("admin's summaries = %+v", sums)
	}

	// Deregistering: the host is db's now, outside vera's scope.
	h.expect("vera", http.MethodPost, "/api/hosts/"+id+"/deregister", "", http.StatusNotFound)
	var d gen.HostDeregistered
	h.expect("ada", http.MethodPost, "/api/hosts/"+id+"/deregister", "", http.StatusOK).JSON(t, &d)
	if d.Host.State != gen.Deregistered || d.Host.DeregisteredAt == nil || d.JoinTokensRevoked != 0 {
		t.Errorf("deregistered = %+v", d)
	}
	if c := code(t, h.expect("ada", http.MethodPost, "/api/hosts/"+id+"/deregister", "", http.StatusConflict)); c != "deregistered" {
		t.Errorf("deregistering again = %s", c)
	}
	h.expect("ada", http.MethodGet, "/api/hosts/"+id, "", http.StatusOK)
}

func TestNoPermissions(t *testing.T) {
	t.Parallel()
	if p, err := noPerms(t.Context(), "u"); err != nil || len(p.EnrollHosts) != 0 {
		t.Errorf("noPerms = %+v, %v", p, err)
	}
}

func TestAgentHostAddress(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var web gen.HostProfile
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles", `{"name":"web","spec":{}}`, http.StatusCreated).JSON(t, &web)
	if _, err := h.st.DB().Exec(`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at)
		VALUES ('h1', 'web1', ?, 'agent', 'active', 'U1', ?, ?)`, web.Id, start, start); err != nil {
		t.Fatal(err)
	}
	if c := code(t, h.expect("ada", http.MethodPatch, "/api/admin/hosts/h1", `{"address":"a.b"}`, http.StatusConflict)); c != "agent_host" {
		t.Errorf("an agent host's address = %s", c)
	}
	var got gen.Host
	h.expect("ada", http.MethodGet, "/api/hosts/h1", "", http.StatusOK).JSON(t, &got)
	if got.Address != nil || got.Port != nil || got.Mode != gen.HostModeAgent {
		t.Errorf("agent host = %+v", got)
	}
	var tok gen.HostJoinToken
	h.expect("ada", http.MethodPost, "/api/host-join-tokens", `{"profile":"web","host_id":"h1"}`, http.StatusCreated).JSON(t, &tok)
	if tok.HostId == nil || *tok.HostId != "h1" {
		t.Errorf("re-enroll token = %+v", tok)
	}
}
