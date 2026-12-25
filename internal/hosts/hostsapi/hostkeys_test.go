package hostsapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
)

func edKey(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), k
}

func TestHostKeysAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles", `{"name":"web","spec":{}}`, http.StatusCreated)
	var reg gen.HostRegistered
	h.expect("ada", http.MethodPost, "/api/hosts", `{"name":"nas","address":"10.0.0.5","profile":"web","labels":{"env":"prod"}}`,
		http.StatusCreated).JSON(t, &reg)
	id := reg.Host.Id
	if reg.Host.HostKeyState != nil {
		t.Errorf("a new host's keys = %q", *reg.Host.HostKeyState)
	}
	host := pki.Identity{Kind: pki.KindHost, ID: id}
	_, shown := edKey(t)
	_, other := edKey(t)
	_ = h.keys.Check(t.Context(), host, shown)
	_ = h.keys.Check(t.Context(), host, other)

	list := func(user string) []gen.HostKey {
		t.Helper()
		var out gen.HostKeyList
		h.expect(user, http.MethodGet, "/api/hosts/"+id+"/host-keys", "", http.StatusOK).JSON(t, &out)
		return out.Items
	}
	ks := list("ada")
	if len(ks) != 2 || ks[0].State != gen.HostKeyStatePending || ks[0].Source != gen.HostKeySourceFirstUse {
		t.Fatalf("keys = %+v", ks)
	}
	// Whoever sees the host sees its keys, and only admins decide.
	h.expect("vera", http.MethodGet, "/api/hosts/"+id+"/host-keys", "", http.StatusNotFound)
	h.perms["vera"] = permissions.Permissions{HostLogins: []permissions.HostLogin{{Labels: permissions.Labels{"env": "prod"}, Logins: []string{"x"}}}}
	if len(list("vera")) != 2 {
		t.Error("vera doesn't see the keys")
	}
	admin := "/api/admin/hosts/" + id + "/host-keys/"
	pasted, _ := edKey(t)
	h.expect("vera", http.MethodPost, admin+ks[0].Id+"/accept", "", http.StatusForbidden)
	h.expect("vera", http.MethodPost, admin+ks[0].Id+"/dismiss", "", http.StatusForbidden)
	h.expect("vera", http.MethodPost, "/api/hosts/"+id+"/host-keys", fmt.Sprintf(`{"host_key":%q}`, pasted), http.StatusForbidden)

	var k gen.HostKey
	h.expect("ada", http.MethodPost, admin+ks[0].Id+"/accept", "", http.StatusOK).JSON(t, &k)
	if k.State != gen.HostKeyStatePinned || k.DecidedBy == nil || *k.DecidedBy != "U1" {
		t.Errorf("accepted = %+v", k)
	}
	h.expect("ada", http.MethodPost, admin+ks[0].Id+"/accept", "", http.StatusConflict)
	h.expect("ada", http.MethodPost, admin+ks[1].Id+"/accept?shared=maybe", "", http.StatusBadRequest)
	h.expect("ada", http.MethodPost, admin+ks[1].Id+"/dismiss", "", http.StatusOK).JSON(t, &k)
	if k.State != gen.HostKeyStateRetired {
		t.Errorf("dismissed = %+v", k)
	}
	h.expect("ada", http.MethodPost, admin+"nope/dismiss", "", http.StatusNotFound)
	h.expect("ada", http.MethodPost, "/api/admin/hosts/nope/host-keys/x/accept", "", http.StatusNotFound)

	// Pasting.
	var after gen.HostKeyList
	h.expect("ada", http.MethodPost, "/api/hosts/"+id+"/host-keys", fmt.Sprintf(`{"host_key":%q}`, pasted), http.StatusOK).JSON(t, &after)
	if len(after.Items) != 2 {
		t.Errorf("keys = %+v", after.Items)
	}
	h.expect("ada", http.MethodPost, "/api/hosts/"+id+"/host-keys", fmt.Sprintf(`{"host_key":%q,"replace":true}`, pasted), http.StatusOK).JSON(t, &after)
	if len(after.Items) != 1 || after.Items[0].Source != gen.HostKeySourcePasted {
		t.Errorf("keys = %+v", after.Items)
	}
	h.expect("ada", http.MethodPost, "/api/hosts/"+id+"/host-keys", `{"host_key":"nonsense"}`, http.StatusBadRequest)
	h.expect("ada", http.MethodPost, "/api/hosts/"+id+"/host-keys", `{`, http.StatusBadRequest)
	var got gen.Host
	h.expect("vera", http.MethodGet, "/api/hosts/"+id, "", http.StatusOK).JSON(t, &got)
	if got.HostKeyState == nil || *got.HostKeyState != gen.HostHostKeyStatePinned {
		t.Errorf("the host's key state = %v", got.HostKeyState)
	}

	// A host with an agent that reports the same key waits, and accepting
	// it for both takes the admin's word.
	h.agentHost("h1")
	resp := h.expect("ada", http.MethodPost, "/api/hosts/h1/host-keys", fmt.Sprintf(`{"host_key":%q}`, pasted), http.StatusConflict)
	if code(t, resp) != "agent_host" {
		t.Errorf("pasting a host with an agent's key = %s", resp.Body)
	}
	if err := h.keys.Report(t.Context(), pki.Identity{Kind: pki.KindHost, ID: "h1"}, []string{pasted}); err != nil {
		t.Fatal(err)
	}
	after = gen.HostKeyList{}
	h.expect("ada", http.MethodGet, "/api/hosts/h1/host-keys", "", http.StatusOK).JSON(t, &after)
	if len(after.Items) != 1 || after.Items[0].State != gen.HostKeyStatePending || after.Items[0].DecidedBy != nil {
		t.Fatalf("a copied key = %+v", after.Items)
	}
	accept := "/api/admin/hosts/h1/host-keys/" + after.Items[0].Id + "/accept"
	for _, q := range []string{"", "?shared=false"} {
		if resp := h.expect("ada", http.MethodPost, accept+q, "", http.StatusConflict); code(t, resp) != "key_shared" ||
			!strings.Contains(string(resp.Body), "pinned for nas too") {
			t.Errorf("accepting a shared key = %s", resp.Body)
		}
	}
	h.expect("ada", http.MethodPost, accept+"?shared=true", "", http.StatusOK)

	h.expect("ada", http.MethodPost, "/api/hosts/"+id+"/deregister", "", http.StatusOK)
	h.expect("ada", http.MethodPost, admin+ks[0].Id+"/dismiss", "", http.StatusConflict)
	h.expect("ada", http.MethodGet, "/api/hosts/"+id+"/host-keys", "", http.StatusOK)
}

func TestHostKeysAPIFailures(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.agentHost("h1")
	h.breakHosts()
	h.expect("ada", http.MethodGet, "/api/hosts/h1/host-keys", "", http.StatusInternalServerError)
}
