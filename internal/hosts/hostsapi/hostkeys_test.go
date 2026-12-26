package hostsapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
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
	named := func(fps ...string) string {
		b, _ := json.Marshal(gen.HostKeyAccept{Fingerprints: fps})
		return string(b)
	}
	h.expect("vera", http.MethodPost, admin+ks[0].Id+"/accept", named(ks[0].Fingerprint), http.StatusForbidden)
	h.expect("vera", http.MethodPost, admin+ks[0].Id+"/dismiss", "", http.StatusForbidden)
	h.expect("vera", http.MethodPost, "/api/hosts/"+id+"/host-keys", fmt.Sprintf(`{"host_key":%q}`, pasted), http.StatusForbidden)

	var k gen.HostKey
	if resp := h.expect("ada", http.MethodPost, admin+ks[0].Id+"/accept", named(ks[0].Fingerprint, ks[1].Fingerprint), http.StatusConflict); code(t, resp) != "keys_changed" {
		t.Errorf("accepting others than those shown = %s", resp.Body)
	}
	h.expect("ada", http.MethodPost, admin+ks[0].Id+"/accept", named(ks[0].Fingerprint), http.StatusOK).JSON(t, &k)
	if k.State != gen.HostKeyStatePinned || k.DecidedBy == nil || *k.DecidedBy != "U1" {
		t.Errorf("accepted = %+v", k)
	}
	h.expect("ada", http.MethodPost, admin+ks[0].Id+"/accept", named(ks[0].Fingerprint), http.StatusConflict)
	h.expect("ada", http.MethodPost, admin+ks[1].Id+"/accept", "{", http.StatusBadRequest)
	h.expect("ada", http.MethodPost, admin+ks[1].Id+"/dismiss", "", http.StatusOK).JSON(t, &k)
	if k.State != gen.HostKeyStateRetired {
		t.Errorf("dismissed = %+v", k)
	}
	h.expect("ada", http.MethodPost, admin+"nope/dismiss", "", http.StatusNotFound)
	h.expect("ada", http.MethodPost, "/api/admin/hosts/nope/host-keys/x/accept", named("SHA256:x"), http.StatusNotFound)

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
	if after.Decisions == nil || len(*after.Decisions) != 1 {
		t.Fatalf("decisions = %+v", after.Decisions)
	}
	d := (*after.Decisions)[0]
	if d.KeyId != after.Items[0].Id || d.Sharing == nil || len(d.Keys) != 1 || d.Keys[0].KnownTotal != 1 || d.Keys[0].Known[0].Name != "nas" {
		t.Errorf("decision = %+v", d)
	}
	// Only admins learn who else has a key.
	var vera gen.HostKeyList
	h.expect("vera", http.MethodGet, "/api/hosts/"+id+"/host-keys", "", http.StatusOK).JSON(t, &vera)
	if vera.Decisions != nil {
		t.Errorf("vera's decisions = %+v", *vera.Decisions)
	}
	accept := "/api/admin/hosts/h1/host-keys/" + after.Items[0].Id + "/accept"
	shared := func(resp apitest.Response) string {
		t.Helper()
		var e gen.Error
		resp.JSON(t, &e)
		if e.Error.Code != "key_shared" || !strings.Contains(e.Error.Message, "Other machines have or had one of these SSH host keys: ") ||
			e.Error.Details == nil {
			t.Fatalf("a shared key = %s", resp.Body)
		}
		return (*e.Error.Details)["sharing"].(string)
	}
	if got := shared(h.expect("ada", http.MethodPost, accept, named(d.Keys[0].Fingerprint), http.StatusConflict)); got != *d.Sharing {
		t.Errorf("sharing = %q, want %q", got, *d.Sharing)
	}
	body, _ := json.Marshal(gen.HostKeyAccept{Fingerprints: []string{d.Keys[0].Fingerprint}, Sharing: d.Sharing})
	h.expect("ada", http.MethodPost, accept, string(body), http.StatusOK)

	// So does registering or pasting a host with it, and a code for a key
	// nobody has any more isn't taken.
	copied := func(name, sharing string) string {
		return fmt.Sprintf(`{"name":%q,"address":"10.0.0.6","profile":"web","host_key":%q,"host_key_sharing":%q}`, name, pasted, sharing)
	}
	sharing := shared(h.expect("ada", http.MethodPost, "/api/hosts", copied("copy", ""), http.StatusConflict))
	h.expect("ada", http.MethodPost, "/api/hosts", copied("copy", sharing), http.StatusCreated).JSON(t, &reg)
	free, _ := edKey(t)
	pin := "/api/hosts/" + reg.Host.Id + "/host-keys"
	if resp := h.expect("ada", http.MethodPost, pin, fmt.Sprintf(`{"host_key":%q,"sharing":%q}`, free, sharing), http.StatusConflict); !strings.Contains(string(resp.Body), "changed since") {
		t.Errorf("a code for a key nobody has = %s", resp.Body)
	}
	// The message names five of the machines.
	for i := range 7 {
		name := fmt.Sprintf("copy-%d", i)
		sharing = shared(h.expect("ada", http.MethodPost, "/api/hosts", copied(name, ""), http.StatusConflict))
		h.expect("ada", http.MethodPost, "/api/hosts", copied(name, sharing), http.StatusCreated)
	}
	if resp := h.expect("ada", http.MethodPost, "/api/hosts", copied("last", ""), http.StatusConflict); !strings.Contains(string(resp.Body), " and 5 more. ") {
		t.Errorf("a key ten machines have = %s", resp.Body)
	}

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
