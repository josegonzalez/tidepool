package reconcileapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
)

func edKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	return k
}

func TestNeedsAttentionHostKeys(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	v := h.running("one")
	id := pki.Identity{Kind: pki.KindVM, ID: v.ID}
	pinned, presented := edKey(t), edKey(t)
	check(t, h.keys.Report(h.Ctx, id, []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pinned)))}))
	if err := h.keys.Check(h.Ctx, id, presented); err == nil {
		t.Fatal("an unpinned key passed")
	}
	got := h.list()
	if got.HostKeysTotal != 1 || len(got.HostKeys) != 1 {
		t.Fatalf("host keys = %+v", got.HostKeys)
	}
	k := got.HostKeys[0]
	if k.VmId == nil || *k.VmId != v.ID || *k.VmName != "one" || k.HostId != nil || k.Owner != "ada" || k.Key.State != gen.HostKeyStateChanged ||
		k.Key.Fingerprint != hostkeys.Fingerprint(presented) || len(k.Pinned) != 1 || k.Pinned[0] != hostkeys.Fingerprint(pinned) {
		t.Errorf("host key = %+v", k)
	}
	_, err := h.Store.DB().Exec(`ALTER TABLE host_keys RENAME TO away`)
	check(t, err)
	h.send("ada", http.MethodGet, "/api/admin/needs-attention", "", http.StatusInternalServerError)
}
