package gateway

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/hosts"
)

// only has the sshd take certificates that name the host with this id, and
// for "" any host's.
func (h *hostEnv) only(id string) {
	h.sshd.mu.Lock()
	defer h.sshd.mu.Unlock()
	h.sshd.named = id
}

// A certificate for one host is refused by another that trusts the same CA,
// for the same login (§7.35.3).
func TestCertificateNamesItsHost(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	second := h.register("db-2", map[string]string{"env": "prod"}).Host
	for id, names := range map[string][2]string{h.host.ID: {"db-1", "db-2"}, second.ID: {"db-2", "db-1"}} {
		h.only(id)
		h.as(names[0], h.key, "deploy")
		msg := h.refused(names[1], h.key)
		if !strings.Contains(msg, `didn't accept the login "deploy"`) || !strings.Contains(msg, "AuthorizedPrincipalsCommand /bin/echo tidepool:host:") {
			t.Errorf("%s at %s's sshd: %q", names[1], names[0], msg)
		}
	}

	// An admin may have one's name the plain login too.
	login := hosts.CertNamesLogin
	if _, err := h.svc.Update(h.ctx, h.caller, h.host.ID, hosts.HostChange{CertNames: &login}); err != nil {
		t.Fatal(err)
	}
	h.only("")
	h.as("db-1", h.key, "deploy")
	certs, _, _ := h.sshd.recorded()
	if got := certs[len(certs)-1].ValidPrincipals; !slices.Equal(got, []string{"tidepool:host:" + h.host.ID + ":deploy", "deploy"}) {
		t.Errorf("names = %q", got)
	}
	h.only(second.ID)
	if msg := h.refused("db-1", h.key); strings.Contains(msg, "AuthorizedPrincipalsCommand") {
		t.Errorf("a host with login: %q", msg)
	}
}

// Asking a host's sshd whether it takes the host's name logs nobody in, and
// only an answer of sshd's is one.
func TestTryHostName(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.agentHost()
	host, err := h.svc.Host(h.ctx, h.caller, h.host.ID)
	if err != nil {
		t.Fatal(err)
	}
	try := func(what string, want, answered bool) {
		t.Helper()
		if ok, err := h.gw.TryHostName(h.ctx, host, "deploy"); ok != want || (err == nil) != answered {
			t.Errorf("%s = %v, %v", what, ok, err)
		}
	}
	h.only(host.ID)
	try("its own name", true, true)
	if n := h.sshd.connCount(); n != 0 {
		t.Errorf("%d logins", n)
	}
	h.only("another")
	try("another host's name", false, true)
	h.only(host.ID)
	h.sshd.mu.Lock()
	h.sshd.turnAway = "Not allowed at this time\r\n"
	h.sshd.mu.Unlock()
	try("an sshd that turns it away", false, false)
	h.gw.o.DialHost = func(context.Context, hosts.Host) (net.Conn, error) { return nil, net.ErrClosed }
	try("no way there", false, false)
	h.gw.o.DialHost = nil
	try("no dialer", false, false)
}

// A host whose sshd stopped taking its own name is reached again at the
// next login, but a login it refuses for another reason changes nothing.
func TestRefusedNamesChecked(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.agentHost()
	if _, err := h.st.DB().Exec(`UPDATE hosts SET cert_names = 'login'`); err != nil {
		t.Fatal(err)
	}
	h.only(h.host.ID)
	if ok, err := h.svc.TryNames(h.ctx, h.host.ID, "other"); !ok || err != nil {
		t.Fatalf("tried = %v, %v", ok, err)
	}
	h.as("db-1", h.key, "deploy")
	refuse := func(login string) {
		h.sshd.mu.Lock()
		defer h.sshd.mu.Unlock()
		h.sshd.refuseLogin = login
	}
	only := func(what string, want bool) {
		t.Helper()
		if got, err := h.svc.Host(h.ctx, h.caller, h.host.ID); err != nil || got.NamedOnly() != want {
			t.Errorf("%s: named only %v, %v", what, got.NamedOnly(), err)
		}
	}
	refuse("deploy")
	msg := h.refused("db-1", h.key)
	if !strings.Contains(msg, "the agent's AuthorizedPrincipalsCommand line") || !strings.Contains(msg, "tidepool:host:"+h.host.ID+":%u") {
		t.Errorf("refused with %q", msg)
	}
	only("another reason", true)
	refuse("")
	// Its admin has taken the line out.
	h.sshd.mu.Lock()
	h.sshd.loginOnly = true
	h.sshd.mu.Unlock()
	h.refused("db-1", h.key)
	only("the name refused", false)
	h.as("db-1", h.key, "deploy")
	// Where an admin said that it takes the name, the refusal has the way
	// back.
	host := hosts.CertNamesHost
	if _, err := h.svc.Update(h.ctx, h.caller, h.host.ID, hosts.HostChange{CertNames: &host}); err != nil {
		t.Fatal(err)
	}
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, "tidepool hosts edit db-1 --certificate-names login") {
		t.Errorf("refused with %q", msg)
	}
}
