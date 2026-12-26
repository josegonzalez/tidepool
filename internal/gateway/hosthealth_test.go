package gateway

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
)

// health sets the health recorded for the host.
func (h *hostEnv) health(state string) {
	h.t.Helper()
	if _, err := h.st.DB().Exec(`UPDATE hosts SET health = ?, health_changed_at = ?`, state, start); err != nil {
		h.t.Fatal(err)
	}
}

func (h *hostEnv) healthIs(want string) {
	h.t.Helper()
	got, err := h.svc.Host(h.ctx, h.caller, h.host.ID)
	if err != nil || got.Health != want {
		h.t.Errorf("health = %q, %v; want %q", got.Health, err, want)
	}
}

// TestUnreachableHost: a login is tried whatever the host's health is, and
// one that can't connect says since when it has been unreachable.
func TestUnreachableHost(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	h.health(hosts.HealthUnreachable)
	h.as("db-1", h.key, "deploy")
	h.healthIs(hosts.HealthOK)

	since := "unreachable since " + start.UTC().Format("2006-01-02 15:04 UTC")
	h.lookup = []string{"10.1.2.4"}
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, "couldn't connect") || strings.Contains(msg, "since") {
		t.Errorf("refused with %q", msg)
	}
	h.health(hosts.HealthUnreachable)
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, since) || strings.Contains(msg, "10.1.2.4") {
		t.Errorf("refused with %q", msg)
	}
	h.lookup = []string{"127.0.0.1"}
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, "leads to one Tidepool doesn't connect to") {
		t.Errorf("refused with %q", msg)
	}

	h.enroll()
	h.gw.o.DialHost = HostDialer(h.hub, h.sshd.port, nil)
	if msg := h.refused("db-1", h.key); !strings.Contains(msg, "not connected to Tidepool") || !strings.Contains(msg, since) {
		t.Errorf("refused with %q", msg)
	}
}

// TestReadHostKey: a check reads the key without a login, and says what
// kept it from one.
func TestReadHostKey(t *testing.T) {
	t.Parallel()
	h := newHostEnv(t)
	dial := func(ctx context.Context, _ hosts.Host) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", h.sshd.ln.Addr().String())
	}
	want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(h.sshd.authorizedHostKeys()[0]))
	if err != nil {
		t.Fatal(err)
	}
	key, err := ReadHostKey(dial)(h.ctx, h.host, nil)
	if err != nil || hostkeys.Fingerprint(key) != hostkeys.Fingerprint(want) {
		t.Fatalf("key = %v, %v", key, err)
	}
	if certs, _, _ := h.sshd.recorded(); len(certs) != 0 {
		t.Errorf("%d certificates were offered", len(certs))
	}
	for said, want := range map[string]string{
		"Not allowed at this time\r\n": "(it said: Not allowed at this time)",
		"-":                            "PerSourcePenalties",
		"SSH-2.0-x\r\n":                "handshake failed",
	} {
		h.sshd.mu.Lock()
		h.sshd.turnAway = said
		h.sshd.mu.Unlock()
		if _, err := ReadHostKey(dial)(h.ctx, h.host, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", said, err, want)
		}
	}
	gone := errors.New("no route")
	if _, err := ReadHostKey(func(context.Context, hosts.Host) (net.Conn, error) { return nil, gone })(h.ctx, h.host, nil); !errors.Is(err, gone) {
		t.Errorf("no connection = %v", err)
	}
}
