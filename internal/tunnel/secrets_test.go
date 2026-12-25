package tunnel

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// secretsHandler answers each secrets stream with the next of its
// answers and refuses the rest, keeping the headers.
type secretsHandler struct {
	answers chan string
	got     chan Header
}

func (h secretsHandler) ServeStream(_ context.Context, hdr Header, s *Stream) {
	if hdr.Type != TypeSecrets {
		s.Refuse("not a secrets refresh")
		return
	}
	if s.Accept() != nil {
		return
	}
	h.got <- hdr
	_, _ = s.Write([]byte(<-h.answers))
	_ = s.Close()
}

func TestSecretsAgent(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	answers, got := make(chan string, 1), make(chan Header, 16)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), secretsHandler{answers: answers, got: got})
	tun := e.waitTunnel(t, "vm1")
	answers <- `{"started": true}`
	ans, err := SecretsAgent(t.Context(), e.hub, tun.Agent, 42)
	if err != nil || !ans.Started || ans.Busy {
		t.Fatalf("refresh = %+v, %v", ans, err)
	}
	if h := <-got; h.Run != 42 || h.Probe {
		t.Errorf("the refresh's header = %+v", h)
	}
	answers <- `{}`
	if ans, err := tun.Secrets(t.Context(), 0); err != nil || ans.Busy || ans.Started {
		t.Errorf("asking = %+v, %v", ans, err)
	}
	if h := <-got; !h.Probe {
		t.Errorf("the question's header = %+v", h)
	}
	answers <- `{"error": "the agent is stopping"}`
	if _, err := tun.Secrets(t.Context(), 43); err == nil || !strings.Contains(err.Error(), "couldn't refresh the secrets: the agent is stopping") {
		t.Errorf("failure = %v", err)
	}
	<-got
	answers <- "nope"
	if _, err := tun.Secrets(t.Context(), 44); !errors.Is(err, ErrSecretsUnanswered) || errors.Is(err, ErrDotfilesUnanswered) ||
		!strings.Contains(err.Error(), "reading the agent's secrets answer") {
		t.Errorf("garbage = %v", err)
	}
	if _, err := SecretsAgent(t.Context(), e.hub, pki.Identity{Kind: pki.KindVM, ID: "nope"}, 1); !errors.Is(err, ErrNoTunnel) {
		t.Errorf("no tunnel: %v", err)
	}
	// An agent of a version without secrets streams refuses them.
	c2 := e.dial(t, "vm2", 10)
	go c2.Serve(t.Context(), dotfilesHandler{answers: answers, got: got})
	if _, err := e.waitTunnel(t, "vm2").Secrets(t.Context(), 1); !errors.Is(err, ErrRefused) {
		t.Errorf("an older agent = %v", err)
	}
}
