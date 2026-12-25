package tunnel

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// dotfilesHandler answers each dotfiles stream with the next of its
// answers, written as it is, and refuses the rest. It keeps the
// headers.
type dotfilesHandler struct {
	answers chan string
	got     chan Header
}

func (h dotfilesHandler) ServeStream(_ context.Context, hdr Header, s *Stream) {
	if hdr.Type != TypeDotfiles {
		s.Refuse("not a dotfiles run")
		return
	}
	if s.Accept() != nil {
		return
	}
	h.got <- hdr
	_, _ = s.Write([]byte(<-h.answers))
	_ = s.Close()
}

func TestDotfilesAgent(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	answers, got := make(chan string, 1), make(chan Header, 16)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), dotfilesHandler{answers: answers, got: got})
	tun := e.waitTunnel(t, "vm1")
	// The stream names the run to start.
	answers <- `{"started": true}`
	ans, err := DotfilesAgent(t.Context(), e.hub, tun.Agent, 42)
	if err != nil || !ans.Started || ans.Busy {
		t.Fatalf("run = %+v, %v", ans, err)
	}
	if h := <-got; h.Run != 42 || h.Probe {
		t.Errorf("the run's header = %+v", h)
	}
	// A run under way isn't an error.
	answers <- `{"busy": true}`
	if ans, err = tun.Dotfiles(t.Context(), 43); err != nil || ans.Started || !ans.Busy {
		t.Fatalf("busy = %+v, %v", ans, err)
	}
	// The agent's failure, and an answer that isn't one.
	for _, a := range []string{`{}`, `{"started": true, "busy": true}`} {
		answers <- a
		if _, err := tun.Dotfiles(t.Context(), 44); err == nil || !strings.Contains(err.Error(), "neither that a run started") ||
			errors.Is(err, ErrDotfilesUnanswered) {
			t.Errorf("%s = %v", a, err)
		}
	}
	answers <- `{"error": "the server has no owner's account"}`
	if _, err := tun.Dotfiles(t.Context(), 45); err == nil || !strings.Contains(err.Error(), "the server has no owner's account") {
		t.Errorf("failure = %v", err)
	}
	// An answer that can't be read is one that was lost: the agent took
	// the stream, and may have started the run.
	answers <- "nope"
	if _, err := tun.Dotfiles(t.Context(), 46); !errors.Is(err, ErrDotfilesUnanswered) || !strings.Contains(err.Error(), "reading the agent's dotfiles answer") {
		t.Errorf("garbage = %v", err)
	}
	for len(got) > 0 {
		<-got
	}
	// Without a run to start, the stream only asks whether one is under
	// way: busy, or neither. It starts none.
	for a, busy := range map[string]bool{`{}`: false, `{"busy": true}`: true} {
		answers <- a
		ans, err := tun.Dotfiles(t.Context(), 0)
		if err != nil || ans.Busy != busy || ans.Started {
			t.Errorf("asking with %s = %+v, %v", a, ans, err)
		}
		if h := <-got; h.Run != 0 || !h.Probe {
			t.Errorf("the question's header = %+v", h)
		}
	}
	answers <- `{"started": true}`
	if _, err := tun.Dotfiles(t.Context(), 0); err == nil {
		t.Error("a question that started a run succeeded")
	}
	if _, err := DotfilesAgent(t.Context(), e.hub, pki.Identity{Kind: pki.KindVM, ID: "nope"}, 1); !errors.Is(err, ErrNoTunnel) {
		t.Errorf("no tunnel: %v", err)
	}
}

func TestDotfilesRefused(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), refreshHandler{got: make(chan Header, 1)})
	tun := e.waitTunnel(t, "vm1")
	if _, err := tun.Dotfiles(t.Context(), 1); !errors.Is(err, ErrRefused) {
		t.Errorf("run = %v", err)
	}
}
