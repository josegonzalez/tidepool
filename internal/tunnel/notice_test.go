package tunnel

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// noticeHandler accepts notice streams, passing on their headers, and
// refuses the rest.
type noticeHandler struct{ got chan Header }

func (h noticeHandler) ServeStream(_ context.Context, hdr Header, s *Stream) {
	if hdr.Type != TypeNotice {
		s.Refuse("not a notice")
		return
	}
	h.got <- hdr
	_ = s.Accept()
}

func TestNoticeAgent(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	got := make(chan Header, 2)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), noticeHandler{got: got})
	tun := e.waitTunnel(t, "vm1")
	if err := NoticeAgent(t.Context(), e.hub, tun.Agent, "brave-otter stops for being idle in 15 minutes"); err != nil {
		t.Fatal(err)
	}
	if h := <-got; h.Message != "brave-otter stops for being idle in 15 minutes" {
		t.Errorf("message = %q", h.Message)
	}
	// A long message is cut, whole runes kept.
	if err := tun.Notice(t.Context(), strings.Repeat("é", MaxNotice)); err != nil {
		t.Fatal(err)
	}
	if h := <-got; len(h.Message) > MaxNotice || !strings.HasPrefix(h.Message, "éé") || strings.ContainsRune(h.Message, '�') {
		t.Errorf("message of %d bytes", len(h.Message))
	}
	// An agent without a tunnel has none.
	if err := NoticeAgent(t.Context(), e.hub, pki.Identity{Kind: pki.KindVM, ID: "nope"}, "x"); !errors.Is(err, ErrNoTunnel) {
		t.Errorf("no tunnel: %v", err)
	}
}

func TestNoticeRefused(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	// An agent of a version without notices refuses them.
	go c.Serve(t.Context(), refreshHandler{got: make(chan Header, 1)})
	tun := e.waitTunnel(t, "vm1")
	if err := tun.Notice(t.Context(), "x"); !errors.Is(err, ErrRefused) {
		t.Errorf("notice = %v", err)
	}
}
