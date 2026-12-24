package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// homeApplyHandler answers home_apply streams with answer, written as
// it is, and refuses the rest.
type homeApplyHandler struct {
	got    chan Header
	answer func(confirm bool) string
}

func (h homeApplyHandler) ServeStream(_ context.Context, hdr Header, s *Stream) {
	if hdr.Type != TypeHomeApply {
		s.Refuse("not a home apply")
		return
	}
	h.got <- hdr
	if s.Accept() != nil {
		return
	}
	_, _ = s.Write([]byte(h.answer(hdr.Confirm)))
	_ = s.Close()
}

func TestHomeApplyAgent(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	got := make(chan Header, 4)
	answer := func(confirm bool) string {
		var r homeseed.Result
		r.Wrote(".bashrc", confirm)
		b, _ := json.Marshal(HomeApplyAnswer{Result: r})
		return string(b)
	}
	h := homeApplyHandler{got: got, answer: func(confirm bool) string { return answer(confirm) }}
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), h)
	tun := e.waitTunnel(t, "vm1")
	res, err := HomeApplyAgent(t.Context(), e.hub, tun.Agent, &homeseed.Preview{})
	if err != nil || res.WrittenCount != 1 || res.OverwrittenCount != 1 {
		t.Fatalf("apply = %+v, %v", res, err)
	}
	if hdr := <-got; !hdr.Confirm {
		t.Error("confirm wasn't sent")
	}
	if res, err = tun.HomeApply(t.Context(), nil); err != nil || res.OverwrittenCount != 0 {
		t.Errorf("preview = %+v, %v", res, err)
	}
	<-got
	// The agent's failure, and an answer that isn't one.
	answer = func(bool) string { return `{"error": "the home isn't a directory"}` }
	if _, err := tun.HomeApply(t.Context(), &homeseed.Preview{}); err == nil || !strings.Contains(err.Error(), "the home isn't a directory") {
		t.Errorf("failure = %v", err)
	}
	<-got
	answer = func(bool) string { return "nope" }
	if _, err := tun.HomeApply(t.Context(), &homeseed.Preview{}); err == nil || !strings.Contains(err.Error(), "reading the agent's home_apply answer") {
		t.Errorf("garbage = %v", err)
	}
	<-got
	if _, err := HomeApplyAgent(t.Context(), e.hub, pki.Identity{Kind: pki.KindVM, ID: "nope"}, nil); !errors.Is(err, ErrNoTunnel) {
		t.Errorf("no tunnel: %v", err)
	}
}

func TestHomeApplyRefused(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), refreshHandler{got: make(chan Header, 1)})
	tun := e.waitTunnel(t, "vm1")
	if _, err := tun.HomeApply(t.Context(), nil); !errors.Is(err, ErrRefused) {
		t.Errorf("apply = %v", err)
	}
}
