package tunnel

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// guestHandler answers guest streams by writing result, or the raw
// bytes when set, or nothing until the stream ends when hang is set,
// and refuses the rest.
type guestHandler struct {
	result GuestResult
	raw    string
	hang   bool
	// got, when set, receives the request read.
	got chan GuestRequest
}

func (h guestHandler) ServeStream(_ context.Context, hdr Header, s *Stream) {
	if hdr.Type != TypeGuest {
		s.Refuse("not a guest")
		return
	}
	if err := s.Accept(); err != nil {
		return
	}
	defer func() { _ = s.Close() }()
	req, err := ReadGuestRequest(s)
	if err != nil {
		return
	}
	if h.got != nil {
		h.got <- req
	}
	switch {
	case h.hang:
		buf := make([]byte, 1)
		_, _ = s.Read(buf)
	case h.raw != "":
		_, _ = s.Write([]byte(h.raw))
	default:
		_ = WriteGuestResult(s, h.result)
	}
}

var guestRequest = GuestRequest{Login: "gus", UID: 10001, GID: 10001, Principal: "tidepool:vm1:gus"}

func TestGuestAgent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		h       guestHandler
		killed  int
		wantErr string
	}{
		{"made", guestHandler{result: GuestResult{OK: true}}, 0, ""},
		{"ended", guestHandler{result: GuestResult{OK: true, Killed: 3}}, 3, ""},
		{"failed", guestHandler{result: GuestResult{Error: "useradd: exit status 9\xff"}}, 0, "the agent couldn't set up the account: useradd: exit status 9"},
		{"garbled", guestHandler{raw: "\x00\x02{]"}, 0, "asking for a guest account"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newTEnv(t)
			tc.h.got = make(chan GuestRequest, 1)
			c := e.dial(t, "vm1", 10)
			go c.Serve(t.Context(), tc.h)
			tun := e.waitTunnel(t, "vm1")
			killed, err := GuestAgent(t.Context(), e.hub, tun.Agent, guestRequest)
			if got := <-tc.h.got; got != guestRequest {
				t.Errorf("the agent read %+v", got)
			}
			if tc.wantErr == "" {
				if err != nil || killed != tc.killed {
					t.Errorf("Guest = %d, %v", killed, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Guest = %d, %v", killed, err)
			}
			if tc.name == "failed" && !errors.Is(err, ErrGuestFailed) {
				t.Errorf("err = %v, want ErrGuestFailed", err)
			}
		})
	}
}

func TestGuestTimesOutRefusedAndNoTunnel(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), guestHandler{hang: true})
	tun := e.waitTunnel(t, "vm1")
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := tun.Guest(ctx, guestRequest); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Guest = %v", err)
	}
	// An agent of a version without guest streams refuses them.
	old := e.dial(t, "vm2", 11)
	go old.Serve(t.Context(), noticeHandler{got: make(chan Header, 1)})
	if _, err := e.waitTunnel(t, "vm2").Guest(t.Context(), guestRequest); !errors.Is(err, ErrRefused) {
		t.Errorf("an old agent: %v", err)
	}
	if _, err := GuestAgent(t.Context(), e.hub, pki.Identity{Kind: pki.KindVM, ID: "nope"}, guestRequest); !errors.Is(err, ErrNoTunnel) {
		t.Errorf("no tunnel: %v", err)
	}
}
