package tunnel

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// directHandler answers direct streams with result, or the raw bytes when
// set, or nothing until the stream ends when hang is set, and refuses the
// rest.
type directHandler struct {
	result DirectResult
	raw    string
	hang   bool
	got    chan DirectSet
}

func (h directHandler) ServeStream(_ context.Context, hdr Header, s *Stream) {
	if hdr.Type != TypeDirect {
		s.Refuse("not a set of direct logins")
		return
	}
	if err := s.Accept(); err != nil {
		return
	}
	defer func() { _ = s.Close() }()
	d, err := ReadDirectSet(s)
	if err != nil {
		return
	}
	if h.got != nil {
		h.got <- d
	}
	switch {
	case h.hang:
		_, _ = s.Read(make([]byte, 1))
	case h.raw != "":
		_, _ = s.Write([]byte(h.raw))
	default:
		_ = WriteDirectResult(s, h.result)
	}
}

func TestDirectAgent(t *testing.T) {
	t.Parallel()
	// As large as one gets.
	full := DirectSet{Revision: 1 << 40}
	for range MaxDirectLogins {
		full.Logins = append(full.Logins, DirectLogin{Lease: strings.Repeat("a", 26), Login: strings.Repeat("b", 32), AgentForwarding: false})
	}
	for name, tc := range map[string]struct {
		h    directHandler
		want string
	}{
		"in place": {directHandler{result: DirectResult{OK: true, Refused: slices.Repeat([]string{strings.Repeat("r", 32)}, 256)}}, ""},
		"failed":   {directHandler{result: DirectResult{Error: "read-only file system\xff"}}, "couldn't let in the direct logins: read-only file system"},
		"garbled":  {directHandler{raw: "\x00\x02{]"}, "giving the agent the direct logins"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newTEnv(t)
			tc.h.got = make(chan DirectSet, 1)
			c := e.dial(t, "vm1", 10)
			go c.Serve(t.Context(), tc.h)
			tun := e.waitTunnel(t, "vm1")
			refused, err := DirectAgent(t.Context(), e.hub, tun.Agent, full)
			select {
			case got := <-tc.h.got:
				if !reflect.DeepEqual(got, full) {
					t.Errorf("the agent read %+v", got)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("the agent read nothing: %v", err)
			}
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("err = %v", err)
			}
			if (len(refused) == maxRefused) != (name == "in place") {
				t.Errorf("refused = %q", refused)
			}
			if (name == "failed") != errors.Is(err, ErrDirectFailed) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestDirectTimesOutRefusedAndNoTunnel(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), directHandler{hang: true})
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := e.waitTunnel(t, "vm1").Direct(ctx, DirectSet{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Direct = %v", err)
	}
	old := e.dial(t, "vm2", 11)
	go old.Serve(t.Context(), guestHandler{})
	if _, err := e.waitTunnel(t, "vm2").Direct(t.Context(), DirectSet{}); !errors.Is(err, ErrRefused) {
		t.Errorf("an old agent: %v", err)
	}
	if _, err := DirectAgent(t.Context(), e.hub, pki.Identity{Kind: pki.KindHost, ID: "nope"}, DirectSet{}); !errors.Is(err, ErrNoTunnel) {
		t.Errorf("without a tunnel: %v", err)
	}
}
