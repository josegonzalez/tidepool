package tunnel

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// unmountHandler answers unmount streams by writing result, or the raw
// bytes when set, or nothing until the stream ends when hang is set,
// and refuses the rest.
type unmountHandler struct {
	result UnmountResult
	raw    string
	hang   bool
}

func (h unmountHandler) ServeStream(ctx context.Context, hdr Header, s *Stream) {
	if hdr.Type != TypeUnmount {
		s.Refuse("not an unmount")
		return
	}
	if err := s.Accept(); err != nil {
		return
	}
	defer func() { _ = s.Close() }()
	switch {
	case h.hang:
		buf := make([]byte, 1)
		_, _ = s.Read(buf)
	case h.raw != "":
		_, _ = s.Write([]byte(h.raw))
	default:
		_ = WriteUnmountResult(s, h.result)
	}
}

func TestUnmountAgent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		h       unmountHandler
		want    string
		wantErr string
	}{
		{"ok", unmountHandler{result: UnmountResult{OK: true, Output: "unmounted /home/ada"}}, "unmounted /home/ada", ""},
		{"failed", unmountHandler{result: UnmountResult{Error: "exit status 32", Output: "umount: target is busy"}}, "",
			"the unmount script failed: exit status 32\numount: target is busy"},
		{"failed quietly", unmountHandler{result: UnmountResult{Error: "exit status 1"}}, "", "failed: exit status 1"},
		{"garbled", unmountHandler{raw: "\x00\x02{]"}, "", "reading the unmount's result"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newTEnv(t)
			c := e.dial(t, "vm1", 10)
			go c.Serve(t.Context(), tc.h)
			tun := e.waitTunnel(t, "vm1")
			out, err := UnmountAgent(t.Context(), e.hub, tun.Agent)
			if tc.wantErr == "" {
				if err != nil || out != tc.want {
					t.Errorf("Unmount = %q, %v", out, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Unmount = %q, %v", out, err)
			}
			if strings.Contains(tc.wantErr, "script failed") && !errors.Is(err, ErrUnmountFailed) {
				t.Errorf("err = %v, want ErrUnmountFailed", err)
			}
		})
	}
}

func TestUnmountTimesOut(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), unmountHandler{hang: true})
	tun := e.waitTunnel(t, "vm1")
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := tun.Unmount(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Unmount = %v", err)
	}
}

func TestUnmountRefusedAndNoTunnel(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	// An agent of a version without unmount streams refuses them.
	go c.Serve(t.Context(), noticeHandler{got: make(chan Header, 1)})
	tun := e.waitTunnel(t, "vm1")
	if _, err := tun.Unmount(t.Context()); !errors.Is(err, ErrRefused) {
		t.Errorf("Unmount = %v", err)
	}
	if _, err := UnmountAgent(t.Context(), e.hub, pki.Identity{Kind: pki.KindVM, ID: "nope"}); !errors.Is(err, ErrNoTunnel) {
		t.Errorf("no tunnel: %v", err)
	}
}
