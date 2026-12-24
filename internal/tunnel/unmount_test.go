package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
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
	// got, when set, receives the request read.
	got chan UnmountRequest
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
	req, err := ReadUnmountRequest(s)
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
			out, err := UnmountAgent(t.Context(), e.hub, tun.Agent, testRequest)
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
	if _, err := tun.Unmount(ctx, testRequest); !errors.Is(err, context.DeadlineExceeded) {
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
	if _, err := tun.Unmount(t.Context(), testRequest); !errors.Is(err, ErrRefused) {
		t.Errorf("Unmount = %v", err)
	}
	if _, err := UnmountAgent(t.Context(), e.hub, pki.Identity{Kind: pki.KindVM, ID: "nope"}, testRequest); !errors.Is(err, ErrNoTunnel) {
		t.Errorf("no tunnel: %v", err)
	}
}

// testRequest is an unmount request with a script larger than a frame.
var testRequest = UnmountRequest{Account: json.RawMessage(`{"login":"ada"}`),
	NetworkHome: json.RawMessage(`{"unmount_script":"` + strings.Repeat("x", 100<<10) + `"}`)}

func TestUnmountSendsTheRequest(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	got := make(chan UnmountRequest, 1)
	go c.Serve(t.Context(), unmountHandler{result: UnmountResult{OK: true}, got: got})
	tun := e.waitTunnel(t, "vm1")
	if _, err := tun.Unmount(t.Context(), testRequest); err != nil {
		t.Fatal(err)
	}
	req := <-got
	if string(req.Account) != string(testRequest.Account) || string(req.NetworkHome) != string(testRequest.NetworkHome) {
		t.Errorf("request = %.80s", req.NetworkHome)
	}
	// A request too large isn't sent.
	big := UnmountRequest{Account: json.RawMessage(`{}`), NetworkHome: json.RawMessage(`"` + strings.Repeat("x", MaxUnmountRequest) + `"`)}
	if _, err := tun.Unmount(t.Context(), big); err == nil || !strings.Contains(err.Error(), "writing the unmount's request") {
		t.Errorf("big = %v", err)
	}
}

func TestReadUnmountRequest(t *testing.T) {
	t.Parallel()
	frame := func(size uint32, body string) io.Reader {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.BigEndian, size)
		b.WriteString(body)
		return &b
	}
	for name, tc := range map[string]struct {
		r    io.Reader
		want error
	}{
		"empty":     {strings.NewReader(""), io.EOF},
		"too large": {frame(MaxUnmountRequest+1, ""), errTooLarge},
		"short":     {frame(10, "{}"), io.ErrUnexpectedEOF},
		"bad":       {frame(2, "{]"), errBadFrame},
	} {
		if _, err := ReadUnmountRequest(tc.r); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if err := WriteUnmountRequest(io.Discard, UnmountRequest{Account: json.RawMessage(`{`)}); err == nil {
		t.Error("a request that doesn't marshal was written")
	}
}
