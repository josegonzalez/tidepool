package directsession

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"unsafe"

	"github.com/josegonzalez/tidepool/internal/gateway"
)

// longHello is a Hello longer than any other frame may be.
var longHello = Hello{Request: RequestExec, Command: strings.Repeat("x", MaxCommand)}

// TestLongHelloLater: a frame longer than MaxFrame is taken only as a
// connection's first.
func TestLongHelloLater(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	c := h.dial()
	if err := WriteJSON(c, FrameHello, longHello); err != nil {
		t.Fatal(err)
	}
	expect(t, c, FrameAccept)
	tap := <-h.taps.taps
	// Its header alone ends the session: the agent doesn't wait for the rest.
	b := binary.BigEndian.AppendUint32([]byte{FrameHello}, MaxFrame+1)
	if _, err := c.Write(b); err != nil {
		t.Fatal(err)
	}
	if why := <-tap.closed; why != gateway.EndTarget {
		t.Errorf("closed %q", why)
	}
}

// TestServerRefusesALongCommand: the agent doesn't rely on the wrapper for
// the limit.
func TestServerRefusesALongCommand(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	c := h.dial()
	if err := WriteJSON(c, FrameHello, Hello{Request: RequestExec, Command: longHello.Command + "x"}); err != nil {
		t.Fatal(err)
	}
	if b := expect(t, c, FrameRefuse); !strings.Contains(string(b), "at most 128 KiB") {
		t.Errorf("refusal = %s", b)
	}
}

// TestLongHellosWait: an account has a few long Hellos read at once, and
// another waits for its turn, while a short one doesn't.
func TestLongHellosWait(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	c := h.dial()
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell})
	expect(t, c, FrameAccept)
	h.srv.mu.Lock()
	long := h.srv.starts[1000].long
	h.srv.mu.Unlock()
	for range longHellos {
		long <- struct{}{}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, msg := h.srv.hello(ctx, strings.NewReader(""), 1000, MaxFrame+1); !strings.Contains(msg, "too many long commands") {
		t.Errorf("one more long Hello = %q", msg)
	}
	c = h.dial()
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell})
	expect(t, c, FrameAccept)

	c = h.dial()
	wrote := make(chan error, 1)
	go func() { wrote <- WriteJSON(c, FrameHello, longHello) }()
	<-long
	expect(t, c, FrameAccept)
	if err := <-wrote; err != nil {
		t.Error(err)
	}
	if len(long) != longHellos-1 {
		t.Errorf("%d long Hellos are read, want %d", len(long), longHellos-1)
	}
}

// TestCutStringCopies: what is kept of a long string doesn't hold on to it.
func TestCutStringCopies(t *testing.T) {
	t.Parallel()
	s := strings.Repeat("x", 100)
	if c := cutString(s, 10); c != s[:10] || unsafe.StringData(c) == unsafe.StringData(s) {
		t.Errorf("cutString = %q, or part of the original", c)
	}
}
