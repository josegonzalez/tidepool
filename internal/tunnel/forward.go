package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// Dials into the owner's devcontainer (PRD §7.20.3): the gateway's local
// forwards to a server's loopback, and previews. Each is a container
// stream. A forward's carries its bytes in frames, since a yamux stream
// closed for writing lives only closeTimeout longer, and a forward may
// be half closed for as long as its answer takes.

const (
	// MaxContainerForwards is how many forwards into the devcontainer a
	// tunnel carries at once, over all the server's connections. Each
	// takes a stream, where a connection's forwards through sshd share
	// one, so they are kept well below MaxStreams.
	MaxContainerForwards = 16
	// containerLookups is how many forwards may wait for the agent's
	// answer at once. The next waits for one of them: on a server
	// without a devcontainer every forward asks first.
	containerLookups = 8
	// maxChunk is the most a frame of a forward's holds.
	maxChunk = 32 << 10
	// containerAnswerFor is how long the agent's answer that no
	// devcontainer runs holds for forwards it can't be asked about.
	containerAnswerFor = time.Minute
)

var (
	// ErrNoContainer means the owner has no devcontainer sessions could
	// enter: the dial is the server's own.
	ErrNoContainer = errors.New("tunnel: the server has no devcontainer running")
	// ErrTooManyForwards means the tunnel carries MaxContainerForwards.
	ErrTooManyForwards = errors.New("tunnel: the tunnel carries as many forwards into the devcontainer as it may")
)

// DialForward opens a forward to the port on host, localhost, 127.0.0.1
// or ::1, in the owner's devcontainer. It is ErrNoContainer when the
// agent answers that none is running, or is of a version without
// container streams, or when it can't be asked for want of a stream and
// its last answer, at most containerAnswerFor ago, was that. The connection has a CloseWrite, after which it
// can be read for as long as the other side takes. It leaves
// keptFromOthers streams free.
func (t *Tunnel) DialForward(ctx context.Context, host string, port int) (net.Conn, error) {
	if len(t.forwards) == cap(t.forwards) {
		return nil, ErrTooManyForwards
	}
	select {
	case t.lookups <- struct{}{}:
		defer t.lookups.give()
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.Done():
		return nil, ErrNoTunnel
	}
	c, err := t.openKeeping(ctx, Header{Type: TypeContainer, Host: host, Port: port, Framed: true}, keptFromOthers)
	var refused *RefusedError
	if errors.Is(err, ErrTooManyStreams) || (errors.As(err, &refused) && refused.Full) {
		// The question couldn't be asked.
		if at := t.noContainer.Load(); at != nil && t.clock.Since(*at) < containerAnswerFor {
			return nil, ErrNoContainer
		}
		return nil, ErrTooManyStreams
	}
	if none := errors.Is(err, ErrNoContainer); none || err == nil || refused != nil {
		var at *time.Time
		if none {
			now := t.clock.Now()
			at = &now
		}
		t.noContainer.Store(at)
	}
	if err != nil {
		return nil, err
	}
	if !t.forwards.take() {
		_ = c.Close()
		return nil, ErrTooManyForwards
	}
	// The forward counts until its stream is gone from the session.
	c.(*slotConn).also = t.forwards
	return &framedConn{Conn: c}, nil
}

// DialPreview opens a stream to the port in the owner's devcontainer, or
// on the server's own loopback when none is running or nothing in it
// listens on the port. It leaves keptFromOthers free, or for a public
// preview keptFromPublic, and answers a *CrowdedError when it can't.
func (t *Tunnel) DialPreview(ctx context.Context, port int, public bool) (net.Conn, error) {
	kept := keptFromOthers
	if public {
		kept = keptFromPublic
	}
	// Before the stream is asked for, so none that is freed meanwhile is
	// missed.
	freed := t.nextFreed()
	c, err := t.openKeeping(ctx, Header{Type: TypeContainer, Port: port, Fallback: true}, kept)
	if errors.Is(err, ErrNoContainer) {
		// An agent without container streams.
		c, err = t.openKeeping(ctx, Header{Type: TypeDial, Port: port}, kept)
	}
	if errors.Is(err, ErrTooManyStreams) {
		return nil, &CrowdedError{Freed: freed}
	}
	return c, err
}

// CrowdedError is ErrTooManyStreams for a caller that may wait: Freed
// closes once a stream is gone, when it can try again.
type CrowdedError struct{ Freed <-chan struct{} }

func (*CrowdedError) Error() string { return ErrTooManyStreams.Error() }

func (*CrowdedError) Unwrap() error { return ErrTooManyStreams }

// DialAgentForward is DialForward through the agent's open tunnel,
// ErrNoTunnel when it has none.
func DialAgentForward(ctx context.Context, h *Hub, agent pki.Identity, host string, port int) (net.Conn, error) {
	t, ok := h.Get(agent)
	if !ok {
		return nil, ErrNoTunnel
	}
	return t.DialForward(ctx, host, port)
}

// DialAgentPreview is DialPreview through the agent's open tunnel,
// ErrNoTunnel when it has none.
func DialAgentPreview(ctx context.Context, h *Hub, agent pki.Identity, port int, public bool) (net.Conn, error) {
	t, ok := h.Get(agent)
	if !ok {
		return nil, ErrNoTunnel
	}
	return t.DialPreview(ctx, port, public)
}

// ServeContainer relays an accepted container stream to c, the
// connection in the devcontainer, until it ends or ctx does.
func (s *Stream) ServeContainer(ctx context.Context, h Header, c net.Conn) {
	stop := context.AfterFunc(ctx, func() {
		_ = c.Close()
		_ = s.Close()
	})
	defer stop()
	if h.Framed {
		relayForward(s.Conn, c, clock.New())
		return
	}
	Proxy(s.Conn, c)
}

// framedConn is a stream whose bytes go in frames, each a big-endian
// uint16 length and that many bytes. An empty frame ends one direction
// and leaves the stream open. A stream that ends without one was cut.
type framedConn struct {
	net.Conn
	// left is what of the frame being read is still to come, and ended
	// is set once the empty frame was read.
	left  int
	ended bool

	mu     sync.Mutex
	closed bool
	buf    []byte
}

func (c *framedConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if c.left == 0 && !c.ended {
		var n [2]byte
		if _, err := io.ReadFull(c.Conn, n[:]); err != nil {
			return 0, cutShort(err)
		}
		c.left = int(binary.BigEndian.Uint16(n[:]))
		c.ended = c.left == 0
	}
	if c.ended {
		return 0, io.EOF
	}
	n, err := c.Conn.Read(b[:min(len(b), c.left)])
	c.left -= n
	return n, cutShort(err)
}

// cutShort is a read's error when the stream had more to say.
func cutShort(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (c *framedConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	total := 0
	for len(b) > 0 {
		n := min(len(b), maxChunk)
		c.buf = binary.BigEndian.AppendUint16(c.buf[:0], uint16(n)) // #nosec G115 -- at most maxChunk.
		c.buf = append(c.buf, b[:n]...)
		if _, err := c.Conn.Write(c.buf); err != nil {
			return total, err
		}
		total += n
		b = b[n:]
	}
	return total, nil
}

// CloseWrite ends what is written, once, keeping the stream open.
func (c *framedConn) CloseWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	_, err := c.Conn.Write([]byte{0, 0})
	return err
}

// relayForward relays a forward's framed stream to c, on the agent's
// side, until both directions end or the stream does. A direction that
// ends leaves the other open for as long as it takes. The stream is read
// to its own end even once nothing more comes in it, and while c takes
// nothing (pour), so a forward the gateway closes lets go of a service
// that neither answers nor reads.
func relayForward(s, c net.Conn, clk clock.Clock) {
	f := &framedConn{Conn: s}
	closeBoth := func() {
		_ = c.Close()
		_ = s.Close()
	}
	var ends atomic.Int32
	end := func() {
		if ends.Add(1) == 2 {
			closeBoth()
		}
	}
	var wg sync.WaitGroup
	wg.Add(1)
	wg.Go(func() {
		err := pour(c, f, s, clk, func(error) {
			defer wg.Done()
			_, _ = io.Copy(io.Discard, s)
			closeBoth()
		})
		if err == nil {
			if cw, ok := c.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}
		end()
	})
	wg.Go(func() {
		_, _ = io.Copy(f, c)
		if f.CloseWrite() != nil {
			closeBoth()
			return
		}
		end()
	})
	wg.Wait()
}
