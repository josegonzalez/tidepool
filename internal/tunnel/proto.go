// Package tunnel is the agent's tunnel (PRD §7.6.2): one long WebSocket
// connection the agent opens to GET /agent/tunnel on the agent listener
// with its client certificate, carrying yamux streams.
//
// The control server opens a stream for each connection the gateway
// makes through the agent, such as to the server's sshd or a preview
// port, and the agent opens one control stream when it connects, which
// carries its messages, such as the hello naming its version (later:
// heartbeats and host keys). Every stream starts with a header: a
// big-endian uint16 length and that many bytes of JSON, at most
// MaxHeader. A stream the control server opens is answered with a Reply
// header before its bytes flow.
//
// The control server's side is Handler, Tunnel and Hub, which closes a
// tunnel when the certificate it opened with is revoked or expires; the
// agent's side is Dial and Client.
package tunnel

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// Limits of one tunnel. yamux's own defaults are not relied on.
const (
	// MaxHeader bounds a stream's JSON header and a control message.
	MaxHeader = 4 << 10
	// MaxMessage bounds a control message.
	MaxMessage = 64 << 10
	// MaxStreams is how many streams the control server may have open
	// through one tunnel at once; the agent refuses more.
	MaxStreams = 64
	// MaxHandlers is how many streams the agent handles at once. A
	// stream's open slot comes back once either side has ended it, but
	// its handler can run on, as when the local service holds its
	// connection open, so this bounds the handlers, their local
	// connections and descriptors; a control server that keeps to
	// MaxStreams reaches it only when handlers are stuck on their local
	// side.
	MaxHandlers = 2 * MaxStreams
	// MaxAgentStreams is how many streams the agent may open in a
	// tunnel: its control stream. Another ends the tunnel.
	MaxAgentStreams = 1
	// acceptBacklog is how many streams may wait to be accepted.
	acceptBacklog = 4
	// streamWindow is a stream's receive window, which bounds the memory
	// a stream holds: yamux's least.
	streamWindow = 256 << 10
	// keepAlive is how often each side pings the other, so a tunnel
	// whose network went away ends.
	keepAlive = 30 * time.Second
	// writeTimeout bounds a write to the connection.
	writeTimeout = 10 * time.Second
	// openTimeout bounds how long a new stream waits for the other side
	// to acknowledge it.
	openTimeout = 30 * time.Second
	// closeTimeout bounds how long a half-closed stream waits for the
	// other side to close, buffering what it still sends.
	closeTimeout = 15 * time.Second
	// headerTimeout bounds how long a stream's header takes to arrive,
	// and how long the agent takes to connect a dial stream.
	headerTimeout = 10 * time.Second
	// dialTimeout bounds the control server's side of opening a dial
	// stream: its header and the agent's reply, which waits for the
	// agent's own connection.
	dialTimeout = headerTimeout + 5*time.Second
	// helloTimeout bounds how long the agent takes to say hello once the
	// tunnel is open.
	helloTimeout = 10 * time.Second
	// maxLogged is the most of an agent-supplied string that is logged
	// or put in an error.
	maxLogged = 128
)

// Stream types.
const (
	// TypeDial opens a TCP connection on the agent's machine, to the
	// loopback port Port, such as sshd's or a preview's.
	TypeDial = "dial"
	// TypeControl is the agent's control stream.
	TypeControl = "control"
	// TypeRefresh tells the agent that the keys it trusts changed (PRD
	// §8.7.4): it answers and reads its plan again. It carries nothing
	// after the header.
	TypeRefresh = "refresh"
)

// Header starts every stream.
type Header struct {
	Type string `json:"type"`
	// Port is a dial stream's port.
	Port int `json:"port,omitempty"`
}

// Reply answers a stream the control server opens: OK, or why not.
type Reply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// Message is one message on the control stream.
type Message struct {
	Type string          `json:"type"`
	Body json.RawMessage `json:"body,omitempty"`
}

// MessageHello is the agent's first message.
const MessageHello = "hello"

// The agent's other messages (PRD §7.4.1, §7.6.3), whose bodies are the
// API's AgentStepMessage, AgentBootstrapMessage and AgentHeartbeatMessage,
// and the largest body of each.
const (
	MessageStep      = "step"
	MessageBootstrap = "bootstrap"
	MessageHeartbeat = "heartbeat"

	MaxStepBody      = 8 << 10
	MaxBootstrapBody = 2 << 10
	MaxHeartbeatBody = 4 << 10
)

// Hello is MessageHello's body: the agent's version and architecture,
// and the last upgrade it couldn't make or rolled back, if any, with the
// version it tried to upgrade to (PRD §7.6.4).
type Hello struct {
	Version       string `json:"version"`
	Arch          string `json:"arch,omitempty"`
	UpgradeTarget string `json:"upgrade_target,omitempty"`
	UpgradeError  string `json:"upgrade_error,omitempty"`
}

// Frame errors: the other side broke the protocol.
var (
	errTooLarge = errors.New("tunnel: a frame is too large")
	errBadFrame = errors.New("tunnel: a frame isn't valid JSON")
)

// clip cuts an agent-supplied string to maxLogged bytes, so it can't
// fill a log line or an error.
func clip(s string) string {
	if len(s) <= maxLogged {
		return s
	}
	return strings.ToValidUTF8(s[:maxLogged], "") + "..."
}

// writeFrame writes v as JSON after its uint16 length.
func writeFrame(w io.Writer, v any, limit int) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > limit || len(b) > math.MaxUint16 {
		return errTooLarge
	}
	buf := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(buf, uint16(len(b))) // #nosec G115 -- checked above.
	copy(buf[2:], b)
	_, err = w.Write(buf)
	return err
}

// readFrame reads a frame writeFrame wrote into v, refusing one longer
// than limit before reading it.
func readFrame(r io.Reader, v any, limit int) error {
	var n [2]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return err
	}
	size := int(binary.BigEndian.Uint16(n[:]))
	if size > limit {
		return errTooLarge
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return errBadFrame
	}
	return nil
}

// muxConfig is a session's configuration, every limit set here.
func muxConfig(log *slog.Logger) *yamux.Config {
	return &yamux.Config{
		AcceptBacklog:          acceptBacklog,
		EnableKeepAlive:        true,
		KeepAliveInterval:      keepAlive,
		ConnectionWriteTimeout: writeTimeout,
		MaxStreamWindowSize:    streamWindow,
		StreamOpenTimeout:      openTimeout,
		StreamCloseTimeout:     closeTimeout,
		Logger:                 muxLogger{log},
	}
}

// muxLogger writes yamux's log lines to slog, at debug: what matters
// reaches the caller as an error.
type muxLogger struct{ log *slog.Logger }

// on reports whether debug lines are logged, so a line the agent can
// cause by the frame isn't formatted for nothing.
func (l muxLogger) on() bool { return l.log.Enabled(context.Background(), slog.LevelDebug) }

func (l muxLogger) Print(v ...any) {
	if l.on() {
		l.log.Debug(fmt.Sprint(v...))
	}
}

func (l muxLogger) Printf(format string, v ...any) {
	if l.on() {
		l.log.Debug(fmt.Sprintf(format, v...))
	}
}

func (l muxLogger) Println(v ...any) {
	if l.on() {
		l.log.Debug(fmt.Sprint(v...))
	}
}

// slots bounds how many streams are open at once.
type slots chan struct{}

// take takes a slot, or reports false when none is free.
func (s slots) take() bool {
	select {
	case s <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s slots) give() { <-s }

// slotConn is a stream the control server opened, holding one of the
// tunnel's slots until it is gone: a yamux stream's Close is a
// half-close, after which the stream stays in the session, buffering
// what the agent still sends, until the agent closes its side or
// closeTimeout passes. Close drains it until then and only then gives
// the slot back, so the slots bound the streams in the session.
//
// A yamux stream must not be read by two goroutines at once: its Read
// takes the stream's locks in one order once the other side has closed
// and in the other when it sends a window update, so two readers can
// deadlock (#148), and a stuck stream keeps its slot. A Read holds
// reader while it reads, and the drain is one more reader: Close wakes
// a Read in progress, which then fails with net.ErrClosed, and the
// drain starts once it has returned.
type slotConn struct {
	net.Conn
	once  sync.Once
	slots slots
	// reader is held by the stream's one reader: a Read while it reads,
	// then the drain, which keeps it for good.
	reader chan struct{}
	// closed is closed by Close, under mu so expire sees it in order.
	closed chan struct{}
	mu     sync.Mutex
}

func newSlotConn(c net.Conn, s slots) *slotConn {
	return &slotConn{Conn: c, slots: s, reader: make(chan struct{}, 1), closed: make(chan struct{})}
}

// Read reads the stream until Close, one reader at a time.
func (c *slotConn) Read(b []byte) (int, error) {
	select {
	case c.reader <- struct{}{}:
	case <-c.closed:
		return 0, net.ErrClosed
	}
	defer func() { <-c.reader }()
	// A Read that wins the reader after Close meets the deadline Close
	// set: it returns at once, with data already buffered if there is
	// any, and otherwise with net.ErrClosed.
	n, err := c.Conn.Read(b)
	if err != nil && c.isClosed() {
		err = net.ErrClosed
	}
	return n, err
}

func (c *slotConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// CloseWrite ends what is written, keeping the stream readable.
func (c *slotConn) CloseWrite() error { return c.Conn.Close() }

// expire ends the stream's reads and writes now, as when Dial's context
// ends, unless the stream is already closed and draining: a late expire
// would end the drain early and give the slot back while yamux still
// holds the stream.
func (c *slotConn) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.isClosed() {
		_ = c.SetDeadline(time.Now())
	}
}

// Close closes the stream and drains it in the background. A Read in
// progress, or one waiting for the reader, fails with net.ErrClosed,
// even when the other side's close arrives first; one that wins the
// reader just after Close may still return data already buffered.
func (c *slotConn) Close() error {
	first := false
	c.once.Do(func() {
		first = true
		c.mu.Lock()
		close(c.closed)
		// Wake a Read in progress; the drain waits for it to return.
		_ = c.SetReadDeadline(time.Now())
		c.mu.Unlock()
	})
	err := c.Conn.Close()
	if first {
		// yamux's own close timer started in Close above, so the drain
		// doesn't end before yamux drops the stream.
		deadline := time.Now().Add(closeTimeout)
		go func() {
			defer c.slots.give()
			// The drain keeps the reader for good.
			c.reader <- struct{}{}
			_ = c.SetReadDeadline(deadline)
			_, _ = io.Copy(io.Discard, c.Conn)
		}()
	}
	return err
}

// Proxy copies between a and b until both directions end, then closes
// both. A direction that ends cleanly closes its destination for
// writing, and the other then has closeTimeout to end too; one that
// fails, as when the tunnel ended, closes both at once. Either way the
// copy doesn't wait on a peer that holds its connection open.
func Proxy(a, b net.Conn) { proxy(a, b, clock.New()) }

func proxy(a, b net.Conn, clk clock.Clock) {
	closeBoth := func() {
		_ = a.Close()
		_ = b.Close()
	}
	var (
		wg    sync.WaitGroup
		once  sync.Once
		timer clock.Timer
		mu    sync.Mutex
	)
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		if _, err := io.Copy(dst, src); err != nil {
			closeBoth()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		once.Do(func() {
			mu.Lock()
			timer = clk.AfterFunc(closeTimeout, closeBoth)
			mu.Unlock()
		})
	}
	go pipe(a, b)
	go pipe(b, a)
	wg.Wait()
	mu.Lock()
	if timer != nil {
		timer.Stop()
	}
	mu.Unlock()
	closeBoth()
}

// readHeader reads a stream's header, within headerTimeout.
func readHeader(c net.Conn, h *Header) error {
	_ = c.SetReadDeadline(time.Now().Add(headerTimeout))
	err := readFrame(c, h, MaxHeader)
	_ = c.SetReadDeadline(time.Time{})
	return err
}
