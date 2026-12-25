package tunnel

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

// StatusError is the control server's refusal of the tunnel's request,
// such as 401 for a refused certificate, or 429 when the agent holds as
// many connections as it may or opens tunnels faster than it may
// (tunnel_rate_limited).
type StatusError struct {
	Status int
	Code   string
	// Message is the answer's message, cut to maxLogged bytes.
	Message string
	// RetryAfter is the answer's Retry-After, or 0.
	RetryAfter time.Duration
}

func (e *StatusError) Error() string {
	msg := fmt.Sprintf("tunnel: the control server answered %d %s", e.Status, e.Code)
	if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg
}

// StreamHandler serves a stream the control server opened: it answers
// the header with Accept or Refuse, then uses the stream.
type StreamHandler interface {
	ServeStream(ctx context.Context, h Header, s *Stream)
}

// Stream is a stream the control server opened, not yet answered.
type Stream struct {
	net.Conn
	answered bool
}

// Accept tells the control server the stream is connected.
func (s *Stream) Accept() error {
	s.answered = true
	return writeFrame(s.Conn, Reply{OK: true}, MaxHeader)
}

// Refuse tells the control server why the stream can't be served.
func (s *Stream) Refuse(why string) {
	s.answered = true
	_ = writeFrame(s.Conn, Reply{Error: why, Code: codeRefused}, MaxHeader)
}

// RefuseNoContainer answers a container stream on a server without a
// devcontainer it could enter.
func (s *Stream) RefuseNoContainer() {
	s.answered = true
	_ = writeFrame(s.Conn, Reply{Error: ErrNoContainer.Error(), Code: codeNoContainer}, MaxHeader)
}

// DialOptions configures Dial.
type DialOptions struct {
	// URL is the agent listener, https://host:port.
	URL string
	// TLS presents the agent's certificate and trusts the TLS CA.
	TLS *tls.Config
	// DialContext makes the TCP connection; a net.Dialer's when nil.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// Hello is the agent's hello: its version, its architecture and its
	// last failed upgrade.
	Hello  Hello
	Logger *slog.Logger
}

// Client is the agent's open tunnel.
type Client struct {
	// serverVersion is the control server's version, from its answer's
	// Tidepool-Version header.
	serverVersion string
	sess          *yamux.Session
	mux           *muxConn
	control       net.Conn
	cancel        context.CancelFunc
	log           *slog.Logger

	mu sync.Mutex // serializes control messages
}

// Dial opens the tunnel: the WebSocket request, the session, and the
// control stream with the agent's hello.
func Dial(ctx context.Context, o DialOptions) (*Client, error) {
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	tr := &http.Transport{TLSClientConfig: o.TLS, DialContext: o.DialContext, ForceAttemptHTTP2: false,
		TLSHandshakeTimeout: HandshakeTimeout, ResponseHeaderTimeout: ResponseTimeout}
	defer tr.CloseIdleConnections()
	u := "wss" + strings.TrimPrefix(strings.TrimSuffix(o.URL, "/"), "https") + "/agent/tunnel"
	// websocket.Dial owns the response's body: it is empty after an
	// upgrade and a copy otherwise, so it never needs closing.
	ws, resp, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr, CheckRedirect: NoRedirects}}) //nolint:bodyclose
	if err != nil {
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			return nil, statusError(resp)
		}
		return nil, fmt.Errorf("tunnel: connecting: %w", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	mux := newMuxConn(cctx, ws)
	sess, _ := yamux.Client(mux, muxConfig(log))
	c := &Client{serverVersion: resp.Header.Get("Tidepool-Version"), sess: sess, mux: mux, cancel: cancel, log: log}
	st, err := sess.OpenStream()
	if err == nil {
		c.control = mux.stream(st)
		err = writeFrame(c.control, Header{Type: TypeControl}, MaxHeader)
	}
	if err == nil {
		b, _ := json.Marshal(o.Hello)
		err = c.Send(MessageHello, b)
	}
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("tunnel: opening the control stream: %w", err)
	}
	return c, nil
}

// The agent's HTTP timeouts for the agent listener, besides the
// caller's context.
const (
	// HandshakeTimeout bounds the TLS handshake.
	HandshakeTimeout = 10 * time.Second
	// ResponseTimeout bounds the wait for an answer's headers.
	ResponseTimeout = 30 * time.Second
)

// NoRedirects is the agent's http.Client CheckRedirect: it follows no
// redirect, so its certificate and token go only to the agent listener.
func NoRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// MaxRetryAfter bounds a Retry-After the agent honors.
const MaxRetryAfter = time.Hour

// RetryAfter reads an answer's Retry-After of whole seconds, at most
// MaxRetryAfter, or 0 when it has none.
func RetryAfter(h http.Header) time.Duration {
	s, err := strconv.Atoi(h.Get("Retry-After"))
	if err != nil || s <= 0 {
		return 0
	}
	return time.Duration(min(s, int(MaxRetryAfter/time.Second))) * time.Second
}

// statusError reads the control server's refusal.
func statusError(resp *http.Response) error {
	e := &StatusError{Status: resp.StatusCode, RetryAfter: RetryAfter(resp.Header)}
	if resp.Body != nil {
		var body struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		if json.Unmarshal(data, &body) == nil {
			e.Code, e.Message = clip(body.Error.Code), clip(body.Error.Message)
		}
	}
	return e
}

// Send sends a control message.
func (c *Client) Send(typ string, body json.RawMessage) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return writeFrame(c.control, Message{Type: typ, Body: body}, MaxMessage)
}

// ServerVersion is the control server's version, as its answer to the
// tunnel's request named it, or "" when it didn't (PRD §7.6.4).
func (c *Client) ServerVersion() string { return c.serverVersion }

// Done is closed when the tunnel has ended.
func (c *Client) Done() <-chan struct{} { return c.sess.CloseChan() }

// Close ends the tunnel.
func (c *Client) Close() error {
	err := c.sess.Close()
	c.cancel()
	return err
}

// Serve accepts the streams the control server opens, at most
// MaxStreams open at once and MaxHandlers handled at once, and hands
// each to h until the tunnel ends.
func (c *Client) Serve(ctx context.Context, h StreamHandler) {
	// The streams' handlers end with the tunnel.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-c.Done():
			cancel()
		}
	}()
	open := make(slots, MaxStreams)
	// A stream's handler slot is held as long as its handler runs,
	// which can outlast its open slot, so the handlers, their local
	// connections and descriptors stay bounded however the control
	// server ends its streams.
	handlers := make(slots, MaxHandlers)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		yst, err := c.sess.AcceptStream()
		if err != nil {
			return
		}
		st := c.mux.stream(yst)
		if !handlers.take() {
			refuseFull(st)
			continue
		}
		if !open.take() {
			handlers.give()
			refuseFull(st)
			continue
		}
		conn := &streamConn{Conn: st, release: sync.OnceFunc(open.give)}
		s := &Stream{Conn: conn}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer handlers.give()
			defer func() { _ = conn.Close() }()
			var hdr Header
			if err := readHeader(conn, &hdr); err != nil {
				c.log.Warn("tunnel: reading a stream's header", slog.String("error", err.Error()))
				return
			}
			h.ServeStream(ctx, hdr, s)
			if !s.answered {
				s.Refuse("the stream was not served")
			}
		}()
	}
}

// refuseFull refuses a stream the agent has no room for, and closes it.
func refuseFull(st net.Conn) {
	_ = writeFrame(st, Reply{Error: "the agent has as many streams open as it may", Code: codeFull}, MaxHeader)
	_ = st.Close()
}

// streamConn is the agent's side of a stream the control server opened,
// holding one of Serve's slots. The control server gives its own slot
// back once the agent's close reaches it, or closeTimeout after its own
// close, so the agent gives its slot back before it sends its close, and
// as soon as it sees the stream end from the control server's side: it
// never holds a slot the control server counts free, and a dial at the
// limit right after a close isn't refused (#165).
type streamConn struct {
	net.Conn
	release func()
}

// Read reads the stream, giving the slot back once the control server's
// side has ended.
func (c *streamConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if ended(err) {
		c.release()
	}
	return n, err
}

// Write writes the stream, giving the slot back once it can't carry
// more, as when it was reset.
func (c *streamConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if ended(err) {
		c.release()
	}
	return n, err
}

// Close gives the slot back, then sends the agent's close.
func (c *streamConn) Close() error {
	c.release()
	return c.Conn.Close()
}

// ended reports whether err ends a stream: any error but a deadline's.
func ended(err error) bool {
	var ne net.Error
	return err != nil && (!errors.As(err, &ne) || !ne.Timeout())
}

// LoopbackDialer serves dial streams by connecting to the port on the
// agent's loopback, such as sshd's or a preview's, and refuses the rest.
// It has no devcontainer, which is what it answers a container stream.
type LoopbackDialer struct {
	// Dial connects; a net.Dialer's when nil.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ServeStream implements StreamHandler.
func (d LoopbackDialer) ServeStream(ctx context.Context, h Header, s *Stream) {
	if h.Type == TypeContainer && !h.Fallback {
		s.RefuseNoContainer()
		return
	}
	if h.Type != TypeDial && h.Type != TypeContainer {
		s.Refuse(fmt.Sprintf("the agent doesn't serve %q streams", h.Type))
		return
	}
	if h.Port < 1 || h.Port > 65535 {
		s.Refuse("the port must be from 1 to 65535")
		return
	}
	dial := d.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	dctx, cancel := context.WithTimeout(ctx, headerTimeout)
	defer cancel()
	conn, err := dial(dctx, "tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(h.Port)))
	if err != nil {
		s.Refuse(err.Error())
		return
	}
	if err := s.Accept(); err != nil {
		_ = conn.Close()
		return
	}
	// The connection ends with the tunnel, even when the local side
	// holds it open.
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		_ = s.Close()
	})
	defer stop()
	Proxy(s.Conn, conn)
}
