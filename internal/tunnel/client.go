package tunnel

import (
	"context"
	"crypto/tls"
	"encoding/json"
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
	_ = writeFrame(s.Conn, Reply{Error: why}, MaxHeader)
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
	sess, _ := yamux.Client(websocket.NetConn(cctx, ws, websocket.MessageBinary), muxConfig(log))
	c := &Client{serverVersion: resp.Header.Get("Tidepool-Version"), sess: sess, cancel: cancel, log: log}
	c.control, err = sess.OpenStream()
	if err == nil {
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
// MaxStreams at once, and hands each to h until the tunnel ends.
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
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		st, err := c.sess.AcceptStream()
		if err != nil {
			return
		}
		s := &Stream{Conn: st}
		if !open.take() {
			s.Refuse("the agent has as many streams open as it may")
			_ = st.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer open.give()
			defer func() { _ = st.Close() }()
			var hdr Header
			if err := readHeader(st, &hdr); err != nil {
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

// LoopbackDialer serves dial streams by connecting to the port on the
// agent's loopback, such as sshd's or a preview's, and refuses the rest.
type LoopbackDialer struct {
	// Dial connects; a net.Dialer's when nil.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ServeStream implements StreamHandler.
func (d LoopbackDialer) ServeStream(ctx context.Context, h Header, s *Stream) {
	if h.Type != TypeDial {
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
