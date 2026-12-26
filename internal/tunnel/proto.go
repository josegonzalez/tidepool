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
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/homeseed"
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
	// TypeContainer opens a TCP connection to Port in the owner's
	// devcontainer, in its network namespace (PRD §7.20.3). The agent
	// answers that there is none (Stream.RefuseNoContainer), or with
	// Fallback connects to the server's own loopback then. An agent of
	// a version without it refuses it.
	TypeContainer = "container"
	// TypeControl is the agent's control stream.
	TypeControl = "control"
	// TypeRefresh tells the agent that the keys it trusts changed (PRD
	// §8.7.4): it answers and reads its plan again. It carries nothing
	// after the header.
	TypeRefresh = "refresh"
	// TypeNotice asks the agent to write Message into the server's
	// direct sessions (PRD §7.22), as a warning before an action. It
	// carries nothing after the header; an agent of a version without
	// notices refuses it.
	TypeNotice = "notice"
	// TypeSync asks the agent to push its sync home now (PRD §7.9.5),
	// as before a stop or terminate: the agent accepts, pushes, and then
	// writes a Reply with the push's outcome (Finish). An agent of a
	// version without sync homes refuses it.
	TypeSync = "sync"
	// TypeUnmount asks the agent to run its network home's unmount
	// script (PRD §7.9.6) before a stop or terminate: it answers, reads
	// the UnmountRequest the control server then writes, runs the
	// script, and writes an UnmountResult before closing the stream. An
	// agent of a version without it refuses it.
	TypeUnmount = "unmount"
	// TypeHomeApply asks the agent to write its owner's home seed into
	// their home (PRD §7.9.2.1), or, without Confirm, to say what it would
	// write. With Confirm, the control server writes the
	// homeseed.Preview the confirmation holds to as JSON after the
	// agent's reply. The agent then writes a HomeApplyAnswer as JSON and
	// closes the stream; an agent of a version without it refuses it.
	TypeHomeApply = "home_apply"
	// TypeDotfiles asks the agent to run its owner's dotfiles again (PRD
	// §7.20.1). The agent starts the run, writes a DotfilesAnswer as
	// JSON at once and closes the stream; the run goes on without it
	// and reports in dotfiles messages. An agent of a version without it
	// refuses it.
	TypeDotfiles = "dotfiles"
	// TypeSecrets asks the agent to fetch its server's secrets again
	// (PRD §7.19.2), as a dotfiles stream asks for a run of the
	// dotfiles: the agent starts the refresh, writes a DotfilesAnswer as
	// JSON at once and closes the stream; the refresh goes on without it
	// and reports its end in a secrets message. Header.Run and Probe are
	// a dotfiles stream's. An agent of a version without it refuses it.
	TypeSecrets = "secrets"
)

// UnmountResult is what an unmount stream's agent writes once its
// unmount script ran: whether it succeeded, the end of its output, and
// why it failed. At most MaxUnmountResult bytes.
type UnmountResult struct {
	OK     bool   `json:"ok"`
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
}

// MaxUnmountResult bounds an unmount stream's result.
const MaxUnmountResult = 32 << 10

// UnmountRequest is what the control server writes on an unmount stream
// once the agent answered: the owner's account and the network home, as
// the API's AgentAccount and AgentNetworkHome, so an agent that
// restarted, and whose plan is gone, can still unmount. The network home
// carries the owner's home credentials: never logged. At most
// MaxUnmountRequest bytes, after a uint32 length, as it holds a script
// and credentials larger than a frame.
type UnmountRequest struct {
	Account     json.RawMessage `json:"account"`
	NetworkHome json.RawMessage `json:"network_home"`
}

// MaxUnmountRequest bounds an unmount stream's request: the script and
// the credentials, in base64, with room to spare.
const MaxUnmountRequest = 2 << 20

// WriteUnmountRequest writes an unmount stream's request.
func WriteUnmountRequest(w io.Writer, r UnmountRequest) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(b) > MaxUnmountRequest {
		return errTooLarge
	}
	buf := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(buf, uint32(len(b))) // #nosec G115 -- checked above.
	copy(buf[4:], b)
	_, err = w.Write(buf)
	return err
}

// ReadUnmountRequest reads an unmount stream's request, on the agent's
// side, refusing one longer than MaxUnmountRequest before reading it.
func ReadUnmountRequest(r io.Reader) (UnmountRequest, error) {
	var req UnmountRequest
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return req, err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size > MaxUnmountRequest {
		return req, errTooLarge
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return req, err
	}
	if err := json.Unmarshal(b, &req); err != nil {
		return req, errBadFrame
	}
	return req, nil
}

// WriteUnmountResult writes an unmount stream's result, on the agent's
// side.
func WriteUnmountResult(w io.Writer, r UnmountResult) error {
	return writeFrame(w, r, MaxUnmountResult)
}

// Finish writes the outcome of an accepted stream's work, such as a sync
// push's, as a Reply: OK when err is nil, else its message.
func (s *Stream) Finish(err error) error {
	r := Reply{OK: err == nil}
	if err != nil {
		r.Error = strings.ToValidUTF8(clipTo(err.Error(), MaxHeader/2), "")
	}
	return writeFrame(s.Conn, r, MaxHeader)
}

// clipTo cuts s to at most n bytes.
func clipTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// MaxHomeApplyAnswer bounds a home_apply stream's answer, and
// MaxHomeApplyRequest the preview a confirmation sends.
const (
	MaxHomeApplyAnswer  = 4 << 20
	MaxHomeApplyRequest = 1 << 20
)

// HomeApplyAnswer is what a home_apply stream answers: what was, or
// would be, written, or why it failed.
type HomeApplyAnswer struct {
	Result homeseed.Result `json:"result"`
	Error  string          `json:"error,omitempty"`
}

// MaxDotfilesAnswer bounds a dotfiles stream's answer.
const MaxDotfilesAnswer = 4 << 10

// DotfilesAnswer is what a dotfiles stream answers: that a run of the
// owner's dotfiles started, that one is under way already, or why the
// agent couldn't start one. A secrets stream answers the same of a
// refresh of the server's secrets. A stream that only asks (Header.Probe)
// answers whether one is under way: Busy, or not, with the id and the
// end, succeeded or failed, of the last one the agent sent the end of,
// if any since it started, as that report may still be on its way.
type DotfilesAnswer struct {
	Started bool   `json:"started,omitempty"`
	Busy    bool   `json:"busy,omitempty"`
	Error   string `json:"error,omitempty"`
	Ended   int64  `json:"ended,omitempty"`
	Status  string `json:"status,omitempty"`
}

// MaxNotice bounds a notice stream's message.
const MaxNotice = 1 << 10

// Header starts every stream.
type Header struct {
	Type string `json:"type"`
	// Port is a dial or container stream's port.
	Port int `json:"port,omitempty"`
	// Host is a container stream's address: 127.0.0.1, ::1, or
	// localhost, also when empty, which tries both in that order.
	Host string `json:"host,omitempty"`
	// Fallback makes a container stream connect to the server's own
	// loopback when no devcontainer runs or nothing in it listens on
	// the port, as previews do.
	Fallback bool `json:"fallback,omitempty"`
	// Framed makes a container stream carry its bytes in frames
	// (framedConn), as forwards do.
	Framed bool `json:"framed,omitempty"`
	// Message is a notice stream's message, at most MaxNotice bytes.
	Message string `json:"message,omitempty"`
	// Confirm makes a home_apply stream write the files.
	Confirm bool `json:"confirm,omitempty"`
	// Run is the id of the run a dotfiles stream starts, which the
	// agent's dotfiles messages about it carry. Probe makes the stream
	// only ask whether a run is under way, starting none.
	Run   int64 `json:"run,omitempty"`
	Probe bool  `json:"probe,omitempty"`
}

// Reply answers a stream the control server opens: OK, or why not.
type Reply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Code says which refusal it is. An agent of a version before
	// container streams sends none.
	Code string `json:"code,omitempty"`
}

// The codes of a Reply.
const (
	codeRefused     = "refused"
	codeFull        = "full"
	codeNoContainer = "no_container"
)

// Message is one message on the control stream.
type Message struct {
	Type string          `json:"type"`
	Body json.RawMessage `json:"body,omitempty"`
}

// MessageHello is the agent's first message.
const MessageHello = "hello"

// The agent's other messages (PRD §7.4.1, §7.6.3, §7.11.7), whose bodies
// are the API's AgentStepMessage, AgentBootstrapMessage,
// AgentHeartbeatMessage and AgentHostKeysMessage, and the largest body of
// each.
const (
	MessageStep      = "step"
	MessageBootstrap = "bootstrap"
	MessageHeartbeat = "heartbeat"
	MessageHostKeys  = "host_keys"
	// MessageHome is AgentHomeMessage: a network home mounted again
	// outside a bootstrap run (PRD §7.9.6).
	MessageHome = "home"
	// MessageDotfiles is AgentDotfilesMessage: the progress of a run of
	// the owner's dotfiles the control server asked for (PRD §7.20.1).
	MessageDotfiles = "dotfiles"
	// MessageSecrets is AgentSecretsMessage: the end of a refresh of
	// the server's secrets the control server asked for (PRD §7.19.2).
	MessageSecrets = "secrets"
	// MessageHostTrust is AgentHostTrustMessage: whether a registered
	// host's sshd follows the SSH CA's keys (PRD §7.35.1).
	MessageHostTrust = "host_trust"
	// MessageHostEnforcement is AgentHostEnforcementMessage: whether the
	// gateway is the only way in to a registered host (PRD §7.35.4).
	MessageHostEnforcement = "host_enforcement"

	MaxStepBody      = 8 << 10
	MaxBootstrapBody = 2 << 10
	MaxHeartbeatBody = 4 << 10
	MaxHostKeysBody  = 16 << 10
	MaxHomeBody      = 8 << 10
	MaxDotfilesBody  = 8 << 10
	MaxSecretsBody   = 8 << 10
	MaxHostTrustBody = 8 << 10

	MaxHostEnforcementBody = 8 << 10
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

// muxConn is a tunnel's connection as its yamux session reads and
// writes it, and keeps track of the reads and writes blocked on the
// session's streams. yamux's Session.Close wakes each of those, but
// ends the streams only once the connection's Close has returned, which
// waits for the WebSocket's closing handshake, and until then each one
// wakes again at once, in a loop that holds a CPU (#167). So Close first
// expires the streams' deadlines, which ends each of those reads and
// writes, and only then closes the connection; a read or write that
// starts after it fails at once.
type muxConn struct {
	net.Conn

	mu     sync.Mutex
	closed bool
	// busy counts the reads and writes in progress on each stream.
	busy map[*yamux.Stream]int
}

// newMuxConn returns ws as a session's connection, ending with ctx.
func newMuxConn(ctx context.Context, ws *websocket.Conn) *muxConn {
	return newMuxOver(websocket.NetConn(ctx, ws, websocket.MessageBinary))
}

func newMuxOver(c net.Conn) *muxConn {
	return &muxConn{Conn: c, busy: map[*yamux.Stream]int{}}
}

// Close ends the reads and writes on the session's streams, then closes
// the connection.
func (c *muxConn) Close() error {
	c.mu.Lock()
	c.closed = true
	for st := range c.busy {
		_ = st.SetDeadline(time.Now())
	}
	c.mu.Unlock()
	return c.Conn.Close()
}

// stream returns st, a stream of the connection's session, as the
// tunnel uses it: its reads and writes end with the connection.
func (c *muxConn) stream(st *yamux.Stream) net.Conn { return &muxStream{Stream: st, conn: c} }

// enter counts a read or write on st, expiring st's deadlines when the
// connection is closed, so the read or write returns at once, and
// reports whether it is.
func (c *muxConn) enter(st *yamux.Stream) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		_ = st.SetDeadline(time.Now())
	}
	c.busy[st]++
	return c.closed
}

// leave ends what enter counted.
func (c *muxConn) leave(st *yamux.Stream) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy[st]--; c.busy[st] == 0 {
		delete(c.busy, st)
	}
}

// isClosed reports whether Close has begun.
func (c *muxConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// setDeadline sets one of a stream's deadlines to t, or to now once the
// connection is closed, so a deadline set as it closes doesn't undo
// Close's.
func (c *muxConn) setDeadline(set func(time.Time) error, t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		t = time.Now()
	}
	return set(t)
}

// muxStream is a yamux stream whose reads and writes end as its
// session's connection closes. Once it has, a read returns what the
// stream still buffers, then io.EOF, as a read of the closed stream
// would, and a write fails with yamux.ErrStreamClosed.
type muxStream struct {
	*yamux.Stream
	conn *muxConn
}

func (s *muxStream) Read(b []byte) (int, error) {
	s.conn.enter(s.Stream)
	defer s.conn.leave(s.Stream)
	n, err := s.Stream.Read(b)
	if errors.Is(err, yamux.ErrTimeout) && s.conn.isClosed() {
		err = io.EOF
	}
	return n, err
}

func (s *muxStream) Write(b []byte) (int, error) {
	closed := s.conn.enter(s.Stream)
	defer s.conn.leave(s.Stream)
	if closed {
		return 0, yamux.ErrStreamClosed
	}
	n, err := s.Stream.Write(b)
	// A write in progress as the connection closes meets the expired
	// deadline when it waits for window, or the session's shutdown as it
	// sends.
	if (errors.Is(err, yamux.ErrTimeout) || errors.Is(err, yamux.ErrSessionShutdown)) && s.conn.isClosed() {
		err = yamux.ErrStreamClosed
	}
	return n, err
}

func (s *muxStream) SetDeadline(t time.Time) error {
	return s.conn.setDeadline(s.Stream.SetDeadline, t)
}

func (s *muxStream) SetReadDeadline(t time.Time) error {
	return s.conn.setDeadline(s.Stream.SetReadDeadline, t)
}

func (s *muxStream) SetWriteDeadline(t time.Time) error {
	return s.conn.setDeadline(s.Stream.SetWriteDeadline, t)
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
	once sync.Once
	// give gives the slot back.
	give func()
	// also, when set, holds one more slot, given back with the stream's:
	// that of a forward into the devcontainer.
	also slots
	// spare is set while the connection keeps one more slot for the request
	// for its user's account, one of spareOf's that counts for the user
	// spareFor (DialUser).
	spare    atomic.Bool
	spareOf  *Tunnel
	spareFor string
	// reader is held by the stream's one reader: a Read while it reads,
	// then the drain, which keeps it for good.
	reader chan struct{}
	// closed is closed by Close, under mu so expire sees it in order.
	closed chan struct{}
	mu     sync.Mutex
	// ended is closed when the tunnel ends.
	ended <-chan struct{}
}

func newSlotConn(c net.Conn, give func()) *slotConn {
	return &slotConn{Conn: c, give: give, reader: make(chan struct{}, 1), closed: make(chan struct{})}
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

// TunnelEnded reports whether the tunnel has ended, and the stream with
// it. A read then returns io.EOF, as when the other side closes the
// stream.
func (c *slotConn) TunnelEnded() bool {
	select {
	case <-c.ended:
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
		if c.spare.CompareAndSwap(true, false) {
			c.spareOf.giveUserSlot(c.spareFor)
		}
		// yamux's own close timer started in Close above, so the drain
		// doesn't end before yamux drops the stream.
		deadline := time.Now().Add(closeTimeout)
		go func() {
			defer func() {
				if c.also != nil {
					c.also.give()
				}
				c.give()
			}()
			// The drain keeps the reader for good.
			c.reader <- struct{}{}
			_ = c.SetReadDeadline(deadline)
			_, _ = io.Copy(io.Discard, c.Conn)
		}()
	}
	return err
}

// Proxy copies between the stream s and c, a connection to a local
// service, until both directions end, then closes both. A direction that
// ends cleanly closes its destination for writing, and the other then
// has closeTimeout to end too; one that fails, as when the tunnel ended,
// closes both at once. Either way the copy doesn't wait on a peer that
// holds its connection open, nor on a service that takes nothing once
// the stream is gone (pour).
func Proxy(s, c net.Conn) { proxy(s, c, clock.New()) }

func proxy(s, c net.Conn, clk clock.Clock) {
	closeBoth := func() {
		_ = s.Close()
		_ = c.Close()
	}
	var (
		wg    sync.WaitGroup
		once  sync.Once
		timer clock.Timer
		mu    sync.Mutex
	)
	// ended is told how a direction ended.
	ended := func(err error) {
		if err != nil {
			closeBoth()
			return
		}
		once.Do(func() {
			mu.Lock()
			timer = clk.AfterFunc(closeTimeout, closeBoth)
			mu.Unlock()
		})
	}
	closeWrite := func(dst net.Conn) {
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	wg.Add(1)
	wg.Go(func() {
		err := pour(c, s, s, clk, func(err error) {
			defer wg.Done()
			ended(err)
		})
		if err != nil {
			closeBoth()
			return
		}
		closeWrite(c)
	})
	wg.Go(func() {
		_, err := io.Copy(s, c)
		if err == nil {
			closeWrite(s)
		}
		ended(err)
	})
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
