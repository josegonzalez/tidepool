package tunnel

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
)

// Errors of Tunnel.Dial and Hub.Dial.
var (
	// ErrNoTunnel means the agent has no tunnel open.
	ErrNoTunnel = errors.New("tunnel: the agent has no tunnel open")
	// ErrTooManyStreams means the tunnel has MaxStreams open, or as many
	// as streams of the kind, or the user, may bring it to.
	ErrTooManyStreams = errors.New("tunnel: the tunnel has as many streams open as it may")
	// ErrRefused means the agent refused the stream.
	ErrRefused = errors.New("tunnel: the agent refused the stream")
)

// RefusedError is an ErrRefused with the agent's reason, cut to
// maxLogged bytes.
type RefusedError struct {
	Reason string
	// Full is set when the agent has as many streams open as it may.
	Full bool
}

func (e *RefusedError) Error() string { return ErrRefused.Error() + ": " + e.Reason }

// Unwrap returns ErrRefused.
func (e *RefusedError) Unwrap() error { return ErrRefused }

// MessageHandler handles one type of control message from an agent. An
// error that wraps ErrProtocol means the agent broke the protocol, as
// with a body that isn't the type's, and closes the tunnel; any other is
// logged.
type MessageHandler func(ctx context.Context, agent pki.Identity, body json.RawMessage) error

// MessageType registers a type of control message.
type MessageType struct {
	Handle MessageHandler
	// MaxBody bounds the message's body in bytes; a larger one closes
	// the tunnel. MaxMessage when zero.
	MaxBody int
}

// ErrProtocol is what a MessageHandler wraps when the agent broke the
// protocol, which closes the tunnel.
var ErrProtocol = errors.New("tunnel: the agent broke the protocol")

// The control stream's rate: a burst of messageBurst messages, the hello
// included, and one more each messageEvery, per agent across its
// tunnels, so reconnecting doesn't refill it. An agent that sends faster
// closes its tunnel, so it can't flood the control server or the
// progress log. The burst holds what an agent sends at once when it
// does nothing wrong: the largest plan's run, of 10 steps at 2 messages
// each with a hello, a bootstrap result, host keys and a heartbeat, a
// dotfiles run right after it, and the start of the next run, with
// what comes beside them: a retry's line, a network home's report, a
// heartbeat and host keys again (TestMessageBurstFitsARun).
const (
	messageBurst = 40
	messageEvery = time.Second
)

// Tunnel is an agent's open tunnel, on the control server's side.
type Tunnel struct {
	Agent  pki.Identity
	Serial string
	// Addr is the agent's address as the tunnel came from it.
	Addr string

	sess  *yamux.Session
	mux   *muxConn
	slots slots
	// forwards and lookups bound the forwards into the devcontainer
	// (DialForward).
	forwards, lookups slots
	// noContainer is when the agent's last answer to a forward came, while
	// that was that no devcontainer runs, and clock tells how old it is.
	noContainer atomic.Pointer[time.Time]
	clock       clock.Clock
	// taking is held to take one of slots or give it back, and guards
	// users, how many of them each user's connections hold (DialUser), and
	// freed, closed when one is given back, nil when nobody waits for that.
	taking sync.Mutex
	users  map[string]int
	freed  chan struct{}
}

// How the streams of a tunnel are shared out, so that a few users can't
// take them all (DialUser).
const (
	// keptStreams are the streams connections never take, so the control
	// server's own get through, as those that end a user's access.
	keptStreams = 8
	// fewConns is how many connections a user has before the next one
	// leaves keptForFew more streams, for users who have fewer.
	fewConns   = 4
	keptForFew = 16
	// keptFromOthers is what forwards into the devcontainer and previews
	// leave, as a user with many connections does.
	keptFromOthers = keptStreams + keptForFew
	// keptFromPublic is what public previews leave: more than private ones
	// do, so anonymous visitors can't take the last a private one may have.
	keptFromPublic = keptFromOthers + 8
)

// Close ends the tunnel and every stream in it.
func (t *Tunnel) Close() error { return t.sess.Close() }

// Done is closed when the tunnel has ended.
func (t *Tunnel) Done() <-chan struct{} { return t.sess.CloseChan() }

// tunnelKey is the context key of the tunnel a control message or an
// open came through.
type tunnelKey struct{}

// WithTunnel returns ctx carrying the tunnel, as the handlers of its
// control messages get it.
func WithTunnel(ctx context.Context, t *Tunnel) context.Context {
	return context.WithValue(ctx, tunnelKey{}, t)
}

// From returns the tunnel the context of a control message's handler,
// or of HandlerOptions.Opened, belongs to, nil for none.
func From(ctx context.Context) *Tunnel {
	t, _ := ctx.Value(tunnelKey{}).(*Tunnel)
	return t
}

// Dial opens a stream to port on the agent's loopback, such as sshd's,
// and returns it once the agent has connected it.
func (t *Tunnel) Dial(ctx context.Context, port int) (net.Conn, error) {
	return t.open(ctx, Header{Type: TypeDial, Port: port})
}

// DialUser is Dial for a connection of the user's, which can't take the
// last of the tunnel's streams: ErrTooManyStreams when fewer than
// keptStreams would be left, or, for a user with fewConns connections or
// more in the tunnel, fewer than keptForFew besides. A connection counts as
// its user's until its stream is gone. With account, the connection keeps a
// second stream free for the request for its user's account
// (GuestRequest.Conn) until that is made or the connection closes.
func (t *Tunnel) DialUser(ctx context.Context, user string, port int, account bool) (net.Conn, error) {
	n := 1
	if account {
		n = 2
	}
	c, err := t.openTaken(ctx, Header{Type: TypeDial, Port: port}, t.takeUserSlots(user, n), func() { t.giveUserSlot(user) })
	switch {
	case !account || errors.Is(err, ErrTooManyStreams):
	case err != nil:
		t.giveSlot()
	default:
		sc := c.(*slotConn)
		sc.spareOf = t
		sc.spare.Store(true)
	}
	return c, err
}

// Refresh tells the agent that the keys it trusts changed, so it reads
// its plan again (PRD §8.7.4), and returns once it answered.
func (t *Tunnel) Refresh(ctx context.Context) error {
	c, err := t.open(ctx, Header{Type: TypeRefresh})
	if err != nil {
		return err
	}
	return c.Close()
}

// Notice asks the agent to write msg, cut to MaxNotice bytes, into the
// server's direct sessions (PRD §7.22). It returns once the agent has
// answered; an agent that doesn't take notices answers ErrRefused.
func (t *Tunnel) Notice(ctx context.Context, msg string) error {
	if len(msg) > MaxNotice {
		msg = strings.ToValidUTF8(msg[:MaxNotice], "")
	}
	c, err := t.open(ctx, Header{Type: TypeNotice, Message: msg})
	if err != nil {
		return err
	}
	return c.Close()
}

// ErrSyncFailed is a sync push the agent reported failing.
var ErrSyncFailed = errors.New("tunnel: the agent's push failed")

// SyncPush asks the agent to push its sync home now (PRD §7.9.5) and
// returns once it reported the push's outcome, or ctx ended: nil when
// the push succeeded, an error wrapping ErrSyncFailed with the agent's
// message when it failed.
func (t *Tunnel) SyncPush(ctx context.Context) error {
	c, err := t.open(ctx, Header{Type: TypeSync})
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	var r Reply
	if err := readFrame(c, &r, MaxHeader); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("tunnel: reading the push's outcome: %w", err)
	}
	if !r.OK {
		return fmt.Errorf("%w: %s", ErrSyncFailed, r.Error)
	}
	return nil
}

// SyncPushAgent is SyncPush for the agent's open tunnel, ErrNoTunnel
// when it has none.
func SyncPushAgent(ctx context.Context, h *Hub, agent pki.Identity) error {
	t, ok := h.Get(agent)
	if !ok {
		return ErrNoTunnel
	}
	return t.SyncPush(ctx)
}

// NoticeAgent is Notice for the agent's open tunnel, ErrNoTunnel when it
// has none.
func NoticeAgent(ctx context.Context, h *Hub, agent pki.Identity, msg string) error {
	t, ok := h.Get(agent)
	if !ok {
		return ErrNoTunnel
	}
	return t.Notice(ctx, msg)
}

// ErrUnmountFailed is an unmount the agent ran and that failed; its
// message is the agent's, cut.
var ErrUnmountFailed = errors.New("tunnel: the unmount script failed")

// Unmount asks the agent to run its network home's unmount script (PRD
// §7.9.6) with the request and returns the end of its output once it
// has, or ctx ends. A script that failed answers ErrUnmountFailed with
// its error and output; an agent without unmount streams answers
// ErrRefused.
func (t *Tunnel) Unmount(ctx context.Context, req UnmountRequest) (string, error) {
	c, err := t.open(ctx, Header{Type: TypeUnmount})
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	// open's streams are slotConns, whose expire is safe after Close.
	stop := context.AfterFunc(ctx, c.(*slotConn).expire)
	defer stop()
	if err := WriteUnmountRequest(c, req); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("tunnel: writing the unmount's request: %w", err)
	}
	var r UnmountResult
	if err := readFrame(c, &r, MaxUnmountResult); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("tunnel: reading the unmount's result: %w", err)
	}
	if !r.OK {
		msg := r.Error
		if r.Output != "" {
			msg += "\n" + r.Output
		}
		return "", fmt.Errorf("%w: %s", ErrUnmountFailed, strings.ToValidUTF8(msg, ""))
	}
	return r.Output, nil
}

// UnmountAgent is Unmount for the agent's open tunnel, ErrNoTunnel when
// it has none.
func UnmountAgent(ctx context.Context, h *Hub, agent pki.Identity, req UnmountRequest) (string, error) {
	t, ok := h.Get(agent)
	if !ok {
		return "", ErrNoTunnel
	}
	return t.Unmount(ctx, req)
}

// HomeApplyTimeout bounds how long an agent takes to answer a home_apply
// stream, which may download and unpack 200MB of archives.
const HomeApplyTimeout = 10 * time.Minute

// HomeApply asks the agent to write its owner's home seed (PRD
// §7.9.2.1), holding to the preview prev, or, with no preview, what it
// would write, and returns its answer: an agent that doesn't take home_apply streams answers
// ErrRefused, and one whose apply failed an error with its reason.
func (t *Tunnel) HomeApply(ctx context.Context, prev *homeseed.Preview) (homeseed.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, HomeApplyTimeout)
	defer cancel()
	c, err := t.open(ctx, Header{Type: TypeHomeApply, Confirm: prev != nil})
	if err != nil {
		return homeseed.Result{}, err
	}
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if prev != nil {
		if err := json.NewEncoder(c).Encode(prev); err != nil {
			return homeseed.Result{}, errors.Join(ctx.Err(), fmt.Errorf("tunnel: sending the preview to confirm: %w", err))
		}
	}
	var ans HomeApplyAnswer
	if err := json.NewDecoder(io.LimitReader(c, MaxHomeApplyAnswer)).Decode(&ans); err != nil {
		return homeseed.Result{}, errors.Join(ctx.Err(), fmt.Errorf("tunnel: reading the agent's home_apply answer: %w", err))
	}
	if ans.Error != "" {
		return homeseed.Result{}, fmt.Errorf("tunnel: the agent couldn't apply the home files: %s", clip(ans.Error))
	}
	return ans.Result, nil
}

// HomeApplyAgent is HomeApply for the agent's open tunnel, ErrNoTunnel
// when it has none.
func HomeApplyAgent(ctx context.Context, h *Hub, agent pki.Identity, prev *homeseed.Preview) (homeseed.Result, error) {
	t, ok := h.Get(agent)
	if !ok {
		return homeseed.Result{}, ErrNoTunnel
	}
	return t.HomeApply(ctx, prev)
}

// ErrDotfilesUnanswered means the agent took a dotfiles stream and its
// answer didn't come: it may have started the run.
var ErrDotfilesUnanswered = errors.New("tunnel: the agent's answer to the dotfiles stream was lost")

// DotfilesTimeout bounds how long an agent takes to answer a dotfiles
// stream, which it does once the run started.
const DotfilesTimeout = 30 * time.Second

// Dotfiles asks the agent to start a run of its owner's dotfiles (PRD
// §7.20.1) and returns its answer, Started or Busy: an agent that
// doesn't take dotfiles streams answers ErrRefused, and one that
// couldn't start them an error with its reason.
func (t *Tunnel) Dotfiles(ctx context.Context, run int64) (DotfilesAnswer, error) {
	return t.startRun(ctx, TypeDotfiles, run, ErrDotfilesUnanswered, "run the dotfiles")
}

// ErrSecretsUnanswered means the agent took a secrets stream and its
// answer didn't come: it may have started the refresh.
var ErrSecretsUnanswered = errors.New("tunnel: the agent's answer to the secrets stream was lost")

// Secrets asks the agent to start a refresh of its server's secrets
// (PRD §7.19.2), or with run 0 only whether one is under way, as
// Dotfiles does a run of the dotfiles.
func (t *Tunnel) Secrets(ctx context.Context, run int64) (DotfilesAnswer, error) {
	return t.startRun(ctx, TypeSecrets, run, ErrSecretsUnanswered, "refresh the secrets")
}

// startRun opens a stream of the type that starts a run on the agent,
// a dotfiles or a secrets stream, and returns the agent's answer:
// unanswered when it was lost, and what the agent couldn't do in its
// error.
func (t *Tunnel) startRun(ctx context.Context, typ string, run int64, unanswered error, what string) (DotfilesAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, DotfilesTimeout)
	defer cancel()
	probe := run == 0
	c, err := t.open(ctx, Header{Type: typ, Run: run, Probe: probe})
	if err != nil {
		return DotfilesAnswer{}, err
	}
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	var ans DotfilesAnswer
	if err := json.NewDecoder(io.LimitReader(c, MaxDotfilesAnswer)).Decode(&ans); err != nil {
		// The agent took the stream, so it may have started the run.
		return DotfilesAnswer{}, errors.Join(unanswered, ctx.Err(), fmt.Errorf("tunnel: reading the agent's %s answer: %w", typ, err))
	}
	if probe && ans.Error == "" && !ans.Started {
		return ans, nil
	}
	if ans.Error != "" || ans.Started == ans.Busy || probe {
		if ans.Error == "" {
			ans.Error = "its answer says neither that a run started nor that one is under way"
		}
		return DotfilesAnswer{}, fmt.Errorf("tunnel: the agent couldn't %s: %s", what, clip(ans.Error))
	}
	return ans, nil
}

// DotfilesAgent is Dotfiles for the agent's open tunnel, ErrNoTunnel
// when it has none.
func DotfilesAgent(ctx context.Context, h *Hub, agent pki.Identity, run int64) (DotfilesAnswer, error) {
	t, ok := h.Get(agent)
	if !ok {
		return DotfilesAnswer{}, ErrNoTunnel
	}
	return t.Dotfiles(ctx, run)
}

// SecretsAgent is Secrets for the agent's open tunnel, ErrNoTunnel when
// it has none.
func SecretsAgent(ctx context.Context, h *Hub, agent pki.Identity, run int64) (DotfilesAnswer, error) {
	t, ok := h.Get(agent)
	if !ok {
		return DotfilesAnswer{}, ErrNoTunnel
	}
	return t.Secrets(ctx, run)
}

// open opens a stream with the header and returns it once the agent has
// answered it.
func (t *Tunnel) open(ctx context.Context, hdr Header) (net.Conn, error) {
	return t.openKeeping(ctx, hdr, 0)
}

// takeSlot takes a stream's slot, unless that leaves fewer than kept.
func (t *Tunnel) takeSlot(kept int) bool {
	t.taking.Lock()
	defer t.taking.Unlock()
	return len(t.slots) < cap(t.slots)-kept && t.slots.take()
}

// takeUserSlots takes n slots for a connection of the user's (DialUser),
// which counts once.
func (t *Tunnel) takeUserSlots(user string, n int) bool {
	t.taking.Lock()
	defer t.taking.Unlock()
	kept := keptStreams
	if t.users[user] >= fewConns {
		kept = keptFromOthers
	}
	if len(t.slots)+n > cap(t.slots)-kept {
		return false
	}
	for range n {
		t.slots.take()
	}
	t.count(user)
	return true
}

// count counts one more stream of the user's, with taking held.
func (t *Tunnel) count(user string) {
	if t.users == nil {
		t.users = map[string]int{}
	}
	t.users[user]++
}

// giveUserSlot gives back a slot that counts for the user.
func (t *Tunnel) giveUserSlot(user string) {
	t.taking.Lock()
	defer t.taking.Unlock()
	if t.users[user]--; t.users[user] == 0 {
		delete(t.users, user)
	}
	t.freeSlot()
}

// giveSlot gives back what takeSlot took.
func (t *Tunnel) giveSlot() {
	t.taking.Lock()
	defer t.taking.Unlock()
	t.freeSlot()
}

// freeSlot frees a slot and tells those waiting for one, with taking held.
func (t *Tunnel) freeSlot() {
	t.slots.give()
	if t.freed != nil {
		close(t.freed)
		t.freed = nil
	}
}

// nextFreed returns what closes once a stream is gone from the tunnel.
func (t *Tunnel) nextFreed() <-chan struct{} {
	t.taking.Lock()
	defer t.taking.Unlock()
	if t.freed == nil {
		t.freed = make(chan struct{})
	}
	return t.freed
}

// openAccount is open for the request for the user's account, which counts
// among their connections until its stream is gone (DialUser). It takes the
// slot that conn, when it is the connection that waits for the account,
// kept for it, and otherwise one of its own, as when the agent opened
// another tunnel since.
func (t *Tunnel) openAccount(ctx context.Context, user string, conn net.Conn) (net.Conn, error) {
	var taken bool
	if sc, ok := conn.(*slotConn); ok && sc.spareOf == t && sc.spare.CompareAndSwap(true, false) {
		t.taking.Lock()
		t.count(user)
		t.taking.Unlock()
		taken = true
	} else {
		taken = t.takeUserSlots(user, 1)
	}
	return t.openTaken(ctx, Header{Type: TypeGuest}, taken, func() { t.giveUserSlot(user) })
}

// openKeeping is open for a stream that leaves kept slots free.
func (t *Tunnel) openKeeping(ctx context.Context, hdr Header, kept int) (net.Conn, error) {
	return t.openTaken(ctx, hdr, t.takeSlot(kept), t.giveSlot)
}

// openTaken is open for a stream whose slot was taken, or not, and that
// give gives back once the stream is gone.
func (t *Tunnel) openTaken(ctx context.Context, hdr Header, taken bool, give func()) (net.Conn, error) {
	if !taken {
		return nil, ErrTooManyStreams
	}
	yst, err := t.sess.OpenStream()
	if err != nil {
		give()
		return nil, fmt.Errorf("tunnel: opening a stream: %w", err)
	}
	st := t.mux.stream(yst)
	c := newSlotConn(st, give)
	c.ended = t.Done()
	// The header and the reply are bounded by dialTimeout, and by ctx.
	_ = st.SetDeadline(time.Now().Add(dialTimeout))
	stop := context.AfterFunc(ctx, c.expire)
	var reply Reply
	err = writeFrame(st, hdr, MaxHeader)
	if err == nil {
		err = readFrame(st, &reply, MaxHeader)
	}
	if !stop() {
		err = errors.Join(ctx.Err(), err)
	}
	_ = st.SetDeadline(time.Time{})
	switch {
	case errors.Is(err, errTooLarge), errors.Is(err, errBadFrame):
		// The agent broke the protocol: the tunnel ends, so nothing of
		// the stream stays behind.
		_ = c.Close()
		_ = t.Close()
		return nil, fmt.Errorf("tunnel: opening a stream: %w", err)
	case err != nil:
		_ = c.Close()
		return nil, fmt.Errorf("tunnel: opening a stream: %w", err)
	case !reply.OK:
		_ = c.Close()
		if reply.Code == codeNoContainer || (hdr.Type == TypeContainer && reply.Code == "") {
			return nil, ErrNoContainer
		}
		return nil, &RefusedError{Reason: clip(reply.Error), Full: reply.Code == codeFull}
	}
	return c, nil
}

// Hub holds the control server's tunnels.
type Hub = Registry[*Tunnel]

// NewTunnelHub returns an empty Hub.
func NewTunnelHub(o RegistryOptions) *Hub { return NewRegistry[*Tunnel](o) }

// refreshAtOnce bounds how many tunnels RefreshAll tells at once.
const refreshAtOnce = 64

// refreshAttempts bounds the tries RefreshAll gives each agent, and
// refreshBackoff is the wait before the second, doubling after.
const (
	refreshAttempts = 3
	refreshBackoff  = 5 * time.Second
)

// RefreshAll tells every agent with an open tunnel that the keys it
// trusts changed (PRD §8.7.4), and returns once each answered, failed or
// ctx ended. A refresh that fails is tried again, after a wait on clk
// that doubles, up to refreshAttempts times while the tunnel is open,
// and logged at Warn when it never succeeds. An agent that refuses it,
// as one of a version without refresh streams does, isn't asked again;
// it, and one that never answered, reads the keys when its next tunnel
// opens.
func RefreshAll(ctx context.Context, h *Hub, clk clock.Clock, log *slog.Logger) {
	refreshSome(ctx, h, clk, log, func(pki.Identity) bool { return true })
}

// RefreshAgents is RefreshAll for the agents named, as when what a
// server's plan holds for direct access changed (PRD §7.12).
func RefreshAgents(ctx context.Context, h *Hub, agents []pki.Identity, clk clock.Clock, log *slog.Logger) {
	refreshSome(ctx, h, clk, log, func(a pki.Identity) bool { return slices.Contains(agents, a) })
}

// refreshSome refreshes the open tunnels whose agents match.
func refreshSome(ctx context.Context, h *Hub, clk clock.Clock, log *slog.Logger, match func(pki.Identity) bool) {
	sem := make(chan struct{}, refreshAtOnce)
	var wg sync.WaitGroup
	for _, t := range h.All() {
		if !match(t.Agent) {
			continue
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			refresh(ctx, h, t, clk, log)
		})
	}
	wg.Wait()
}

// refresh tells one agent, trying again as RefreshAll says.
func refresh(ctx context.Context, h *Hub, t *Tunnel, clk clock.Clock, log *slog.Logger) {
	wait := refreshBackoff
	for attempt := 1; ; attempt++ {
		err := t.Refresh(ctx)
		switch {
		case err == nil:
			return
		case errors.Is(err, ErrRefused):
			log.Debug("tunnel: an agent refused a refresh", slog.String("agent", t.Agent.String()),
				slog.String("error", err.Error()))
			return
		case attempt == refreshAttempts:
			log.Warn("tunnel: an agent didn't take a refresh; it reads its keys when its next tunnel opens",
				slog.String("agent", t.Agent.String()), slog.Int("attempts", attempt), slog.String("error", err.Error()))
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-clk.After(wait):
		}
		wait *= 2
		if cur, ok := h.Get(t.Agent); !ok || cur != t {
			// The tunnel closed; the agent reads its keys when its next
			// one opens.
			return
		}
	}
}

// DialAgent opens a stream to port on agent's loopback through its
// tunnel, for a connection of the user's through the gateway (§7.11,
// DialUser).
func DialAgent(ctx context.Context, h *Hub, agent pki.Identity, user string, port int, account bool) (net.Conn, error) {
	t, ok := h.Get(agent)
	if !ok {
		return nil, ErrNoTunnel
	}
	return t.DialUser(ctx, user, port, account)
}

// HandlerOptions configures Handler.
type HandlerOptions struct {
	Hub *Hub
	// Agent returns the agent the request's certificate names, its
	// serial and when it expires, as auth.AgentGate's authenticator put
	// them in the request.
	Agent func(r *http.Request) (pki.Identity, string, bool)
	// Check checks the request's certificate again once the tunnel is
	// in the hub, so a revocation between the gate's check and then
	// still closes it.
	Check func(ctx context.Context, c *x509.Certificate) error
	// Messages handles control messages by type; a message of another
	// type, or one larger than its type allows, ends the tunnel.
	// Bootstrap progress and heartbeats are here (M5.3), host keys come
	// with M6.9.
	Messages map[string]MessageType
	// IssuedFrom returns the address a certificate was issued to, by
	// serial, or "" when it isn't known.
	IssuedFrom func(ctx context.Context, serial string) (string, error)
	// Recorder audits a tunnel that replaces one from another address,
	// or that comes from another address than its certificate's.
	Recorder *audit.Recorder
	// HelloTimeout bounds how long the agent takes to say hello once
	// the tunnel is open; helloTimeout when zero.
	HelloTimeout time.Duration
	// Version is the control server's version: an agent whose hello
	// names another is logged, as it is about to upgrade (§7.6.4).
	Version string
	// Opened, when set, is told about each tunnel and the agent's hello
	// once the tunnel is open and dialable, so the agent's version and
	// when it was seen are recorded.
	Opened func(ctx context.Context, agent pki.Identity, h Hello)
	Logger *slog.Logger
}

// Handler serves GET /agent/tunnel, which auth.AgentGate lets through
// only with an accepted certificate, counted against the agent's
// connections (server.PromoteAgentConn). The tunnel lasts as long as
// the request, so the route needs no request timeout
// (server.Options.MountAgentStreams).
func Handler(o HandlerOptions) http.Handler {
	if o.HelloTimeout <= 0 {
		o.HelloTimeout = helloTimeout
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent, serial, ok := o.Agent(r)
		if !ok {
			server.WriteError(w, http.StatusUnauthorized, "certificate_required", "Present the agent's client certificate.")
			return
		}
		// An agent opening tunnels faster than it may is refused before
		// anything of the tunnel, its hello or the database, happens.
		if ok, wait := o.Hub.allowOpen(agent); !ok {
			o.Logger.Info("tunnel: refused, the agent opens tunnels faster than it may", slog.String("agent", agent.String()),
				slog.String("serial", serial), slog.String("retry_after", wait.String()))
			w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)))
			server.WriteError(w, http.StatusTooManyRequests, "tunnel_rate_limited",
				"The agent opens tunnels faster than it may; try again after Retry-After.")
			return
		}
		cert := r.TLS.VerifiedChains[0][0]
		// The listener's per-request read deadline would end the tunnel.
		if err := server.ClearReadDeadline(w); err != nil {
			o.Logger.Error("tunnel: clearing the read deadline", slog.String("error", err.Error()))
			server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			// Accept answered the request.
			return
		}
		ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
		defer cancel()
		mux := newMuxConn(ctx, ws)
		sess, _ := yamux.Server(newFrameGuard(mux, time.Now), muxConfig(o.Logger))
		addr := audit.RequestFrom(r.Context()).ClientIP
		t := &Tunnel{Agent: agent, Serial: serial, Addr: addr, sess: sess, mux: mux, slots: make(slots, MaxStreams),
			forwards: make(slots, MaxContainerForwards), lookups: make(slots, containerLookups), clock: clock.New()}
		ctx = WithTunnel(ctx, t)
		log := o.Logger.With(slog.String("agent", agent.String()), slog.String("serial", serial), slog.String("client_ip", addr))
		// The tunnel is dialable, and replaces the agent's earlier one,
		// only once the agent has said hello, within helloTimeout.
		late := time.AfterFunc(o.HelloTimeout, func() {
			log.Warn("tunnel: the agent didn't say hello in time; closing the tunnel")
			_ = t.Close()
		})
		defer late.Stop()
		unregister := func() {}
		hello := func(h Hello) bool {
			if !late.Stop() {
				return false
			}
			var old *Tunnel
			var replaced bool
			unregister, old, replaced = o.Hub.Replace(agent, serial, cert.NotAfter, t)
			// Checked again now the tunnel is in the hub, so a revocation
			// since the gate's check still closes it.
			if err := o.Check(ctx, cert); err != nil {
				log.Info("tunnel: the certificate was refused as the tunnel opened", slog.String("error", err.Error()))
				return false
			}
			o.recordHeld(r.Context(), agent, log)
			o.auditAddress(r.Context(), t, old, replaced, log)
			log.Info("tunnel: open")
			o.helloSaid(r.Context(), agent, serial, h, log)
			if o.Opened != nil {
				o.Opened(ctx, agent, h)
			}
			return true
		}
		allow := func() bool { return o.Hub.allowMessage(agent) }
		serveAgentStreams(ctx, t, controlRules{handlers: o.Messages, hello: hello, allow: allow}, log)
		// serveAgentStreams has waited for hello, which set unregister.
		unregister()
		<-t.Done()
		log.Info("tunnel: closed")
	})
}

// auditAddress audits a tunnel that took the place of one from another
// address (agent_tunnel.replace), or that comes from another address
// than the one its certificate was issued to
// (agent_tunnel.address_change): either can be a copied certificate.
func (o HandlerOptions) auditAddress(ctx context.Context, t, old *Tunnel, replaced bool, log *slog.Logger) {
	if o.Recorder == nil || t.Addr == "" || (o.Hub != nil && o.Hub.seenFrom(t.Serial, t.Addr)) {
		return
	}
	record := func(action string, extra map[string]any) bool {
		d := map[string]any{"agent": t.Agent.String(), "client_ip": t.Addr}
		for k, v := range extra {
			d[k] = v
		}
		return o.audit(ctx, t.Agent, [3]string{t.Serial, action, t.Addr},
			audit.Entry{Action: action, Target: audit.Target{Type: "agent_cert", ID: t.Serial}, Details: d}, log)
	}
	ok := true
	if replaced && old.Addr != "" && old.Addr != t.Addr {
		ok = record("agent_tunnel.replace", map[string]any{"previous_ip": old.Addr, "replaces": old.Serial})
	}
	if o.IssuedFrom != nil {
		issued, err := o.IssuedFrom(ctx, t.Serial)
		switch {
		case err != nil:
			log.Error("tunnel: reading the certificate's address", slog.String("error", err.Error()))
			ok = false
		case issued != "" && issued != t.Addr:
			ok = record("agent_tunnel.address_change", map[string]any{"issued_ip": issued}) && ok
		}
	}
	// The pair counts as seen only once its audits are recorded or held,
	// so a failure is tried again at the next tunnel.
	if ok && o.Hub != nil {
		o.Hub.markSeen(t.Serial, t.Addr)
	}
}

// audit records e, one of the audits agent's tunnels write, named by
// key, within the agent's budget for them, so a reconnect loop can't
// write audit rows without bound. An audit over the budget is held, once
// per key, and recorded by the agent's next tunnel with budget
// (recordHeld). A recorded audit counts the agent's audits still held
// in its details (suppressed). It reports whether e was recorded or
// held.
func (o HandlerOptions) audit(ctx context.Context, agent pki.Identity, key [3]string, e audit.Entry, log *slog.Logger) bool {
	if o.Hub == nil {
		return o.record(ctx, e, 0, log)
	}
	if !o.Hub.allowAudit(agent) {
		if !o.Hub.holdAudit(agent, key, e) {
			log.Warn("tunnel: the agent's tunnels wrote as many audits as they may, and as many are held; not recording one",
				slog.String("action", e.Action))
			return false
		}
		log.Warn("tunnel: the agent's tunnels wrote as many audits as they may; holding one for a later tunnel",
			slog.String("action", e.Action))
		return true
	}
	return o.record(ctx, e, o.Hub.held.count(agent), log)
}

// recordHeld records the audits held for agent, oldest first, as far as
// its budget allows, each at the time it happened.
func (o HandlerOptions) recordHeld(ctx context.Context, agent pki.Identity, log *slog.Logger) {
	if o.Recorder == nil {
		return
	}
	for {
		h, rest, ok := o.Hub.nextHeld(agent)
		if !ok {
			return
		}
		if !o.record(ctx, h.entry, rest, log) {
			return
		}
	}
}

// record records e, counting the suppressed audits still held.
func (o HandlerOptions) record(ctx context.Context, e audit.Entry, suppressed int, log *slog.Logger) bool {
	if suppressed > 0 {
		e.Details["suppressed"] = suppressed
	}
	if err := o.Recorder.Record(ctx, e); err != nil {
		log.Error("tunnel: auditing the tunnel", slog.String("action", e.Action), slog.String("error", err.Error()))
		return false
	}
	return true
}

// helloSaid logs an agent whose version differs from the control
// server's, and logs the failed upgrade its hello reports, auditing it
// (agent.upgrade_failed) the first time the certificate with serial
// reports it, its strings cut to maxLogged bytes.
func (o HandlerOptions) helloSaid(ctx context.Context, agent pki.Identity, serial string, h Hello, log *slog.Logger) {
	if o.Version != "" && h.Version != o.Version {
		log.Info("tunnel: the agent runs another version than the control server", slog.String("version", clip(h.Version)),
			slog.String("server_version", o.Version))
	}
	if h.UpgradeError == "" {
		return
	}
	log.Warn("tunnel: the agent reports a failed upgrade", slog.String("version", clip(h.Version)),
		slog.String("target", clip(h.UpgradeTarget)), slog.String("error", clip(h.UpgradeError)))
	if o.Recorder == nil || (o.Hub != nil && !o.Hub.newFailure(serial, clip(h.UpgradeTarget), clip(h.UpgradeError))) {
		return
	}
	// A failure's entry is written in the background, which logs a
	// write that fails, so Record returns nil for it. One over the
	// agent's budget is held for a later tunnel, or, when as many are
	// held as may be, forgotten, so a later tunnel audits it.
	key := [3]string{serial, "agent.upgrade_failed", clip(h.UpgradeTarget) + "\x00" + clip(h.UpgradeError)}
	if !o.audit(ctx, agent, key, audit.Entry{Action: "agent.upgrade_failed", Outcome: audit.OutcomeFailure,
		Target: audit.Target{Type: agent.Kind, ID: agent.ID},
		Details: map[string]any{"agent": agent.String(), "version": clip(h.Version), "target_version": clip(h.UpgradeTarget),
			"arch": clip(h.Arch), "error": clip(h.UpgradeError)}}, log) && o.Hub != nil {
		o.Hub.forgetFailure(serial, clip(h.UpgradeTarget), clip(h.UpgradeError))
	}
}

// serveAgentStreams accepts the one stream the agent opens, its control
// stream, and serves it until the tunnel ends, calling hello at the
// agent's hello. Anything else the agent does on its side, such as a
// second stream or a stream that isn't a control stream, breaks the
// protocol and ends the whole tunnel: closing only the stream would
// leave it in the session, buffering, for closeTimeout.
func serveAgentStreams(ctx context.Context, t *Tunnel, c controlRules, log *slog.Logger) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for n := 0; ; n++ {
		yst, err := t.sess.AcceptStream()
		if err != nil {
			return
		}
		st := t.mux.stream(yst)
		if n >= MaxAgentStreams {
			log.Warn("tunnel: the agent opened a second stream; closing the tunnel")
			_ = t.Close()
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			// The control stream lasts as long as the tunnel.
			defer func() { _ = t.Close() }()
			var h Header
			if err := readHeader(st, &h); err != nil || h.Type != TypeControl {
				log.Warn("tunnel: the agent's stream isn't a control stream; closing the tunnel", slog.String("type", clip(h.Type)))
				return
			}
			if why := serveControl(ctx, st, t.Agent, c, log); why != "" {
				log.Warn("tunnel: " + why + "; closing the tunnel")
			}
		}()
	}
}

// controlRules is what serveControl needs: the handlers, the hello's, and
// the stream's rate.
type controlRules struct {
	handlers map[string]MessageType
	hello    func(Hello) bool
	// allow takes one of the agent's control messages, across its
	// tunnels.
	allow func() bool
}

// serveControl reads the agent's control messages until the stream
// ends or the agent breaks the protocol, and says how it did: the first
// message must be the one hello, after which hello must accept the
// tunnel, and every other one of a type handlers knows, within its
// size, at the stream's rate, and that its handler takes.
func serveControl(ctx context.Context, st net.Conn, agent pki.Identity, c controlRules, log *slog.Logger) string {
	for n := 0; ; n++ {
		var m Message
		if err := readFrame(st, &m, MaxMessage); err != nil {
			if errors.Is(err, errTooLarge) || errors.Is(err, errBadFrame) {
				return "the agent sent a bad control message"
			}
			return ""
		}
		if !c.allow() {
			return "the agent sent control messages faster than it may"
		}
		switch {
		case n == 0 && m.Type != MessageHello:
			return "the agent's first message isn't a hello"
		case n == 0:
			var h Hello
			_ = json.Unmarshal(m.Body, &h)
			log.Info("tunnel: the agent said hello", slog.String("version", clip(h.Version)), slog.String("arch", clip(h.Arch)))
			if !c.hello(h) {
				return ""
			}
			continue
		case m.Type == MessageHello:
			return "the agent said hello again"
		}
		mt, ok := c.handlers[m.Type]
		if !ok || mt.Handle == nil {
			log.Warn("tunnel: a control message of an unknown type", slog.String("type", clip(m.Type)))
			return "the agent sent a message of an unknown type"
		}
		if limit := cmp.Or(mt.MaxBody, MaxMessage); len(m.Body) > limit {
			log.Warn("tunnel: a control message is larger than its type allows", slog.String("type", m.Type),
				slog.Int("size", len(m.Body)), slog.Int("limit", limit))
			return "the agent sent a control message too large for its type"
		}
		if err := mt.Handle(ctx, agent, m.Body); err != nil {
			if errors.Is(err, ErrProtocol) {
				log.Warn("tunnel: a control message broke the protocol", slog.String("type", m.Type), slog.String("error", clip(err.Error())))
				return "the agent sent a control message its type refuses"
			}
			log.Warn("tunnel: handling a control message failed", slog.String("type", m.Type), slog.String("error", clip(err.Error())))
		}
	}
}
