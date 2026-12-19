// Package mosh runs mosh sessions through the gateway (PRD §7.13.2).
//
// A mosh client starts over SSH: it runs mosh-server on the host it
// names, reads the UDP port and session key mosh-server prints, and from
// then on talks UDP to that port. Through the gateway, the bootstrap's
// exec of mosh-server reaches Service.Start (gateway.Mosh), which runs
// the real mosh-server on the control server, on the configured UDP
// port range, with mosh-attach as the program in its terminal in place
// of a shell, and the bootstrap prints mosh-server's port and key. Once
// the mosh client reaches mosh-server over UDP, mosh-server starts
// mosh-attach, which connects back to the Service over a Unix socket in
// a folder only the server's user can open, and proves which bootstrap
// it belongs to with a one-time token from its environment. The Service
// then opens the mosh session's terminal on the server with
// the bootstrap's gateway.MoshStart.Open, the gateway's own SSH hop,
// which is limited, audited and recorded like any gateway session, and
// relays it to mosh-attach. So the mosh client's UDP ends at the control
// server, where mosh's roaming and local echo work, and the server sees
// an ordinary SSH session.
//
// The session ends when the server's side does (the user's shell
// exiting, or the gateway ending it at its limits or when the user may
// no longer connect): mosh-attach exits, mosh-server tells the client
// and exits, and its UDP port is free again. A mosh client that never
// reaches mosh-server within ConnectTimeout gives the session up, and
// mosh-server is stopped. Live sessions are at most the size of the port
// range, and one user's starting ones at most MaxStartingPerUser.
package mosh

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// The environment mosh-attach reads: the Service's socket and the
// bootstrap's token.
const (
	EnvSocket = "TIDEPOOL_MOSH_SOCKET"
	EnvToken  = "TIDEPOOL_MOSH_TOKEN" //nolint:gosec // G101: the variable's name, not a credential
)

// Refusal codes, for the gateway's audit entry.
const (
	// CodeUnavailable is a bootstrap on a gateway without mosh-server,
	// or one that is stopping.
	CodeUnavailable = "mosh_unavailable"
	// CodeUnsupported is a bootstrap command the gateway can't run.
	CodeUnsupported = "mosh_unsupported"
	// CodeNoPorts is a bootstrap while every port of the range is in
	// use, or while the user has MaxStartingPerUser sessions starting.
	CodeNoPorts = "mosh_no_ports"
	// CodeFailed is a mosh-server that didn't start in time.
	CodeFailed = gateway.CodeMoshFailed
)

// The Service's time limits.
const (
	// StartTimeout bounds a bootstrap: mosh-server printing its port
	// and key.
	StartTimeout = 10 * time.Second
	// ConnectTimeout bounds the mosh client reaching mosh-server once
	// the bootstrap printed its port and key, so that mosh-server starts
	// mosh-attach. It is well inside mosh-server's own 60 seconds for a
	// client that never came, so the mosh-server it stops is still
	// running and its process id still its own.
	ConnectTimeout = 45 * time.Second
	// HelloTimeout bounds a connection to the socket sending its hello.
	HelloTimeout = 10 * time.Second
)

// maxHandshakes bounds the connections to the socket that haven't sent
// their hello yet; maxOutput the output of mosh-server's start that is
// kept.
const (
	maxHandshakes = 16
	maxOutput     = 4 << 10
)

// MaxStartingPerUser bounds one user's mosh sessions whose client hasn't
// reached mosh-server yet, so one user can't hold most of the port range
// with bootstraps whose clients never come.
const MaxStartingPerUser = 4

// Runner runs mosh-server's start with argv and env and returns its
// output, once the process that printed it exited; the daemon it leaves
// runs on. ctx ending kills it.
type Runner func(ctx context.Context, argv, env []string) (stdout, stderr []byte, err error)

// Options configures a Service.
type Options struct {
	// Ports is the UDP port range mosh-server binds in
	// (server.mosh_udp_ports).
	Ports config.PortRange
	// Bind, when set, is the address mosh-server binds to: the
	// gateway's listen address when it names one.
	Bind string
	// Server is mosh-server's path; looked up on PATH when empty. A
	// gateway without it refuses mosh bootstraps.
	Server string
	// Attach is the command mosh-server runs in its terminal:
	// mosh-attach. Required.
	Attach []string
	// Dir is where the socket's folder is made; os.TempDir() when
	// empty. A Unix socket's path is short, so it should be too.
	Dir string
	// Run starts mosh-server; the real process when nil.
	Run Runner
	// Kill stops the mosh-server daemon with the process id pid, whose
	// client never reached it; a SIGTERM when nil.
	Kill   func(pid int)
	Clock  clock.Clock
	Logger *slog.Logger
}

// Service runs mosh sessions for the gateway; it is a gateway.Mosh.
type Service struct {
	o   Options
	bin string
	dir string
	// dirInfo is the socket's folder as New made it, which Start checks
	// is still the one there.
	dirInfo  os.FileInfo
	socket   string
	ln       net.Listener
	capacity int
	clock    clock.Clock
	log      *slog.Logger
	run      Runner
	kill     func(pid int)
	// base is the context of every mosh session; Serve ending cancels
	// it.
	base   context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	closed  bool
	active  int
	pending map[string]*pending
	// starting counts each user's pending sessions; handshakes are the
	// connections to the socket that haven't sent their hello yet.
	starting   map[string]int
	handshakes map[net.Conn]struct{}
	wg         sync.WaitGroup
}

var _ gateway.Mosh = (*Service)(nil)

// pending is a bootstrap waiting for its mosh-attach.
type pending struct {
	start gateway.MoshStart
	req   Request
	// claimed is set, under the Service's lock, by the mosh-attach that
	// presented the token, or by the bootstrap giving up; whichever is
	// first.
	claimed bool
	// pid is mosh-server's daemon, when it said; timer gives the
	// session up after ConnectTimeout.
	pid   int
	timer clock.Timer
}

// New returns a Service listening on a Unix socket in a new folder only
// the server's user can open. Without mosh-server, or when no socket can
// be made, it still returns one, which refuses bootstraps, and logs a
// warning.
func New(o Options) (*Service, error) {
	if len(o.Attach) == 0 {
		return nil, errors.New("mosh: Attach is required")
	}
	if o.Ports.Low < 1 || o.Ports.High > 65535 || o.Ports.Low > o.Ports.High {
		return nil, fmt.Errorf("mosh: a port range of %d-%d", o.Ports.Low, o.Ports.High)
	}
	s := &Service{o: o, capacity: o.Ports.High - o.Ports.Low + 1, clock: o.Clock, log: o.Logger, run: o.Run,
		pending: map[string]*pending{}, starting: map[string]int{}, handshakes: map[net.Conn]struct{}{}}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.run == nil {
		s.run = s.runProcess
	}
	s.kill = o.Kill
	if s.kill == nil {
		s.kill = killProcess
	}
	s.bin = o.Server
	if s.bin == "" {
		if p, err := exec.LookPath("mosh-server"); err == nil {
			s.bin = p
		} else {
			s.log.Warn("mosh: mosh-server isn't installed, so mosh through the gateway is refused")
		}
	}
	s.base, s.cancel = context.WithCancel(context.Background())
	if err := s.listen(); err != nil {
		s.log.Warn("mosh: mosh through the gateway is refused, since mosh-attach's socket couldn't be made",
			slog.String("error", err.Error()))
		s.bin = ""
	}
	return s, nil
}

// listen makes the socket mosh-attach connects to, in a new folder of
// Options.Dir, or the system's temporary folder, or /tmp when that one's
// path is too long for a socket or the folder can't be made there.
func (s *Service) listen() error {
	dirs := []string{s.o.Dir}
	if s.o.Dir == "" {
		dirs = []string{os.TempDir(), "/tmp"}
	}
	var errs []error
	for _, dir := range dirs {
		// The folder's name is MkdirTemp's pattern and its random part.
		if n := len(dir) + len("/"+socketPrefix+"0000000000/"+socketName); n > maxSocketPath(runtime.GOOS) {
			errs = append(errs, fmt.Errorf("a socket in %s would have a path of %d bytes, over the %d allowed", dir, n,
				maxSocketPath(runtime.GOOS)))
			continue
		}
		// MkdirTemp makes the folder with mode 0700: no other local
		// user can reach the socket in it.
		d, err := os.MkdirTemp(dir, socketPrefix)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		fi, err := os.Lstat(d)
		if err != nil {
			_ = os.RemoveAll(d)
			errs = append(errs, err)
			continue
		}
		ln, err := net.Listen("unix", filepath.Join(d, socketName))
		if err != nil {
			_ = os.RemoveAll(d)
			errs = append(errs, err)
			continue
		}
		s.dir, s.dirInfo, s.socket, s.ln = d, fi, filepath.Join(d, socketName), ln
		return nil
	}
	return errors.Join(errs...)
}

// The socket's folder's name prefix and the socket's name, kept short
// for a Unix socket's path.
const (
	socketPrefix = "tidepool-mosh-"
	socketName   = "s"
)

// maxSocketPath is the longest path a Unix socket has on goos.
func maxSocketPath(goos string) int {
	if goos == "linux" {
		return 107
	}
	return 103
}

// Socket is the path of the socket mosh-attach connects to.
func (s *Service) Socket() string { return s.socket }

// Available reports whether the gateway has mosh-server.
func (s *Service) Available() bool { return s.bin != "" }

// Sessions is how many mosh sessions are starting or open.
func (s *Service) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

// Serve accepts mosh-attach connections until ctx ends, then ends every
// mosh session, waits for them and removes the socket's folder.
func (s *Service) Serve(ctx context.Context) error {
	stop := context.AfterFunc(ctx, s.Close)
	defer stop()
	if s.ln == nil {
		// No socket: nothing to accept until the Service closes.
		<-s.base.Done()
		return nil
	}
	for {
		c, err := s.ln.Accept()
		if err != nil {
			s.Close()
			s.wg.Wait()
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("mosh: %w", err)
		}
		s.mu.Lock()
		if s.closed || len(s.handshakes) >= maxHandshakes {
			s.mu.Unlock()
			_ = c.Close()
			continue
		}
		s.handshakes[c] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			s.handle(c)
		}()
	}
}

// Close stops accepting mosh-attach connections and ends every mosh
// session, giving up those whose client hasn't reached mosh-server yet;
// Serve then returns. It may be called more than once.
func (s *Service) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	waiting := make(map[string]*pending, len(s.pending))
	for token, p := range s.pending {
		waiting[token] = p
	}
	// A connection still in its hello is closed rather than waited for.
	for c := range s.handshakes {
		_ = c.Close()
	}
	s.mu.Unlock()
	for token, p := range waiting {
		s.giveUp(token, p)
	}
	s.cancel()
	if s.ln != nil {
		_ = s.ln.Close()
		_ = os.RemoveAll(s.dir)
	}
}

// Match reports whether command is a mosh client's bootstrap.
func (s *Service) Match(command string) bool { return Match(command) }

// connectLine is the line mosh-server prints with the port and key, and
// detachedLine the one with its daemon's process id.
var (
	connectLine  = regexp.MustCompile(`(?m)^MOSH CONNECT (\d+) ([A-Za-z0-9/+]{22})\s*$`)
	detachedLine = regexp.MustCompile(`\[mosh-server detached, pid = (\d+)\]`)
)

// socketIntact checks that the socket's folder is still the one New made
// (the same file, the server's user's, mode 0700) and the socket is in
// it.
func (s *Service) socketIntact() error {
	fi, err := os.Lstat(s.dir)
	switch {
	case err != nil:
		return err
	case !os.SameFile(fi, s.dirInfo):
		return errors.New("the socket's folder was replaced")
	case !ownedBySelf(fi):
		return errors.New("the socket's folder belongs to another user")
	case fi.Mode().Perm() != 0o700:
		return fmt.Errorf("the socket's folder has mode %v", fi.Mode().Perm())
	}
	_, err = os.Lstat(s.socket)
	return err
}

// errStopping refuses a bootstrap while the gateway stops.
var errStopping = &gateway.Refusal{Code: CodeUnavailable, Message: "the gateway is stopping; try again in a moment"}

// Start runs mosh-server for the bootstrap r and returns the line the
// mosh client reads its port and key from. The session opens on the
// server when the client reaches mosh-server and mosh-server starts
// mosh-attach, or is given up after ConnectTimeout. A refusal is a
// *gateway.Refusal.
func (s *Service) Start(ctx context.Context, r gateway.MoshStart) ([]byte, error) {
	if s.bin == "" {
		return nil, &gateway.Refusal{Code: CodeUnavailable, Message: "mosh isn't available on this gateway"}
	}
	if err := s.socketIntact(); err != nil {
		// Something, such as a cleaner of the temporary folder, removed
		// the socket or its folder: no mosh-attach could reach the
		// Service, and one that reached whoever made the path again
		// would hand them the session.
		s.log.Error("mosh: mosh-attach's socket isn't the one the server made, so mosh is refused until the server restarts",
			slog.String("socket", s.socket), slog.String("error", err.Error()))
		return nil, &gateway.Refusal{Code: CodeUnavailable, Message: "mosh isn't available on this gateway right now"}
	}
	req, err := Parse(r.Command)
	if err != nil {
		return nil, &gateway.Refusal{Code: CodeUnsupported, Message: err.Error()}
	}
	token, err := newToken()
	if err != nil {
		return nil, err
	}
	p := &pending{start: r, req: req}
	s.mu.Lock()
	switch {
	case s.closed:
		s.mu.Unlock()
		return nil, errStopping
	case s.active >= s.capacity:
		s.mu.Unlock()
		return nil, &gateway.Refusal{Code: CodeNoPorts, Message: "every mosh port of the gateway is in use; try again later"}
	case s.starting[r.User.ID] >= MaxStartingPerUser:
		s.mu.Unlock()
		return nil, &gateway.Refusal{Code: CodeNoPorts, Message: fmt.Sprintf(
			"you have %d mosh sessions starting; wait for one to connect and try again", MaxStartingPerUser)}
	}
	s.active++
	s.starting[r.User.ID]++
	s.pending[token] = p
	s.mu.Unlock()

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := s.clock.AfterFunc(StartTimeout, cancel)
	defer timer.Stop()
	port, key, pid, err := s.spawn(sctx, req.Colors, token)
	if err != nil {
		if s.claim(token, p) {
			r.Release()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	s.mu.Lock()
	p.pid = pid
	closed := s.closed
	if !p.claimed {
		p.timer = s.clock.AfterFunc(ConnectTimeout, func() { s.giveUp(token, p) })
	}
	s.mu.Unlock()
	if closed {
		// The gateway began stopping while mosh-server started, and
		// gave the session up before it knew mosh-server's daemon.
		if pid > 0 {
			s.kill(pid)
		}
		return nil, errStopping
	}
	return fmt.Appendf(nil, "\r\nMOSH CONNECT %d %s\r\n", port, key), nil
}

// giveUp gives up the session whose token is token when its mosh-attach
// hasn't presented it: the bootstrap's slot stops counting, and its
// mosh-server, which no client reached, is stopped.
func (s *Service) giveUp(token string, p *pending) {
	if !s.claim(token, p) {
		return
	}
	p.start.Release()
	s.mu.Lock()
	pid := p.pid
	s.mu.Unlock()
	if pid > 0 {
		s.kill(pid)
	}
}

// killProcess is the real Options.Kill.
func killProcess(pid int) {
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Signal(syscall.SIGTERM)
	}
}

// claim takes p's token back for Start, when no mosh-attach presented it
// first, and reports whether it did.
func (s *Service) claim(token string, p *pending) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pending, token)
	if p.claimed {
		return false
	}
	s.claimLocked(p)
	s.active--
	return true
}

// claimLocked marks p claimed, with the Service's lock held: it no
// longer counts as starting.
func (s *Service) claimLocked(p *pending) {
	p.claimed = true
	if p.timer != nil {
		p.timer.Stop()
	}
	if s.starting[p.start.User.ID]--; s.starting[p.start.User.ID] <= 0 {
		delete(s.starting, p.start.User.ID)
	}
}

// spawn starts mosh-server for a bootstrap whose token is token, and
// returns the port and key it printed, and its daemon's process id when
// it said.
func (s *Service) spawn(ctx context.Context, colors int, token string) (int, string, int, error) {
	argv := []string{s.bin, "new", "-p", fmt.Sprintf("%d:%d", s.o.Ports.Low, s.o.Ports.High)}
	if s.o.Bind != "" {
		argv = append(argv, "-i", s.o.Bind)
	}
	// TERM in mosh-server's terminal follows the colors; the client's
	// locale goes to the server with the session, not to mosh-server.
	argv = append(argv, "-c", strconv.Itoa(colors), "--")
	argv = append(argv, s.o.Attach...)
	env := []string{"PATH=" + os.Getenv("PATH"), "LANG=" + utf8Locale(), EnvSocket + "=" + s.socket, EnvToken + "=" + token}
	stdout, stderr, err := s.run(ctx, argv, env)
	m := connectLine.FindSubmatch(stdout)
	if m == nil {
		if ctx.Err() == nil {
			s.log.Warn("mosh: mosh-server didn't start", slog.String("stderr", strings.TrimSpace(string(stderr))),
				slog.Any("error", err))
		}
		return 0, "", 0, &gateway.Refusal{Code: CodeFailed, Message: "the gateway couldn't start mosh-server; try again in a moment"}
	}
	port, _ := strconv.Atoi(string(m[1]))
	pid := 0
	if d := detachedLine.FindSubmatch(stderr); d != nil {
		pid, _ = strconv.Atoi(string(d[1]))
	}
	return port, string(m[2]), pid, nil
}

// utf8Locale is the LANG mosh-server runs with: the server's own when it
// is UTF-8, since mosh-server refuses any other, and C.UTF-8 otherwise.
func utf8Locale() string {
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := os.Getenv(name); v != "" {
			if u := strings.ToUpper(v); strings.Contains(u, "UTF-8") || strings.Contains(u, "UTF8") {
				return v
			}
			break
		}
	}
	return "C.UTF-8"
}

// runProcess is the real Runner: mosh-server prints its port and key,
// starts its daemon with its output on /dev/null, and exits.
func (s *Service) runProcess(ctx context.Context, argv, env []string) ([]byte, []byte, error) {
	//nolint:gosec // G204: mosh-server's path and arguments are the Service's own, never the client's
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Dir = "/"
	var stdout, stderr limitedBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	return stdout.b, stderr.b, err
}

// limitedBuffer keeps the first maxOutput bytes written to it.
type limitedBuffer struct{ b []byte }

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if n := maxOutput - len(l.b); n > 0 {
		l.b = append(l.b, p[:min(n, len(p))]...)
	}
	return len(p), nil
}

// newToken is a bootstrap's one-time token.
func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// handle serves one connection to the socket: its hello, within
// HelloTimeout, names the bootstrap by its token, which it takes so no
// one can present it again, and the session it opens is relayed until
// either side ends. A connection without a valid token gets a failure
// and nothing else.
func (s *Service) handle(c net.Conn) {
	defer func() { _ = c.Close() }()
	timer := s.clock.AfterFunc(HelloTimeout, func() { _ = c.Close() })
	typ, payload, err := readFrame(c)
	timedOut := !timer.Stop()
	s.mu.Lock()
	delete(s.handshakes, c)
	s.mu.Unlock()
	fw := &frameWriter{w: c}
	var h hello
	if err != nil || timedOut || typ != frameHello || json.Unmarshal(payload, &h) != nil {
		return
	}
	s.mu.Lock()
	p := s.pending[h.Token]
	if p != nil && !p.claimed && !s.closed {
		s.claimLocked(p)
		delete(s.pending, h.Token)
	} else {
		p = nil
	}
	s.mu.Unlock()
	if p == nil {
		_ = fw.write(frameFail, []byte("tidepool: this mosh session isn't known to the gateway"))
		return
	}
	defer func() {
		s.mu.Lock()
		s.active--
		s.mu.Unlock()
	}()
	ctx, cancel := context.WithCancel(s.base)
	defer cancel()
	ws, err := p.start.Open(ctx, gateway.MoshOpen{Term: term(h.Term, p.req.Colors), Cols: clamp(h.Cols), Rows: clamp(h.Rows),
		Env: p.req.Env, Command: p.req.Command})
	if err != nil {
		msg := "tidepool: the gateway couldn't open the mosh session"
		if r := (&gateway.Refusal{}); errors.As(err, &r) {
			msg = "tidepool: " + r.Message
		}
		_ = fw.write(frameFail, []byte(msg))
		return
	}
	relay(ctx, c, fw, ws)
}

// relay passes the session's output to mosh-attach, then its exit
// status, and mosh-attach's input and resizes to the session, until
// either ends: the session ending closes the connection, so mosh-attach
// exits, and mosh-attach leaving, or ctx ending, closes the session.
func relay(ctx context.Context, c net.Conn, fw *frameWriter, ws gateway.MoshSession) {
	stop := context.AfterFunc(ctx, func() { _ = ws.Close() })
	defer stop()
	out := make(chan struct{})
	go func() {
		defer close(out)
		buf := make([]byte, 32<<10)
		for {
			n, err := ws.Read(buf)
			if n > 0 && fw.data(buf[:n]) != nil {
				break
			}
			if err != nil {
				status, ok := ws.Exit()
				_ = fw.write(frameExit, exitPayload(status, ok))
				break
			}
		}
		_ = c.Close()
	}()
	for {
		typ, p, err := readFrame(c)
		if err != nil {
			break
		}
		if typ == frameData {
			if _, err := ws.Write(p); err != nil {
				break
			}
			continue
		}
		cols, rows, err := readResize(p)
		if typ != frameResize || err != nil {
			break
		}
		_ = ws.Resize(cols, rows)
	}
	_ = ws.Close()
	<-out
}

// term is the terminal type mosh-attach reported, when it is a sane one,
// or the one mosh-server sets for colors.
func term(t string, colors int) string {
	ok := t != "" && len(t) <= 64
	for _, r := range t {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("._+-", r) {
			ok = false
		}
	}
	switch {
	case ok:
		return t
	case colors >= 256:
		return "xterm-256color"
	}
	return "xterm"
}

// ErrRefused is what Attach returns, wrapped with the gateway's message,
// when the gateway refused the session; the message is already on Out.
var ErrRefused = errors.New("mosh: the gateway refused the session")

// errClosed is what Attach returns when the gateway closed the
// connection without an exit status.
var errClosed = errors.New("mosh: the gateway closed the session")

// AttachOptions is how mosh-attach reaches the Service and its terminal.
type AttachOptions struct {
	// Socket and Token are the Service's socket and the bootstrap's
	// token, from EnvSocket and EnvToken.
	Socket, Token string
	// In is the terminal's input, and Out its output.
	In  io.Reader
	Out io.Writer
	// Term, Cols and Rows are the terminal's type and size.
	Term       string
	Cols, Rows int
	// Resize, when set, carries the terminal's new sizes.
	Resize <-chan [2]int
	// peer reads the user serving the socket; peerUID when nil.
	peer func(*net.UnixConn) (int, error)
}

// Attach is mosh-attach: it connects to the Service, presents the
// token, and relays the terminal to the session until it ends, then
// returns its exit status (1 when it had none). A refusal's message is
// written to Out.
func Attach(ctx context.Context, o AttachOptions) (int, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", o.Socket)
	if err != nil {
		return 1, fmt.Errorf("mosh: connecting to the gateway: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	defer func() { _ = c.Close() }()
	// The token and the user's keystrokes go only to a socket the
	// gateway's own user serves, not to one someone else made at the
	// same path.
	peer := o.peer
	if peer == nil {
		peer = peerUID
	}
	uc, _ := c.(*net.UnixConn)
	if uid, err := peer(uc); err != nil || uid != os.Getuid() {
		if err == nil {
			err = fmt.Errorf("it is served by user %d", uid)
		}
		return 1, fmt.Errorf("mosh: %s isn't the gateway's socket: %w", o.Socket, err)
	}
	fw := &frameWriter{w: c}
	h, _ := json.Marshal(hello{Token: o.Token, Term: o.Term, Cols: o.Cols, Rows: o.Rows})
	if err := fw.write(frameHello, h); err != nil {
		return 1, fmt.Errorf("mosh: connecting to the gateway: %w", err)
	}
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := o.In.Read(buf)
			if n > 0 && fw.data(buf[:n]) != nil {
				return
			}
			if err != nil {
				// A terminal's input doesn't end; a closed one leaves
				// the session as it is.
				return
			}
		}
	}()
	if o.Resize != nil {
		go func() {
			for {
				select {
				case sz := <-o.Resize:
					if fw.write(frameResize, resizePayload(sz[0], sz[1])) != nil {
						return
					}
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	for {
		typ, p, err := readFrame(c)
		if err != nil {
			return 1, errClosed
		}
		switch typ {
		case frameData:
			if _, err := o.Out.Write(p); err != nil {
				return 1, err
			}
		case frameExit:
			status, err := readExit(p)
			if err != nil || status < 0 {
				return 1, err
			}
			return status, nil
		case frameFail:
			_, _ = fmt.Fprintf(o.Out, "%s\r\n", p)
			return 1, fmt.Errorf("%w: %s", ErrRefused, p)
		default:
			return 1, errFrame
		}
	}
}
