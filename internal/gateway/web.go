package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// WebRequest is a web terminal session to open (§7.14).
type WebRequest struct {
	// User is the signed-in user the session is for, whom the web UI
	// authenticated.
	User auth.User
	// ClientIP is the browser's address, for the audit log and the
	// session's metadata.
	ClientIP string
	// Server is the id of the server to connect to, which the gateway
	// resolves as it does an SSH address: only the user's own servers
	// are reached, and a stopped or starting one follows §7.1.3.
	Server string
	// Term, Cols and Rows are the terminal's type and size.
	Term       string
	Cols, Rows int
	// Host asks for the server itself rather than its devcontainer
	// (§7.20.3), as HostSuffix does.
	Host bool
	// HostID, when set, is the id of a registered host to connect to in
	// place of Server, as the login Login there (§7.35.9). The gateway
	// decides as it does for `ssh <login>+<id>@gateway`, and reaches no
	// other target.
	HostID, Login string
}

// WebSession is an open web terminal or mosh session. Read returns the
// terminal's output, its stdout and stderr in order, until the session
// ends; Write sends the user's input.
type WebSession struct {
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	out    *io.PipeReader

	// refusal reads why the gateway refused the session, nil while it
	// didn't.
	refusal func() *Refusal

	mu     sync.Mutex
	status int
	exited bool
}

// OpenWeb opens a web terminal session for a user the web UI
// authenticated. The browser's session takes the path an SSH session
// takes: the gateway serves an SSH connection from the user, held in
// memory, that asks for the server by its id with a terminal and a
// shell. So it is routed and limited like any other connection (the
// user's connection and session caps), its connect flow runs in the
// terminal, its hop logs in with a certificate, it is audited, the Tap
// records it (TapInfo.Web), and disabling the user or stopping the
// gateway closes it. The session ends when ctx ends, which the gateway
// counts as closing it. A user with MaxPerUser connections open, or a
// gateway that is stopping, is refused with a *Refusal.
func (s *Server) OpenWeb(ctx context.Context, r WebRequest) (*WebSession, error) {
	server := r.Server
	if r.Host {
		server += HostSuffix
	}
	if r.HostID != "" {
		if !permissions.ValidLogin(r.Login) {
			return nil, &Refusal{Code: CodeNotAllowed, Message: "that is no login a host can have"}
		}
		server = r.Login + "+" + r.HostID
	}
	return s.openMem(ctx, memRequest{via: viaWeb, user: r.User, ip: r.ClientIP, server: server, hostID: r.HostID, term: r.Term,
		cols: r.Cols, rows: r.Rows})
}

// memRequest is a session to open over an in-memory connection: a web
// terminal's or a mosh session's.
type memRequest struct {
	via    string
	user   auth.User
	ip     string
	server string
	// hostID is the registered host the session is for, when it is for
	// one (WebRequest.HostID).
	hostID string
	// keyID and fp name the key that authenticated a mosh session's
	// bootstrap; slot is the session slot it handed over.
	keyID, fp  string
	slot       *SessionSlot
	term       string
	cols, rows int
	env        [][2]string
	command    string
	// job is set for a job's session (job.go): it has no terminal, and
	// stderr, when set, gets its stderr apart from its output.
	job    string
	stderr io.Writer
}

// openMem opens the session r over an in-memory connection into the
// gateway, as OpenWeb describes.
func (s *Server) openMem(ctx context.Context, r memRequest) (*WebSession, error) {
	srvSide, cliSide := memPipe()
	c, err := s.admitMem(ctx, srvSide, &r)
	if err != nil {
		_ = srvSide.Close()
		_ = cliSide.Close()
		if r.slot != nil {
			r.slot.Close()
		}
		return nil, err
	}
	// admitMem counted the goroutine in s.wg, under the lock that saw
	// the gateway open, so a shutdown's Wait waits for it.
	go func() {
		defer s.wg.Done()
		s.serveMem(ctx, c, r)
	}()

	// The handshake is the gateway's own, in memory; it ends when ctx
	// does.
	stop := context.AfterFunc(ctx, func() { _ = cliSide.Close() })
	defer stop()
	cc, chans, reqs, err := ssh.NewClientConn(cliSide, r.via, &ssh.ClientConfig{
		User:            r.server,
		HostKeyCallback: ssh.FixedHostKey(s.o.HostKey.PublicKey()),
		ClientVersion:   s.o.Version,
	})
	if err != nil {
		_ = cliSide.Close()
		return nil, fmt.Errorf("gateway: opening a %s session: %w", r.via, err)
	}
	client := ssh.NewClient(cc, chans, reqs)
	w, err := startMem(client, r)
	if err != nil {
		_ = client.Close()
		if r := c.refusal.Load(); r != nil {
			// The session itself was refused, as one over the user's limit.
			return nil, r
		}
		return nil, err
	}
	w.refusal = c.refusal.Load
	return w, nil
}

// admitMem counts an in-memory connection as its user's, and its
// goroutine in s.wg, or refuses it.
func (s *Server) admitMem(ctx context.Context, raw net.Conn, r *memRequest) (*conn, error) {
	c := &conn{srv: s, raw: raw, ip: r.ip, via: r.via, hostID: r.hostID, job: r.job, webCtx: ctx, slot: r.slot, closers: []func(){}}
	s.mu.Lock()
	switch {
	case s.closed:
		s.mu.Unlock()
		return nil, &Refusal{Code: CodeUnavailable, Message: "the gateway is stopping; try again in a moment"}
	case len(s.conns) >= s.lim.MaxConns:
		s.mu.Unlock()
		return nil, &Refusal{Code: CodeTooMany, Message: "the gateway has too many connections; try again in a moment"}
	}
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	s.mu.Unlock()
	if !s.authenticated(c, r.user.ID, r.keyID) {
		s.forget(c)
		s.wg.Done()
		s.audit(ctx, c, &r.user, auditRefuse, Target{}, CodeTooMany, map[string]any{"requested": requested(r.server),
			"key_fingerprint": r.fp})
		return nil, &Refusal{Code: CodeTooMany, Message: s.tooManyMessage()}
	}
	if r.via == viaJob {
		if err := s.jobUserValid(ctx, c, r); err != nil {
			s.forget(c)
			s.wg.Done()
			return nil, err
		}
	}
	if r.via == viaMosh {
		if err := s.moshKeyValid(ctx, c, r); err != nil {
			s.forget(c)
			s.wg.Done()
			return nil, err
		}
	}
	return c, nil
}

// serveMem serves an in-memory connection, as serveConn does an
// authenticated one's.
func (s *Server) serveMem(ctx context.Context, c *conn, r memRequest) {
	c.onClose(func() { s.forget(c) })
	// A slot no session took stops counting with the connection.
	c.onClose(func() {
		if slot := c.takeSlot(); slot != nil {
			slot.Close()
		}
	})
	defer c.close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.cancelOnClose(cancel)
	// The page going away, or the user's web session ending, closes the
	// connection; the client's own close came first when it left.
	stop := context.AfterFunc(ctx, func() { c.closeBy(byGateway) })
	defer stop()
	timer := s.clock.AfterFunc(s.lim.KexTimeout, c.close)
	cfg := &ssh.ServerConfig{NoClientAuth: true, ServerVersion: s.o.Version}
	cfg.AddHostKey(s.o.HostKey)
	sconn, chans, reqs, err := ssh.NewServerConn(userConn{c.raw, c}, cfg)
	timer.Stop()
	if err != nil {
		return
	}
	c.onClose(func() { _ = sconn.Close() })
	globals := newGlobals(reqs)
	go func() {
		_ = sconn.Wait()
		c.closeBy(byUser)
	}()
	ss := &session{srv: s, c: c, sconn: sconn, chans: chans, user: r.user, keyID: r.keyID, fp: r.fp, globals: globals}
	defer globals.serve(refuseGlobal)
	if ss.allowed(ctx) {
		ss.run(ctx)
	}
}

// startMem opens the session's terminal and its shell, or its command
// when it has one.
func startMem(client *ssh.Client, r memRequest) (*WebSession, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("gateway: opening a %s session: %w", r.via, err)
	}
	for _, kv := range r.env {
		// A server whose sshd doesn't accept the variable goes on
		// without it.
		_ = sess.Setenv(kv[0], kv[1])
	}
	stdin, _ := sess.StdinPipe()
	pr, pw := io.Pipe()
	out := &lockedWriter{w: pw}
	sess.Stdout, sess.Stderr = out, out
	if r.stderr != nil {
		sess.Stderr = r.stderr
	}
	if r.job == "" {
		term := r.term
		if term == "" {
			term = "xterm-256color"
		}
		// The gateway answers these itself while a connect flow runs, and
		// the server's answer reaches it after.
		_ = sess.RequestPty(term, max(r.rows, 1), max(r.cols, 1), ssh.TerminalModes{})
	}
	start := sess.Shell
	if r.command != "" {
		start = func() error { return sess.Start(r.command) }
	}
	if err := start(); err != nil {
		return nil, fmt.Errorf("gateway: opening a %s session: %w", r.via, err)
	}
	w := &WebSession{client: client, sess: sess, stdin: stdin, out: pr}
	go func() {
		err := sess.Wait()
		w.mu.Lock()
		var ee *ssh.ExitError
		switch {
		case err == nil:
			w.exited = true
		case errors.As(err, &ee) && ee.Signal() == "":
			w.status, w.exited = ee.ExitStatus(), true
		}
		w.mu.Unlock()
		_ = pw.Close()
	}()
	return w, nil
}

// lockedWriter is one writer for a session's stdout and stderr.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// Read reads the terminal's output; io.EOF once the session ended.
func (w *WebSession) Read(p []byte) (int, error) { return w.out.Read(p) }

// Write sends the user's input.
func (w *WebSession) Write(p []byte) (int, error) { return w.stdin.Write(p) }

// Resize tells the server the terminal's new size.
func (w *WebSession) Resize(cols, rows int) error {
	return w.sess.WindowChange(max(rows, 1), max(cols, 1))
}

// Exit is the session's exit status, once Read returned io.EOF; ok is
// false when it ended without one, such as by a signal or a closed
// connection.
func (w *WebSession) Exit() (status int, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status, w.exited
}

// Close ends the session as the user leaving it.
func (w *WebSession) Close() error {
	_ = w.out.Close()
	return w.client.Close()
}
