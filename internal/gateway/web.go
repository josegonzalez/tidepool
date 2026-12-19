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
}

// WebSession is an open web terminal session. Read returns the
// terminal's output, its stdout and stderr in order, until the session
// ends; Write sends the user's input.
type WebSession struct {
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	out    *io.PipeReader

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
	srvSide, cliSide := memPipe()
	c, err := s.admitWeb(ctx, srvSide, r)
	if err != nil {
		_ = srvSide.Close()
		_ = cliSide.Close()
		return nil, err
	}
	// admitWeb counted the goroutine in s.wg, under the lock that saw
	// the gateway open, so a shutdown's Wait waits for it.
	go func() {
		defer s.wg.Done()
		s.serveWeb(ctx, c, r.User)
	}()

	// The handshake is the gateway's own, in memory; it ends when ctx
	// does.
	stop := context.AfterFunc(ctx, func() { _ = cliSide.Close() })
	defer stop()
	cc, chans, reqs, err := ssh.NewClientConn(cliSide, "web", &ssh.ClientConfig{
		User:            r.Server,
		HostKeyCallback: ssh.FixedHostKey(s.o.HostKey.PublicKey()),
		ClientVersion:   s.o.Version,
	})
	if err != nil {
		_ = cliSide.Close()
		return nil, fmt.Errorf("gateway: opening a web terminal: %w", err)
	}
	client := ssh.NewClient(cc, chans, reqs)
	w, err := startWeb(client, r)
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	return w, nil
}

// admitWeb counts a web terminal's connection as its user's, and its
// goroutine in s.wg, or refuses it.
func (s *Server) admitWeb(ctx context.Context, raw net.Conn, r WebRequest) (*conn, error) {
	c := &conn{srv: s, raw: raw, ip: r.ClientIP, web: true, webCtx: ctx, closers: []func(){}}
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
	if !s.authenticated(c, r.User.ID, "") {
		s.forget(c)
		s.wg.Done()
		s.audit(ctx, c, &r.User, auditRefuse, Target{}, CodeTooMany, map[string]any{"requested": requested(r.Server)})
		return nil, &Refusal{Code: CodeTooMany, Message: s.tooManyMessage()}
	}
	return c, nil
}

// serveWeb serves a web terminal's connection, as serveConn does an
// authenticated one's.
func (s *Server) serveWeb(ctx context.Context, c *conn, u auth.User) {
	c.onClose(func() { s.forget(c) })
	defer c.close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.onClose(cancel)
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
	ss := &session{srv: s, c: c, sconn: sconn, chans: chans, user: u, globals: globals}
	defer globals.serve(refuseGlobal)
	if ss.allowed(ctx) {
		ss.run(ctx)
	}
}

// startWeb opens the session's terminal and shell.
func startWeb(client *ssh.Client, r WebRequest) (*WebSession, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("gateway: opening a web terminal: %w", err)
	}
	stdin, _ := sess.StdinPipe()
	pr, pw := io.Pipe()
	out := &lockedWriter{w: pw}
	sess.Stdout, sess.Stderr = out, out
	term := r.Term
	if term == "" {
		term = "xterm-256color"
	}
	// The gateway answers these itself while a connect flow runs, and
	// the server's answer reaches it after.
	_ = sess.RequestPty(term, max(r.Rows, 1), max(r.Cols, 1), ssh.TerminalModes{})
	if err := sess.Shell(); err != nil {
		return nil, fmt.Errorf("gateway: opening a web terminal: %w", err)
	}
	w := &WebSession{client: client, sess: sess, stdin: stdin, out: pr}
	go func() {
		err := sess.Wait()
		w.mu.Lock()
		var ee *ssh.ExitError
		switch {
		case err == nil:
			w.exited = true
		case errors.As(err, &ee):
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
