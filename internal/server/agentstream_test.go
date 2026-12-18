package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

// deadlineConn records the last read deadline set on it.
type deadlineConn struct {
	net.Conn
	mu   *sync.Mutex
	last *time.Time
}

func (c deadlineConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	*c.last = t
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

// deadlineListener hands out deadlineConns that share one record.
type deadlineListener struct {
	net.Listener
	mu   sync.Mutex
	last time.Time
}

func (l *deadlineListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return deadlineConn{Conn: c, mu: &l.mu, last: &l.last}, nil
}

func (l *deadlineListener) lastDeadline() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.last
}

// TestServeAgentStream hijacks a connection on a stream route of the
// agent listener: the route has no request timeout, and its connection
// keeps no read deadline once ClearReadDeadline has lifted it.
func TestServeAgentStream(t *testing.T) {
	t.Parallel()
	hasDeadline := make(chan bool, 1)
	h := newHarness(t, func(o *Options) {
		o.RequestTimeout = time.Hour
		o.MountAgentStreams = func(r chi.Router) {
			r.Get("/agent/tunnel", func(w http.ResponseWriter, r *http.Request) {
				_, ok := r.Context().Deadline()
				hasDeadline <- ok
				if err := ClearReadDeadline(w); err != nil {
					t.Error(err)
				}
				c, rw, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer func() { _ = c.Close() }()
				_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
				_ = rw.Flush()
				// Echo one line.
				line, _ := rw.ReadString('\n')
				_, _ = rw.WriteString(line)
				_ = rw.Flush()
			})
		}
	})
	cert, pool := selfSigned(t)
	dl := &deadlineListener{Listener: listen(t)}
	ls := Listeners{HTTP: listen(t), Agent: dl, AgentTLS: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.srv.Serve(ctx, ls, time.Second) }()

	c, err := tls.Dial("tcp", ls.Agent.Addr().String(), &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	// A body the handler leaves unread keeps net/http from lifting the
	// deadline itself when it hijacks, so only ClearReadDeadline can.
	_, _ = io.WriteString(c, "GET /agent/tunnel HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: test\r\nContent-Length: 1\r\n\r\n>")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if <-hasDeadline {
		t.Error("a stream route has the request timeout")
	}
	if d := dl.lastDeadline(); !d.IsZero() {
		t.Errorf("the hijacked connection keeps a read deadline, %v", d)
	}
	_, _ = io.WriteString(c, "ping\n")
	if line, _ := br.ReadString('\n'); line != ">ping\n" {
		t.Errorf("echo = %q", line)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve = %v", err)
	}
}

func TestClearReadDeadlineWithoutConn(t *testing.T) {
	t.Parallel()
	if err := ClearReadDeadline(&closeOnError{ResponseWriter: nopWriter{}}); err == nil {
		t.Error("ClearReadDeadline on a writer without a connection succeeded")
	}
}

type nopWriter struct{}

func (nopWriter) Header() http.Header         { return http.Header{} }
func (nopWriter) Write(b []byte) (int, error) { return len(b), nil }
func (nopWriter) WriteHeader(int)             {}
