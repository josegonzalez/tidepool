package server

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestClientLeft: a request's client is gone once its connection was reset,
// and not once it only finished sending.
func TestClientLeft(t *testing.T) {
	t.Parallel()
	for name, secure := range map[string]bool{"plain": false, "TLS": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := make(chan *http.Request)
			over := make(chan struct{})
			// The body is never read, so nothing reads the connection.
			ts := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got <- r
				<-over
			}))
			ts.Config.ConnContext = ConnContext
			if secure {
				ts.StartTLS()
			} else {
				ts.Start()
			}
			defer ts.Close()
			defer close(over)
			tc, err := net.Dial("tcp", ts.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			conn := tc
			if secure {
				conn = tls.Client(tc, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}) // #nosec G402 -- the test's own server.
			}
			if _, err := conn.Write([]byte("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\nabc")); err != nil {
				t.Fatal(err)
			}
			r := <-got
			if ClientLeft(r) {
				t.Error("a client that is there left")
			}
			_ = tc.(*net.TCPConn).CloseWrite()
			if ClientLeft(r) {
				t.Error("a client that finished sending left")
			}
			_ = tc.(*net.TCPConn).SetLinger(0)
			_ = tc.Close()
			for deadline := time.Now().Add(10 * time.Second); !ClientLeft(r); time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("a client that is gone is still there")
				}
			}
			if r.Context().Err() != nil {
				t.Error("the request's context ended by itself")
			}
		})
	}
	// Connections it knows nothing of.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if ClientLeft(r) {
		t.Error("a request without a connection has none that left")
	}
	a, b := net.Pipe()
	_ = b.Close()
	if ClientLeft(r.WithContext(ConnContext(context.Background(), a))) {
		t.Error("a pipe left")
	}
	if ClientLeft(r.WithContext(ConnContext(context.Background(), &net.TCPConn{}))) {
		t.Error("a connection without a socket left")
	}
}
