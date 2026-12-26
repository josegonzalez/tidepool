package server

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"syscall"
)

// connKey is the context key of a request's connection.
type connKey struct{}

// ConnContext is the http.Server.ConnContext of the main listener: it keeps
// the connection for ClientLeft.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, c)
}

// ClientLeft reports whether the connection the request came on has ended,
// as its client left, by what the system knows of it. net/http ends a
// request's context then only while something reads the connection, which
// nothing does while the request's body waits for its handler to take it. A
// client that only finished sending hasn't left, and neither has one that
// can't be reached for a while. It is false for a connection it knows
// nothing of.
func ClientLeft(r *http.Request) bool {
	c, _ := r.Context().Value(connKey{}).(net.Conn)
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return false
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return false
	}
	ended := false
	// It fails on a connection this side closed, which ends its request.
	_ = rc.Control(func(fd uintptr) { ended = socketEnded(fd) })
	return ended
}
