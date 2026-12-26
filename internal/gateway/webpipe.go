package gateway

import (
	"io"
	"net"
	"sync"
	"time"
)

// memPipe returns the two ends of an in-memory connection whose writes
// are buffered, unlike net.Pipe's: both sides of an SSH handshake write
// their version before reading the other's, which net.Pipe deadlocks.
// Each direction holds at most memPipeMax bytes; a write past that waits
// for the reader.
func memPipe() (net.Conn, net.Conn) {
	ab, ba := newMemBuf(), newMemBuf()
	return &memConn{r: ba, w: ab}, &memConn{r: ab, w: ba}
}

// memPipeMax bounds the bytes buffered in one direction.
const memPipeMax = 256 << 10

// memBuf is one direction of a memPipe.
type memBuf struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
}

func newMemBuf() *memBuf {
	b := &memBuf{}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *memBuf) read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for len(b.buf) == 0 && !b.closed {
		b.cond.Wait()
	}
	if len(b.buf) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.buf)
	b.buf = b.buf[n:]
	b.cond.Broadcast()
	return n, nil
}

func (b *memBuf) write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for len(p) > 0 {
		for len(b.buf) >= memPipeMax && !b.closed {
			b.cond.Wait()
		}
		if b.closed {
			return n, net.ErrClosed
		}
		k := min(len(p), memPipeMax-len(b.buf))
		b.buf = append(b.buf, p[:k]...)
		p, n = p[k:], n+k
		b.cond.Broadcast()
	}
	return n, nil
}

func (b *memBuf) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	b.cond.Broadcast()
}

// memConn is one end of a memPipe. Closing either end ends both
// directions, as closing a socket does.
type memConn struct {
	r, w *memBuf
}

func (c *memConn) Read(p []byte) (int, error)  { return c.r.read(p) }
func (c *memConn) Write(p []byte) (int, error) { return c.w.write(p) }

func (c *memConn) Close() error {
	c.r.close()
	c.w.close()
	return nil
}

// CloseWrite ends what this end sends, once the other read what is
// buffered, and leaves it reading.
func (c *memConn) CloseWrite() error {
	c.w.close()
	return nil
}

// memAddr is a memPipe end's address.
type memAddr struct{}

func (memAddr) Network() string { return "memory" }
func (memAddr) String() string  { return "web" }

func (c *memConn) LocalAddr() net.Addr  { return memAddr{} }
func (c *memConn) RemoteAddr() net.Addr { return memAddr{} }

// Deadlines aren't kept: the gateway closes the connection instead.
func (c *memConn) SetDeadline(time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }
