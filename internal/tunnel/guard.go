package tunnel

import (
	"encoding/binary"
	"errors"
	"net"
	"time"
)

// yamux's frame header (spec.md in github.com/hashicorp/yamux): version,
// type, flags, stream ID and length, 12 bytes. A data frame's length is
// its body's; the other types have no body.
const (
	frameHeaderSize = 12
	frameVersion    = 0
	frameData       = 0
	framePing       = 2
	frameGoAway     = 3
	flagSYN         = 1
)

// The agent's pings: yamux answers each ping it receives in a goroutine
// of its own, which waits up to writeTimeout to send the answer, so an
// agent that sends pings without reading the answers would start them
// without bound. The agent pings once per keepAlive; pingBurst of them
// may come at once, and one more each pingEvery.
const (
	pingBurst = 4
	pingEvery = keepAlive / 4
)

// errFrame means the agent sent yamux frames it may not: a version or
// type yamux doesn't know, or more pings than it may.
var (
	errFrameVersion = errors.New("tunnel: a yamux frame of an unknown version")
	errFrameType    = errors.New("tunnel: a yamux frame of an unknown type")
	errPingFlood    = errors.New("tunnel: the agent pinged more often than it may")
)

// frameGuard is the control server's side of a tunnel's connection, as
// yamux reads it: it follows the frames as they pass and fails the read,
// which ends the session, when the agent breaks the rules above. The
// frames yamux handles in its own read loop, such as window updates and
// go-aways, are bounded by that loop and need no guard.
type frameGuard struct {
	net.Conn
	now func() time.Time

	hdr  [frameHeaderSize]byte
	have int    // bytes of hdr read
	skip uint32 // bytes of a data frame's body still to pass

	tokens float64
	last   time.Time

	// err is the first rule the agent broke; yamux reads only from its
	// one read loop, so it needs no lock.
	err error
}

func newFrameGuard(c net.Conn, now func() time.Time) *frameGuard {
	return &frameGuard{Conn: c, now: now, tokens: pingBurst, last: now()}
}

// Read fails from the first rule broken on, and closes the connection:
// yamux swallows a read error while it discards the body of a frame for
// a stream it doesn't hold, so one failed read alone may not end the
// session.
func (g *frameGuard) Read(p []byte) (int, error) {
	if g.err != nil {
		return 0, g.err
	}
	n, err := g.Conn.Read(p)
	if ferr := g.follow(p[:n]); ferr != nil {
		g.err = ferr
		// The close waits for the WebSocket's closing handshake; the
		// sticky error ends yamux's reads meanwhile.
		go func() { _ = g.Close() }()
		return 0, ferr
	}
	return n, err
}

// follow checks the frames in b, the next bytes of the connection.
func (g *frameGuard) follow(b []byte) error {
	for len(b) > 0 {
		if g.skip > 0 {
			n := min(uint32(len(b)), g.skip) // #nosec G115 -- len(b) is a read's size.
			g.skip -= n
			b = b[n:]
			continue
		}
		n := copy(g.hdr[g.have:], b)
		g.have += n
		b = b[n:]
		if g.have < frameHeaderSize {
			return nil
		}
		g.have = 0
		if err := g.frame(); err != nil {
			return err
		}
	}
	return nil
}

// frame checks the header in g.hdr.
func (g *frameGuard) frame() error {
	if g.hdr[0] != frameVersion {
		return errFrameVersion
	}
	flags := binary.BigEndian.Uint16(g.hdr[2:4])
	length := binary.BigEndian.Uint32(g.hdr[8:12])
	switch t := g.hdr[1]; {
	case t > frameGoAway:
		return errFrameType
	case t == frameData:
		g.skip = length
	case t == framePing && flags&flagSYN != 0:
		return g.ping()
	}
	return nil
}

// ping takes a token for a ping the agent sent.
func (g *frameGuard) ping() error {
	now := g.now()
	g.tokens = min(pingBurst, g.tokens+float64(now.Sub(g.last))/float64(pingEvery))
	g.last = now
	if g.tokens < 1 {
		return errPingFlood
	}
	g.tokens--
	return nil
}
