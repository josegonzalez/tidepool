package gateway

import (
	"bytes"
	"fmt"
	"net"
	"sync"
)

// sshd takes no new connection from an address for a while after logins
// from it failed (PerSourcePenalties, from OpenSSH 9.8 on), nor from
// anyone while too many are logging in (MaxStartups,
// PerSourceMaxStartups). It says so in a line of text, or nothing, and
// closes the connection before SSH starts. x/crypto/ssh skips the line,
// and returns only that the connection ended.

// defaultVersion is the gateway's SSH version string when none is set.
const defaultVersion = "SSH-2.0-Tidepool"

// maxGreeting is how much of what sshd sends first is kept, more than its
// lines for a connection it turns away.
const maxGreeting = 128

// greeting keeps the start of what the other side of a connection sends.
type greeting struct {
	net.Conn
	mu   sync.Mutex
	read []byte
}

func (g *greeting) Read(b []byte) (int, error) {
	n, err := g.Conn.Read(b)
	g.mu.Lock()
	g.read = append(g.read, b[:min(n, maxGreeting-len(g.read))]...)
	g.mu.Unlock()
	return n, err
}

// turnedAway reports whether an sshd whose handshake failed never began
// SSH, given that it closed the connection, and what it said, if anything.
// A connection that ended with its tunnel was closed by nobody.
func (g *greeting) turnedAway() (string, bool) {
	if t, ok := g.Conn.(interface{ TunnelEnded() bool }); ok && t.TunnelEnded() {
		return "", false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if bytes.HasPrefix(g.read, []byte("SSH-")) || bytes.Contains(g.read, []byte("\nSSH-")) || len(g.read) == maxGreeting {
		return "", false
	}
	return string(bytes.TrimSpace(g.read)), true
}

// began reports whether the other side began SSH.
func (g *greeting) began() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return bytes.HasPrefix(g.read, []byte("SSH-")) || bytes.Contains(g.read, []byte("\nSSH-"))
}

// turnedAwayRefusal refuses a connection the target's sshd didn't take.
func turnedAwayRefusal(t Target) *Refusal {
	msg := fmt.Sprintf("the %s's sshd takes no new connections from Tidepool right now, as after failed logins or while too many people log in; try again in a minute", t.kind())
	if t.registered() {
		msg += ". If it goes on, ask an admin to check PerSourcePenalties and MaxStartups in the host's sshd"
	}
	return &Refusal{Code: CodeTurnedAway, Message: withHint(t.SharedHint, msg)}
}
