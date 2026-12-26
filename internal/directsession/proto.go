// Package directsession records direct SSH and mosh sessions on a
// server (PRD §7.12, §7.13.4). sshd runs `tidepool session-record` for
// every login with one of the keys the agent writes (Wrap), as the
// user: it runs the user's shell or command and passes everything the
// session sends and receives to the agent over a Unix socket only root
// serves (Server), before it reaches the user. The agent watches each
// session as the gateway does, with a tap of internal/recording, and
// keeps it in its spool for the control server. A session whose
// recording can't be kept is refused, or ended, with `tidepool:
// <reason>` on its stderr: no direct session runs unrecorded.
package directsession

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// SocketPath is where the agent serves the wrappers.
const SocketPath = "/run/tidepool-agent/sessions.sock"

// Frame types. The wrapper sends Hello first and then the session's
// data and events; the agent answers Hello with Accept or Refuse, may
// send Ack as it saves what it got, and may send End later to end a
// session whose recording failed. A wrapper whose agent went away sends
// Resume in place of Hello to a restarted agent, which answers Accept
// with how much it holds.
const (
	FrameHello byte = 'H'
	// FrameAgent, in place of a Hello, asks for a socket in the owner's
	// devcontainer for the session's SSH agent (AgentRequest). An Accept
	// answers it with an AgentAccepted, and the socket's listener. The
	// socket is there until the connection is closed.
	FrameAgent  byte = 'G'
	FrameResume byte = 'U'
	FrameInput  byte = 'i'
	FrameOutput byte = 'o'
	FrameStderr byte = 'e'
	FrameResize byte = 'r'
	FrameExit   byte = 'x'
	FrameClose  byte = 'c'

	FrameAccept byte = 'A'
	FrameRefuse byte = 'R'
	FrameEnd    byte = 'E'
	FrameAck    byte = 'K'
	// FrameNotice carries a Message the wrapper writes, as `tidepool:
	// <message>`, to the session's stderr, which is its terminal when it
	// has one. A wrapper of a version without notices ignores it.
	FrameNotice byte = 'N'
)

// MaxFrame is the most a frame but a Hello carries.
const MaxFrame = 64 << 10

// MaxCommand is the longest command line a direct session runs: what Linux
// takes as one argument or variable, so sshd passes on no longer one.
const MaxCommand = 128 << 10

// maxHello is the most a Hello carries: a command of MaxCommand bytes that
// JSON escapes to six bytes each, and the rest.
const maxHello = 6*MaxCommand + MaxFrame

// maxPayload is the most a frame of the type carries when it's written.
func maxPayload(typ byte) int {
	if typ == FrameHello {
		return maxHello
	}
	return MaxFrame
}

// ErrFrame means a frame broke the protocol.
var ErrFrame = errors.New("directsession: a frame breaks the protocol")

// Requests a Hello names, as SSH's session requests.
const (
	RequestShell     = "shell"
	RequestExec      = "exec"
	RequestSubsystem = "subsystem"
)

// Hello starts a session: what sshd was asked for.
type Hello struct {
	// Request is shell, exec or subsystem, and Command the command line
	// or the subsystem's name.
	Request string `json:"request"`
	Command string `json:"command,omitempty"`
	// PTY is set for a session with a terminal, of Term, Cols and Rows.
	PTY  bool   `json:"pty,omitempty"`
	Term string `json:"term,omitempty"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
	// Mosh is set for a mosh session's shell or command.
	Mosh bool `json:"mosh,omitempty"`
	// ClientAddr is the client's address, from SSH_CONNECTION.
	ClientAddr string `json:"client_addr,omitempty"`
	// Key is the SHA256 fingerprint of the key the session logged in
	// with, from the file sshd names in SSH_USER_AUTH (ExposeAuthInfo).
	Key string `json:"key,omitempty"`
	// Lease is the lease of a direct login to a registered host (§7.35.4),
	// which its forced command names.
	Lease string `json:"lease,omitempty"`
}

// Accepted is an Accept frame's payload. A session the agent can resume
// after it restarts has an ID and a Token, which the wrapper presents in
// a Resume frame; Frames is how many of the session's frames the agent
// holds, in an Accept that answers a Resume.
type Accepted struct {
	ID     string `json:"id,omitempty"`
	Token  string `json:"token,omitempty"`
	Frames uint64 `json:"frames,omitempty"`
}

// Resume asks a restarted agent to go on recording a session.
type Resume struct {
	ID    string `json:"id"`
	Token string `json:"token"`
}

// AgentRequest asks for an agent socket in the container with the id, for
// the user with the uid and gid there.
type AgentRequest struct {
	Container string `json:"container"`
	UID       int    `json:"uid"`
	GID       int    `json:"gid"`
}

// AgentAccepted is the socket the agent made: its path in the container,
// and a process of the container with the container's control groups, by
// which its processes are told from others (devcontainer.InCgroups).
type AgentAccepted struct {
	Path    string   `json:"path,omitempty"`
	PID     int      `json:"pid,omitempty"`
	Cgroups []string `json:"cgroups,omitempty"`
}

// Ack says the agent saved the session's first Frames frames: every frame
// the wrapper sends after its Hello counts, from 1.
type Ack struct {
	Frames uint64 `json:"frames"`
}

// Size is a Resize frame's terminal size.
type Size struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

// Exit is how the session's process ended: its exit status, or the
// signal that killed it.
type Exit struct {
	Status *int   `json:"status,omitempty"`
	Signal string `json:"signal,omitempty"`
}

// Close ends a session, with why: the gateway's end reasons.
type Close struct {
	Reason string `json:"reason"`
}

// Message is a Refuse, End or Notice frame's message for the user.
type Message struct {
	Message string `json:"message"`
}

// WriteFrame writes one frame.
func WriteFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > maxPayload(typ) {
		return fmt.Errorf("%w: %d bytes", ErrFrame, len(payload))
	}
	b := make([]byte, 5+len(payload))
	b[0] = typ
	binary.BigEndian.PutUint32(b[1:5], uint32(len(payload))) //nolint:gosec // at most maxPayload, checked above
	copy(b[5:], payload)
	_, err := w.Write(b)
	return err
}

// WriteJSON writes a frame whose payload is v as JSON.
func WriteJSON(w io.Writer, typ byte, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteFrame(w, typ, b)
}

// ReadFrame reads one frame, of at most MaxFrame bytes: only a
// connection's first may be longer (Server.hello).
func ReadFrame(r io.Reader) (byte, []byte, error) {
	typ, n, err := readHeader(r, MaxFrame)
	if err != nil {
		return 0, nil, err
	}
	b, err := readPayload(r, n)
	if err != nil {
		return 0, nil, err
	}
	return typ, b, nil
}

// readHeader reads a frame's type and how much it carries: at most hello
// bytes for a Hello, and MaxFrame for any other.
func readHeader(r io.Reader, hello int) (typ byte, n int, err error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, 0, err
	}
	size := binary.BigEndian.Uint32(h[1:])
	most := MaxFrame
	if h[0] == FrameHello {
		most = hello
	}
	if int64(size) > int64(most) {
		return 0, 0, fmt.Errorf("%w: %d bytes", ErrFrame, size)
	}
	return h[0], int(size), nil
}

// readPayload reads the n bytes a frame carries.
func readPayload(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return b, nil
}
