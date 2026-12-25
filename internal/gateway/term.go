package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// MaxLine is the most bytes a user types on one line of the menu.
const MaxLine = 64

// maxEscape is the most bytes of an escape sequence ReadLine skips; a
// longer one is taken as typed.
const maxEscape = 16

// Errors ReadLine returns.
var (
	// errQuit means the user pressed Ctrl-C, Ctrl-D on an empty line or
	// typed q.
	errQuit = errors.New("gateway: the user quit")
	// errIdle means the user typed nothing for the idle timeout.
	errIdle = errors.New("gateway: no answer in time")
	// errInputClosed means the client closed its input.
	errInputClosed = errors.New("gateway: the client closed its input")
)

// Term is the client's first session as the connect flow sees it: the
// menu, confirmations and the progress log are written to it, and on a
// PTY the user's answers are read from it.
type Term struct {
	// PTY is set when the client asked for a terminal: only then is
	// anything read from the user.
	PTY bool
	// Type is the terminal type the client named, such as xterm.
	Type string

	w     io.Writer
	in    *input
	clock clock.Clock
	idle  time.Duration
}

// newTerm returns a Term writing to w and, on a PTY, reading from in.
func newTerm(w io.Writer, in *input, pty bool, typ string, clk clock.Clock, idle time.Duration) *Term {
	return &Term{PTY: pty, Type: typ, w: w, in: in, clock: clk, idle: idle}
}

// Line writes one line.
func (t *Term) Line(format string, args ...any) {
	nl := "\n"
	if t.PTY {
		nl = "\r\n"
	}
	_, _ = io.WriteString(t.w, fmt.Sprintf(format, args...)+nl)
}

// write writes s as it is.
func (t *Term) write(s string) { _, _ = io.WriteString(t.w, s) }

// colors are the ANSI colors of states, by their group (§12).
var colors = map[string]string{"running": "32", "stopped": "90", "failed": "31"}

// State is a server state for the terminal: in its color on a terminal
// that shows colors, padded to width.
func (t *Term) State(state string, width int) string {
	pad := strings.Repeat(" ", max(width-len(state), 0))
	if !t.PTY || t.Type == "" || t.Type == "dumb" {
		return state + pad
	}
	c, ok := colors[state]
	if !ok {
		c = "33"
	}
	return "\x1b[" + c + "m" + state + "\x1b[0m" + pad
}

// keys is the channel the user's keystrokes arrive on while nothing
// reads a line, nil without a PTY so it never delivers.
func (t *Term) keys() <-chan chunk {
	if t.in == nil {
		return nil
	}
	return t.in.data
}

// unread takes what the user typed that ReadLine didn't read, nil
// without a PTY.
func (t *Term) unread() []byte {
	if t.in == nil {
		return nil
	}
	b := t.in.rest
	t.in.rest = nil
	return b
}

// ReadLine writes prompt and reads one line the user types, echoing it:
// printable ASCII up to MaxLine bytes, with backspace and Ctrl-U to
// erase; escape sequences such as arrow keys are ignored. Ctrl-C, or
// Ctrl-D on an empty line, answers errQuit, nothing typed that the line
// takes for the idle timeout errIdle, and the client closing its input
// errInputClosed.
func (t *Term) ReadLine(ctx context.Context, prompt string) (string, error) {
	if t.in == nil {
		return "", errInputClosed
	}
	t.write(prompt)
	timer := t.clock.NewTimer(t.idle)
	defer timer.Stop()
	var line []byte
	// esc is where an escape sequence is: 1 after ESC, 2 inside a CSI
	// or SS3 sequence until its final byte, and escLen how many of its
	// bytes were skipped.
	esc, escLen := 0, 0
	in := t.in
	for {
		if len(in.rest) == 0 {
			select {
			case c, ok := <-in.data:
				if !ok {
					return "", errInputClosed
				}
				in.rest, in.restSeq = c.b, c.seq
			case <-timer.C():
				t.write("\r\n")
				return "", errIdle
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		c := in.rest[0]
		in.rest = in.rest[1:]
		switch esc {
		case 1:
			esc = 0
			if c == '[' || c == 'O' {
				esc = 2
			}
			continue
		case 2:
			escLen++
			if c >= 0x40 && c <= 0x7e || escLen >= maxEscape {
				esc = 0
			}
			continue
		}
		switch {
		case c == 0x1b:
			esc, escLen = 1, 0
		case c == '\r' || c == '\n':
			// A terminal sends \r for Enter; a \n right after it is the
			// same Enter.
			if c == '\r' && len(in.rest) > 0 && in.rest[0] == '\n' {
				in.rest = in.rest[1:]
			}
			t.write("\r\n")
			return string(line), nil
		case c == 0x03, c == 0x04 && len(line) == 0:
			t.write("\r\n")
			return "", errQuit
		case c == 0x7f || c == 0x08:
			if len(line) > 0 {
				line = line[:len(line)-1]
				t.write("\b \b")
				timer.Reset(t.idle)
			}
		case c == 0x15:
			t.write(strings.Repeat("\b \b", len(line)))
			line = line[:0]
			timer.Reset(t.idle)
		case c >= 0x20 && c < 0x7f && len(line) < MaxLine:
			line = append(line, c)
			t.write(string(c))
			timer.Reset(t.idle)
		}
	}
}

// Confirm asks a yes or no question; Enter answers yes.
func (t *Term) Confirm(ctx context.Context, question string) (bool, error) {
	for range 3 {
		a, err := t.ReadLine(ctx, question+" [Y/n] ")
		if err != nil {
			return false, err
		}
		switch strings.ToLower(strings.TrimSpace(a)) {
		case "", "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		case "q":
			return false, errQuit
		}
		t.Line("Answer y or n.")
	}
	return false, errQuit
}

// Choose lists options, numbered from 1, and returns the index of the
// one the user picks; Enter picks the first.
func (t *Term) Choose(ctx context.Context, title string, options []string) (int, error) {
	t.Line("%s", title)
	for i, o := range options {
		t.Line("  %2d  %s", i+1, o)
	}
	for range 3 {
		a, err := t.ReadLine(ctx, "Choose [1]: ")
		if err != nil {
			return 0, err
		}
		a = strings.TrimSpace(a)
		if a == "" {
			return 0, nil
		}
		if strings.EqualFold(a, "q") {
			return 0, errQuit
		}
		if n, ok := number(a); ok && n >= 1 && n <= len(options) {
			return n - 1, nil
		}
		t.Line("Type a number from 1 to %d, or q to quit.", len(options))
	}
	return 0, errQuit
}

// number parses a small decimal number.
func number(s string) (int, bool) {
	if s == "" || len(s) > 4 {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// input reads what the user types on a PTY session, so the menu can read
// answers and what it didn't read still reaches the server once the
// session is proxied (Read).
type input struct {
	data chan chunk
	done chan struct{}
	stop sync.Once
	// rest is what was received and not read yet, and restSeq its
	// chunk's place; only the reader touches them.
	rest    []byte
	restSeq uint64

	// mu guards seq, how many chunks were read from the client.
	mu  sync.Mutex
	seq uint64
}

// chunk is input as it was read from the client: the bytes, and seq, its
// place among the chunks read, counted from 1 as it was read, so a
// reader can tell what was read before a moment it marked (mark) however
// late it gets to it.
type chunk struct {
	b   []byte
	seq uint64
}

// startInput reads r until it ends or stop is called.
func startInput(r io.Reader) *input {
	in := &input{data: make(chan chunk), done: make(chan struct{})}
	go func() {
		defer close(in.data)
		for {
			buf := make([]byte, 1024)
			n, err := r.Read(buf)
			if n > 0 {
				in.mu.Lock()
				in.seq++
				c := chunk{b: buf[:n], seq: in.seq}
				in.mu.Unlock()
				select {
				case in.data <- c:
				case <-in.done:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return in
}

// Read returns what the user typed that wasn't read yet, then what they
// type next, and io.EOF when the client's input ends.
func (in *input) Read(p []byte) (int, error) {
	n, _, err := in.read(p)
	return n, err
}

// read is Read, and also returns the place of the chunk the bytes came
// in.
func (in *input) read(p []byte) (int, uint64, error) {
	if len(in.rest) == 0 {
		c, ok := <-in.data
		if !ok {
			return 0, 0, io.EOF
		}
		in.rest, in.restSeq = c.b, c.seq
	}
	n := copy(p, in.rest)
	in.rest = in.rest[n:]
	return n, in.restSeq, nil
}

// mark returns the place of the last chunk read from the client so far:
// chunks at or before it were read before now, and those after it are
// read after.
func (in *input) mark() uint64 {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.seq
}

// close stops reading once the session ends.
func (in *input) close() { in.stop.Do(func() { close(in.done) }) }
