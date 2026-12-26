package recording

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// Event codes of asciicast v2 (§7.15.2).
const (
	EventOutput = "o"
	EventInput  = "i"
	EventResize = "r"
	EventMarker = "m"
)

// Header is an asciicast v2 header.
type Header struct {
	Version   int    `json:"version"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	Timestamp int64  `json:"timestamp"`
	Command   string `json:"command,omitempty"`
	// CommandBytes is the command line's full length when Command holds
	// only its start.
	CommandBytes int64             `json:"command_bytes,omitempty"`
	Title        string            `json:"title,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
}

// bufferSize is how much of a recording waits in memory before it is
// written to its file; FlushInterval bounds how long it waits.
const bufferSize = 64 << 10

// FlushInterval is the longest a recorded event waits in memory before it
// reaches the file, so a crash loses at most this much.
const FlushInterval = time.Second

// ErrClosed means a Cast was written to after Close.
var ErrClosed = errors.New("recording: the recording is closed")

// Cast writes one asciicast v2 file as a session runs: each event is
// encoded and buffered as it comes, the buffer reaches the file when it
// fills or FlushInterval after its first event, and Close flushes,
// fsyncs and closes the file. Its memory is bounded by the buffer and
// one event. Its methods are safe to call from several goroutines; the
// first write error is kept and returned by every later call, so a
// recording never has a hole in the middle.
type Cast struct {
	clk   clock.Clock
	start time.Time

	mu sync.Mutex
	f  File
	w  *bufio.Writer
	// sum hashes the whole lines that reached the file, whole is their
	// size, and tail is a line that reached it only in part so far; size
	// counts every byte written.
	sum     hash.Hash
	whole   int64
	tail    []byte
	size    int64
	err     error
	closed  bool
	flush   clock.Timer
	pending map[string][]byte // a split UTF-8 sequence per event code
}

// File is what a Cast writes to: an *os.File, or a fake in tests.
// Truncate cuts a file whose write failed back to its last whole line.
type File interface {
	io.Writer
	Sync() error
	Truncate(size int64) error
	Close() error
}

// NewCast starts a recording in f with header h, timing its events from
// now on clk. It writes the header at once.
func NewCast(f File, h Header, clk clock.Clock) (*Cast, error) {
	return newCastAt(f, h, clk, clk.Now())
}

// newCastAt is NewCast timing its events from start, which may be
// earlier than now, for a recording that begins with events seen before
// it was made (eventAt).
func newCastAt(f File, h Header, clk clock.Clock, start time.Time) (*Cast, error) {
	c := &Cast{clk: clk, start: start, f: f, sum: sha256.New(), pending: map[string][]byte{}}
	c.w = bufio.NewWriterSize(writerFunc(c.write), bufferSize)
	h.Version = 2
	if h.Timestamp == 0 {
		h.Timestamp = c.start.Unix()
	}
	line, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// The header reaches the file at once, so a recording that has
	// started is a valid, empty cast.
	if _, err := c.w.Write(append(line, '\n')); err != nil {
		return nil, err
	}
	if err := c.w.Flush(); err != nil {
		c.err = err
		return nil, err
	}
	return c, nil
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// write sends p to the file, counting what was written and hashing the
// lines it finished.
func (c *Cast) write(p []byte) (int, error) {
	n, err := c.f.Write(p)
	c.size += int64(n)
	data := p[:n]
	if i := bytes.LastIndexByte(data, '\n'); i >= 0 {
		c.sum.Write(c.tail)
		c.sum.Write(data[:i+1])
		c.whole += int64(len(c.tail) + i + 1)
		c.tail = append(c.tail[:0], data[i+1:]...)
	} else {
		c.tail = append(c.tail, data...)
	}
	return n, err
}

// line buffers one line. c.mu is held.
func (c *Cast) line(b []byte) error {
	if _, err := c.w.Write(b); err != nil {
		c.err = err
		return err
	}
	if err := c.w.WriteByte('\n'); err != nil {
		c.err = err
		return err
	}
	if c.flush == nil && c.w.Buffered() > 0 {
		c.flush = c.clk.AfterFunc(FlushInterval, c.flushNow)
	}
	return nil
}

// flushNow writes the buffer to the file, after FlushInterval.
func (c *Cast) flushNow() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.flush = nil
	if c.closed || c.err != nil {
		return
	}
	if err := c.w.Flush(); err != nil {
		c.err = err
	}
}

// Elapsed is the time since the recording started.
func (c *Cast) Elapsed() time.Duration { return c.clk.Since(c.start) }

// Event records an event of code with data, timed now. Output and input
// may split a UTF-8 sequence between two calls: the incomplete end is
// held until the next event of its code, and invalid bytes become U+FFFD.
func (c *Cast) Event(code string, data []byte) error {
	return c.eventAt(c.clk.Now(), code, data)
}

// eventAt is Event timed at, for events seen before the recording was
// made (newCastAt); events must come in order.
func (c *Cast) eventAt(at time.Time, code string, data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	if c.err != nil {
		return c.err
	}
	if held := c.pending[code]; len(held) > 0 {
		data = append(held, data...)
		delete(c.pending, code)
	}
	if code == EventOutput || code == EventInput {
		if cut := incompleteTail(data); cut > 0 {
			c.pending[code] = append([]byte(nil), data[len(data)-cut:]...)
			data = data[:len(data)-cut]
		}
	}
	if len(data) == 0 {
		return nil
	}
	return c.eventAtLocked(at, code, string(data))
}

// eventAtLocked writes one event timed at. c.mu is held.
func (c *Cast) eventAtLocked(at time.Time, code, data string) error {
	t := at.Sub(c.start).Seconds()
	// json.Marshal replaces invalid UTF-8 with U+FFFD.
	d, err := json.Marshal(data)
	if err != nil {
		return err
	}
	b := make([]byte, 0, len(d)+32)
	b = append(b, '[')
	b = strconv.AppendFloat(b, max(t, 0), 'f', 6, 64)
	b = append(b, `, "`...)
	b = append(b, code...)
	b = append(b, `", `...)
	b = append(b, d...)
	b = append(b, ']')
	return c.line(b)
}

// Resize records a terminal size change.
func (c *Cast) Resize(width, height int) error {
	return c.Event(EventResize, fmt.Appendf(nil, "%dx%d", width, height))
}

// Marker records one of Tidepool's own events (§7.15.2), such as how
// the session ended, which the player shows on its timeline.
func (c *Cast) Marker(label string) error { return c.Event(EventMarker, []byte(label)) }

// Result is a closed recording's size and SHA-256.
type Result struct {
	Size   int64
	SHA256 string
}

// Close writes what is held, fsyncs and closes the file, and reports its
// size and SHA-256. After a write failed, it cuts what reached the file
// to its last whole line, so the recording still plays, then fsyncs and
// closes it. It returns the first error; later calls return ErrClosed.
func (c *Cast) Close() (Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return Result{}, ErrClosed
	}
	c.closed = true
	if c.flush != nil {
		c.flush.Stop()
		c.flush = nil
	}
	err := c.err
	if err == nil {
		// A sequence still split at the end is written as it is, which
		// shows as U+FFFD.
		for _, code := range []string{EventOutput, EventInput} {
			if held := c.pending[code]; len(held) > 0 && err == nil {
				err = c.eventAtLocked(c.clk.Now(), code, string(held))
			}
		}
		if err == nil {
			err = c.w.Flush()
		}
	}
	// What reached the file is kept and fsynced, also after a write
	// failed, without a line written in part.
	if c.whole != c.size {
		if terr := c.f.Truncate(c.whole); err == nil {
			err = terr
		}
	}
	if serr := c.f.Sync(); err == nil {
		err = serr
	}
	if cerr := c.f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		c.err = err
	}
	return Result{Size: c.whole, SHA256: hex.EncodeToString(c.sum.Sum(nil))}, err
}

// incompleteTail is how many bytes at the end of b start a UTF-8
// sequence that b doesn't finish, at most 3.
func incompleteTail(b []byte) int {
	for i := 1; i <= utf8.UTFMax-1 && i <= len(b); i++ {
		c := b[len(b)-i]
		if c < 0x80 {
			return 0
		}
		if c >= 0xC0 {
			// A leading byte: incomplete when it needs more bytes than
			// follow it.
			need := 2
			switch {
			case c >= 0xF0:
				need = 4
			case c >= 0xE0:
				need = 3
			}
			if need > i {
				return i
			}
			return 0
		}
	}
	return 0
}

// openFile makes a recording's file, which must not exist, with mode
// 0600.
func openFile(path string) (*os.File, error) {
	return os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}
