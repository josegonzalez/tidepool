package search

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Caps on what one recording indexes (PRD §7.30.1): the first MaxOutput
// bytes of its output text and the first MaxCommands bytes of its
// command lines. A recording with more is marked truncated.
const (
	MaxOutput   = 1 << 20
	MaxCommands = 64 << 10
)

// Chunk sizes: a chunk is cut at a line end before it would pass its
// size, and a longer line is split, so two output chunks fit a 4 KiB
// database page, a snippet reads little, and a hit's time is close to
// its text.
const (
	outputChunk  = 1900
	commandChunk = 512
	// maxChunks is how many chunks of a recording a rowid range holds.
	maxChunks = 1 << 16
)

// maxEventLine is the longest event line read; a longer one, which the
// recorder never writes but an agent could send, is skipped.
const maxEventLine = 1 << 20

// maxLine is the longest line kept; the rest of a longer line is
// dropped, as a line that long is data, not something to search for.
const maxLine = 4 << 10

// Chunk is a piece of a recording's text.
type Chunk struct {
	// At is the time of the chunk's first event, in seconds from the
	// recording's start.
	At   float64
	Text string
}

// Text is what a recording indexes.
type Text struct {
	Output   []Chunk
	Commands []Chunk
	// OutputBytes and CommandsBytes are the indexed text's sizes.
	OutputBytes, CommandsBytes int
	// Truncated is set when the recording had more text than the caps.
	Truncated bool
}

// Extract reads an asciicast v2 recording and returns its text: output
// with terminal escapes removed, and, when input is set, the command
// lines typed, rebuilt from the keystrokes. command, an exec session's
// command line, is the first command line when set, with its escapes
// and control characters dropped as output's are. Lines that don't
// parse as events are skipped, so a damaged recording indexes what it
// can, and reading stops once the caps are full.
func Extract(r io.Reader, input bool, command string) (Text, error) {
	out := newChunker(outputChunk, MaxOutput)
	cmds := newChunker(commandChunk, MaxCommands)
	cmds.line(0, commandLine(command))
	term := &screen{out: out}
	keys := &keyboard{out: cmds}
	br := bufio.NewReaderSize(r, 64<<10)
	header := true
	for {
		line, err := readLine(br)
		if len(line) > 0 && !header {
			event(line, term, keys, input)
		}
		if len(line) > 0 {
			header = false
		}
		if errors.Is(err, io.EOF) || (out.full && (cmds.full || !input)) {
			break
		}
		if err != nil {
			return Text{}, err
		}
	}
	term.flush()
	keys.flush()
	return Text{Output: out.done(), Commands: cmds.done(), OutputBytes: out.total, CommandsBytes: cmds.total,
		Truncated: out.full || cmds.full}, nil
}

// readLine reads one line, without its line end. A line past
// maxEventLine comes back empty, the rest of it read and dropped.
func readLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	long := false
	for {
		part, err := br.ReadSlice('\n')
		if !long {
			if len(buf)+len(part) > maxEventLine {
				long, buf = true, nil
			} else {
				buf = append(buf, part...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return []byte(strings.TrimRight(string(buf), "\r\n")), err
	}
}

// event feeds one event line to the screen or the keyboard.
func event(line []byte, term *screen, keys *keyboard, input bool) {
	var ev []json.RawMessage
	if json.Unmarshal(line, &ev) != nil || len(ev) != 3 {
		return
	}
	var at float64
	var code, data string
	if json.Unmarshal(ev[0], &at) != nil || json.Unmarshal(ev[1], &code) != nil || json.Unmarshal(ev[2], &data) != nil {
		return
	}
	switch {
	case code == "o":
		term.write(at, data)
	case code == "i" && input:
		keys.write(at, data)
	}
}

// chunker gathers lines into chunks, collapsing a run of the same line
// to one, up to a total.
type chunker struct {
	size, max int
	chunks    []Chunk
	cur       strings.Builder
	at        float64
	last      string
	total     int
	full      bool
}

func newChunker(size, limit int) *chunker { return &chunker{size: size, max: limit} }

// line adds a line that started at at, split in pieces that each fit
// a chunk when it is longer than one.
func (c *chunker) line(at float64, s string) {
	if s == "" || s == c.last || c.full {
		return
	}
	c.last = s
	for len(s) >= c.size && !c.full {
		i := splitAt(s, c.size-1)
		c.add(at, s[:i])
		s = strings.TrimLeft(s[i:], " ")
	}
	if s != "" && !c.full {
		c.add(at, s)
	}
}

// add adds a piece of a line, shorter than a chunk, cutting the chunk
// before it when it doesn't fit.
func (c *chunker) add(at float64, s string) {
	if c.total+len(s)+1 > c.max {
		c.full = true
		return
	}
	if c.cur.Len()+len(s)+1 > c.size {
		if len(c.chunks) == maxChunks-1 {
			c.full = true
			return
		}
		c.cut()
	}
	if c.cur.Len() == 0 {
		c.at = at
	}
	c.cur.WriteString(s)
	c.cur.WriteByte('\n')
	c.total += len(s) + 1
}

// splitAt is where to split s so its first piece is at most n bytes: at
// its last space in the second half of that, else at a rune boundary.
func splitAt(s string, n int) int {
	if i := strings.LastIndexByte(s[:n], ' '); i > n/2 {
		return i
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return n
}

func (c *chunker) cut() {
	if c.cur.Len() == 0 {
		return
	}
	c.chunks = append(c.chunks, Chunk{At: c.at, Text: strings.TrimSuffix(c.cur.String(), "\n")})
	c.cur.Reset()
}

func (c *chunker) done() []Chunk {
	c.cut()
	return c.chunks
}

// clean collapses runs of white space to one space and trims the line.
func clean(s string) string { return strings.Join(strings.Fields(s), " ") }

// commandLine is an exec command line as one line of text, read as the
// screen reads output so escape sequences and control characters, which
// a client can put in it, are dropped.
func commandLine(command string) string {
	lines := newChunker(MaxCommands, MaxCommands)
	term := &screen{out: lines}
	term.write(0, command)
	term.flush()
	var parts []string
	for _, c := range lines.done() {
		parts = append(parts, c.Text)
	}
	return clean(strings.Join(parts, " "))
}

// Screen states.
const (
	stGround = iota
	stEsc
	stEscInter
	stCSI
	stString
	stStringEsc
)

// screen turns terminal output into lines: escape sequences are dropped,
// cursor movements become a space so words don't run together, a
// backspace removes the rune before it, and a carriage return not
// followed by a line feed starts a new line, as a redrawn line does.
type screen struct {
	out   *chunker
	state int
	line  []rune
	at    float64
	cr    bool
}

func (s *screen) flush() {
	s.out.line(s.at, clean(string(s.line)))
	s.line = s.line[:0]
}

func (s *screen) put(at float64, r rune) {
	if len(s.line) == 0 {
		s.at = at
	}
	if len(s.line) < maxLine {
		s.line = append(s.line, r)
	}
}

func (s *screen) write(at float64, data string) {
	for _, r := range data {
		s.rune(at, r)
	}
}

func (s *screen) rune(at float64, r rune) {
	switch s.state {
	case stEsc:
		s.escape(r)
		return
	case stEscInter:
		if r < 0x20 || r > 0x2f {
			s.state = stGround
		}
		return
	case stCSI:
		// Parameters and intermediates run on; anything else ends the
		// sequence, a final byte as its command.
		switch {
		case r >= 0x20 && r <= 0x3f:
		case r >= 0x40 && r <= 0x7e:
			s.state = stGround
			if strings.ContainsRune("ABCDEFGHIdfa`e", r) {
				s.put(at, ' ')
			}
		case r == 0x1b:
			s.state = stEsc
		default:
			s.state = stGround
		}
		return
	case stString:
		switch r {
		case 0x07, 0x9c:
			s.state = stGround
		case 0x1b:
			s.state = stStringEsc
		}
		return
	case stStringEsc:
		if r == '\\' {
			s.state = stGround
			return
		}
		s.state = stEsc
		s.escape(r)
		return
	}
	if s.cr && r != '\n' {
		s.flush()
	}
	s.cr = false
	switch {
	case r == 0x1b:
		s.state = stEsc
	case r == '\n':
		s.flush()
	case r == '\r':
		s.cr = true
	case r == '\b':
		if len(s.line) > 0 {
			s.line = s.line[:len(s.line)-1]
		}
	case r == '\t':
		s.put(at, ' ')
	case r == 0x9b:
		s.state = stCSI
	case r == 0x9d || r == 0x90 || r == 0x98 || r == 0x9e || r == 0x9f:
		s.state = stString
	case r == utf8.RuneError || unicode.IsControl(r):
	default:
		s.put(at, r)
	}
}

// escape handles the rune after an ESC.
func (s *screen) escape(r rune) {
	switch {
	case r == '[':
		s.state = stCSI
	case r == ']' || r == 'P' || r == 'X' || r == '^' || r == '_':
		s.state = stString
	case r >= 0x20 && r <= 0x2f:
		s.state = stEscInter
	case r == 0x1b:
		s.state = stEsc
	default:
		s.state = stGround
	}
}

// keyboard rebuilds the lines a user typed from their keystrokes: a
// small line editor that knows backspace, ^U, ^W and ^C, and drops
// escape sequences such as arrow keys, so a line edited with the arrows
// or completed with tab is indexed as typed, not as run; the output has
// the shell's echo of it.
type keyboard struct {
	out   *chunker
	line  []rune
	at    float64
	state int
}

func (k *keyboard) flush() {
	k.out.line(k.at, clean(string(k.line)))
	k.line = k.line[:0]
}

func (k *keyboard) write(at float64, data string) {
	for _, r := range data {
		k.rune(at, r)
	}
}

func (k *keyboard) rune(at float64, r rune) {
	switch k.state {
	case stEsc:
		k.state = stGround
		if r == '[' || r == 'O' {
			k.state = stCSI
		}
		return
	case stCSI:
		if r >= 0x40 && r <= 0x7e {
			k.state = stGround
		}
		return
	}
	switch r {
	case 0x1b:
		k.state = stEsc
	case '\r', '\n':
		k.flush()
	case 0x7f, '\b':
		if len(k.line) > 0 {
			k.line = k.line[:len(k.line)-1]
		}
	case 0x15: // ^U
		k.line = k.line[:0]
	case 0x17: // ^W: the word before the cursor and the space after it
		l := k.line
		for len(l) > 0 && unicode.IsSpace(l[len(l)-1]) {
			l = l[:len(l)-1]
		}
		for len(l) > 0 && !unicode.IsSpace(l[len(l)-1]) {
			l = l[:len(l)-1]
		}
		k.line = l
	case 0x03: // ^C
		k.line = k.line[:0]
	default:
		if r == utf8.RuneError || unicode.IsControl(r) {
			return
		}
		if len(k.line) == 0 {
			k.at = at
		}
		if len(k.line) < maxLine {
			k.line = append(k.line, r)
		}
	}
}
