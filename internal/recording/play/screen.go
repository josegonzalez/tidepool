package play

import (
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Screen turns recorded output into what is safe to write to the viewer's
// terminal. It writes characters, line ends, tabs and backspaces, and these
// sequences, each made again from its parts: cursor movement, erasing,
// inserting, deleting and scrolling on the screen, colors and text styles,
// the line drawing character set, the scrolling region, the alternate
// screen, and the modes wrap, insert, origin and cursor visibility, all of
// which End undoes. It writes nothing that a terminal answers, that acts
// outside the screen or that changes what the keyboard or mouse send.
type Screen struct {
	p parser
	b strings.Builder
	// raw is set for a recording of a terminal, whose line feeds don't
	// return the cursor.
	raw bool
	// ascii is set for a terminal that doesn't read UTF-8, which could take
	// a control sequence from the bytes of letters. It gets no others.
	ascii bool
	// width is the terminal's, the most a character is repeated.
	width int
	// alt is set on the alternate screen, and moved once the cursor went up
	// or was placed on the main one, or a region was set, after which the
	// last line written needn't be the lowest.
	alt, moved bool
	// last is the last character written, or 0 after a sequence that isn't
	// about style.
	last rune
}

// NewScreen returns a Screen, for the recording of a session with a
// terminal or without.
func NewScreen(terminal bool) *Screen {
	s := &Screen{raw: terminal, width: 80, last: '\n'}
	s.p.out = s
	return s
}

// Write returns what to write to the terminal for more recorded output.
// Sequences are always whole.
func (s *Screen) Write(data string) string {
	s.p.write(data)
	return s.take()
}

// End returns what puts the terminal back: off the alternate screen, with
// its modes, region and colors as they were, on a new line with nothing
// after it.
func (s *Screen) End() string {
	s.p.start(ground)
	s.reset()
	if s.moved {
		s.b.WriteString("\x1b[" + strconv.Itoa(maxNumber) + ";1H")
	}
	if s.moved || s.last != '\n' {
		s.b.WriteString("\r\n")
	}
	s.b.WriteString("\x1b[J")
	s.moved, s.last = false, '\n'
	return s.take()
}

func (s *Screen) take() string {
	out := s.b.String()
	s.b.Reset()
	return out
}

// reset undoes every mode a recording can set.
func (s *Screen) reset() {
	if s.alt {
		s.b.WriteString("\x1b[?1049l")
		s.alt = false
	}
	// The character sets, colors, wrap, cursor and insert mode.
	s.b.WriteString("\x0f\x1b(B\x1b)B\x1b[0m\x1b[?7h\x1b[?25h\x1b[4l")
	if s.moved {
		// These two move the cursor.
		s.b.WriteString("\x1b[?6l\x1b[r")
	}
}

func (s *Screen) text(r rune) {
	switch {
	case unicode.IsGraphic(r), unicode.Is(unicode.Co, r), r == '\u200c', r == '\u200d':
		// Private characters are the symbols of prompts, and the last two
		// join and part letters and emoji.
	case unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
		// These change how text around them reads, as from right to left.
		return
	default:
		r = unicode.ReplacementChar
	}
	if s.ascii && r > unicode.MaxASCII {
		if unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf) {
			// It takes no place of its own.
			return
		}
		r = '?'
	}
	s.b.WriteRune(r)
	s.last = r
}

func (s *Screen) control(r rune) {
	switch r {
	case '\t', '\b', '\r', 0x0e, 0x0f:
		s.b.WriteRune(r)
	case '\n', '\v', '\f':
		r = '\n'
		switch {
		case s.last == '\r':
			s.b.WriteString("\n")
		case s.raw:
			// The viewer's terminal would return the cursor on a line feed.
			s.b.WriteString("\x1bD")
			r = 0
		default:
			s.b.WriteString("\r\n")
		}
	default:
		// The bell, the enquiry a terminal answers, and the rest.
		return
	}
	s.last = r
}

func (s *Screen) escape(inter string, final rune) {
	switch {
	case inter == "" && strings.ContainsRune("78DEM", final),
		(inter == "(" || inter == ")") && (final == '0' || final == 'B'):
		s.moved = s.moved || !s.alt && (final == '8' || final == 'M')
		s.b.WriteString("\x1b" + inter + string(final))
	case inter == "" && final == 'c':
		// A reset, without what it does beyond the screen.
		s.moved = true
		s.reset()
		s.b.WriteString("\x1b[H\x1b[2J")
	default:
		return
	}
	s.last = 0
}

func (s *Screen) csi(params, inter string, final rune) {
	if inter != "" {
		if params == "" && inter == "!" && final == 'p' {
			// A soft reset.
			s.moved = s.moved || !s.alt
			s.b.WriteString("\x0f\x1b(B\x1b)B\x1b[0m\x1b[?7h\x1b[?25h\x1b[4l\x1b7\x1b[?6l\x1b[r\x1b8")
			s.last = 0
		}
		return
	}
	if list, ok := strings.CutPrefix(params, "?"); ok {
		if final == 'h' || final == 'l' {
			for mode := range strings.SplitSeq(list, ";") {
				s.mode(mode, final)
			}
		}
		return
	}
	if final == 'm' {
		s.style(params)
		return
	}
	ns, ok := numbers(params)
	if !ok || len(ns) > most(final) {
		return
	}
	switch final {
	case 'J', 'K':
		// Erasing 3 is the lines the viewer scrolled off the screen.
		if len(ns) == 1 && !slices.Contains([]string{"", "0", "1", "2"}, ns[0]) {
			return
		}
	case 'h', 'l':
		// Insert mode; the others change the keyboard.
		if params != "4" {
			return
		}
	case 'b':
		if len(ns) == 1 {
			if n, _ := strconv.Atoi(ns[0]); n > s.width {
				ns[0] = strconv.Itoa(s.width)
			}
		}
	case 'A', 'F', 'H', 'L', 'T', 'd', 'f', 'r', 'u':
		// The cursor goes up, or lines below it down.
		s.moved = s.moved || !s.alt || final == 'r'
	}
	s.b.WriteString("\x1b[" + strings.Join(ns, ";") + string(final))
	s.last = 0
}

// most is how many parameters a control sequence that is written may have,
// -1 for one that isn't.
func most(final rune) int {
	switch {
	case strings.ContainsRune("ABCDEFGIJKLMPSTXZ@`abdehl", final):
		return 1
	case strings.ContainsRune("Hfr", final):
		return 2
	case strings.ContainsRune("su", final):
		// With parameters they set margins and the keyboard's protocol.
		return 0
	}
	return -1
}

// numbers are the parameters of a sequence, each at most maxNumber, and
// false when one isn't a number.
func numbers(params string) ([]string, bool) {
	if params == "" {
		return nil, true
	}
	out := strings.Split(params, ";")
	for i, n := range out {
		if strings.Trim(n, "0123456789") != "" {
			return nil, false
		}
		if n = strings.TrimLeft(n, "0"); len(n) > 4 {
			n = strconv.Itoa(maxNumber)
		}
		if n == "" && out[i] != "" {
			n = "0"
		}
		out[i] = n
	}
	return out, true
}

// style writes a sequence that sets colors and text styles, whose
// parameters can have parts of their own after colons.
func (s *Screen) style(params string) {
	for n := range strings.FieldsFuncSeq(params, func(r rune) bool { return r == ';' || r == ':' }) {
		if len(n) > 4 || strings.Trim(n, "0123456789") != "" {
			return
		}
	}
	s.b.WriteString("\x1b[" + params + "m")
}

// mode sets or resets one private mode.
func (s *Screen) mode(mode string, final rune) {
	on := final == 'h'
	switch mode {
	case "7", "25":
	case "6":
		s.moved = true
	case "47", "1047", "1049":
		// All are the alternate screen, with small differences in what else
		// they do. Leaving it moves the cursor, so only when on it.
		if s.alt == on {
			return
		}
		s.alt, mode = on, "1049"
	case "1048":
		// The cursor is saved and restored.
		s.escape("", map[bool]rune{true: '7', false: '8'}[on])
		return
	default:
		return
	}
	s.b.WriteString("\x1b[?" + mode + string(final))
	s.last = 0
}
