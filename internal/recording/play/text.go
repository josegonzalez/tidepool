package play

import (
	"strings"
	"unicode"
)

// maxLine is the longest line Text holds before it writes a part of it.
const maxLine = 64 << 10

// Text turns recorded output into plain text, for a file or another
// program: without any sequence, with the characters a backspace went over
// removed, and a line for each time one was drawn again.
type Text struct {
	p    parser
	b    strings.Builder
	line []rune
	cr   bool
}

// NewText returns a Text.
func NewText() *Text {
	t := &Text{}
	t.p.out = t
	return t
}

// Write returns the text that more recorded output finished.
func (t *Text) Write(data string) string {
	t.p.write(data)
	return t.take()
}

// End returns the last line, when it didn't end.
func (t *Text) End() string {
	if len(t.line) > 0 {
		t.end()
	}
	return t.take()
}

func (t *Text) take() string {
	out := t.b.String()
	t.b.Reset()
	return out
}

// end ends the line.
func (t *Text) end() {
	t.b.WriteString(string(t.line) + "\n")
	t.line, t.cr = t.line[:0], false
}

func (t *Text) put(r rune) {
	if t.cr {
		if len(t.line) > 0 {
			t.end()
		}
		t.cr = false
	}
	if len(t.line) >= maxLine {
		t.b.WriteString(string(t.line))
		t.line = t.line[:0]
	}
	t.line = append(t.line, r)
}

func (t *Text) text(r rune) {
	if !unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || r == '\u200c' || r == '\u200d' {
		t.put(r)
	}
}

func (t *Text) control(r rune) {
	switch r {
	case '\t':
		t.put(r)
	case '\b':
		if len(t.line) > 0 && !t.cr {
			t.line = t.line[:len(t.line)-1]
		}
	case '\r':
		t.cr = true
	case '\n', '\v', '\f':
		t.end()
	}
}

func (t *Text) escape(string, rune) {}

// csi puts a space for a cursor movement, so words don't run together.
func (t *Text) csi(_, _ string, final rune) {
	if strings.ContainsRune("ABCDEFGHIdfa`e", final) && len(t.line) > 0 && !t.cr && t.line[len(t.line)-1] != ' ' {
		t.put(' ')
	}
}
