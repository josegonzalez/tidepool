// Package visible shows text that somebody else wrote, such as a command, a
// host name or a reason, so that nothing in it is hidden: a character that
// can't be seen, or that changes how the text around it is read, is written
// as an escape, such as \u202e (PRD §7.15.4).
//
// What is stored, and what the API gives, stays as it was sent. Only what
// people read goes through here, each piece once and before Tidepool's own
// words are added to it.
package visible

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// maxBlank is the most blank space in a row that stays as it is, where a
// line break and a tab count as blankBreak: more could push the rest of the
// text out of sight.
const (
	maxBlank   = 16
	blankBreak = 4
)

// Text shows s with its line breaks and tabs. The backslash of text that
// looks like an escape is escaped itself, as \u005c, so an escape in what
// Text returns always stands for one character of s.
func Text(s string) string { return show(s, text, nil) }

// Line is Text on one line: it escapes line breaks and tabs too.
func Line(s string) string { return show(s, line, nil) }

// Quote is Line in double quotes, for text that Tidepool's own words
// surround on a terminal. As in Go and in most shells' $'...', a line break
// is \n, a tab \t, and quotes and backslashes have a backslash before them.
func Quote(s string) string { return `"` + show(s, quoted, nil) + `"` }

// Name is Line for a name on a page, where two names must not look the same: a
// browser shows a run of spaces as one, and none at the ends, so of each run
// only the first space stays, and none at the start or the end.
func Name(s string) string { return show(s, name, nil) }

// QuoteCut is Quote in at most limit bytes, of which it needs at least five:
// what it cuts to nothing still has its quotes and dots. When that isn't all of s, the
// quoted part ends at a character and has "..." after its quotes.
func QuoteCut(s string, limit int) string {
	q := Quote(s)
	if len(q) <= limit {
		return q
	}
	for end := len(s); end > 0 && len(q)+len("...") > limit; {
		_, size := utf8.DecodeLastRuneInString(s[:end])
		end -= size
		q = Quote(s[:end])
	}
	return q + "..."
}

// JSON shows a JSON document with the characters that its strings hide
// escaped. It stays the same document.
func JSON(s string) string { return show(s, document, nil) }

// Rest escapes what is still hidden in text that was put together from
// Tidepool's words and pieces that went through Text, Line or Quote, or that
// can't tell a typed escape from its own. It leaves their escapes alone.
func Rest(s string) string { return show(s, assembled, nil) }

// Parts is Text for text in several parts, such as a search result around
// what was found: each part is shown as it is within the whole.
func Parts(parts []string) []string {
	ends := make([]int, len(parts))
	n := 0
	for i, p := range parts {
		n += len(p)
		ends[i] = n
	}
	whole := show(strings.Join(parts, ""), text, ends)
	out := make([]string, len(parts))
	from := 0
	for i, end := range ends {
		out[i], from = whole[from:end], end
	}
	return out
}

// Lines gives a form's text the line breaks of any other: a browser sends
// each as a carriage return and a line feed, which would show as \u000d.
func Lines(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

// Cut shortens s to at most limit bytes and "..." when it is longer, never
// within a character. Cut first and escape then, so that no escape is cut.
func Cut(s string, limit int) string {
	head, cut := Head(s, limit)
	if cut {
		head += "..."
	}
	return head
}

// Head is the start of s of at most limit bytes, never ending within a
// character, and whether that isn't all of s: for a page, which can say so
// outside the text, where nothing in the text can pass for it.
func Head(s string, limit int) (head string, cut bool) {
	if len(s) <= limit {
		return s, false
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit], true
}

type mode int

const (
	text mode = iota
	line
	name
	quoted
	document
	assembled
)

// show writes s in the mode m. It turns each of marks, byte offsets in s in
// order that start a character, into the offset of the same place in what it
// returns.
func show(s string, m mode, marks []int) string {
	var b strings.Builder
	b.Grow(len(s))
	before := other
	blank, most := 0, maxBlank
	if m == name {
		most = 1
	}
	// Blank space between a document's strings is its layout.
	inString, backslash := false, false
	for i, r := range s {
		if m == document {
			if r == '"' && !backslash {
				inString = !inString
			}
			backslash = r == '\\' && !backslash
		}
		for len(marks) > 0 && marks[0] <= i {
			marks[0], marks = b.Len(), marks[1:]
		}
		size := utf8.RuneLen(r)
		if r == utf8.RuneError {
			// U+FFFD itself, or a byte that isn't UTF-8.
			_, size = utf8.DecodeRuneInString(s[i:])
		}
		next, _ := utf8.DecodeRuneInString(s[i+size:])
		width := 0
		switch {
		case r == '\n' || r == '\t':
			width = blankBreak
		case unicode.Is(unicode.Zs, r):
			width = 1
		}
		escape := false
		switch {
		case r == '\n' || r == '\t':
			escape = m == line || m == name
			if m == quoted {
				b.WriteString(map[rune]string{'\n': `\n`, '\t': `\t`}[r])
				before, blank = other, 0
				continue
			}
		case m == quoted && (r == '"' || r == '\\'):
			b.WriteByte('\\')
		case r == '\\':
			escape = (m == text || m == line || m == name) && looksEscaped(s[i:])
		default:
			escape = hidden(r) && !belongs(before, r, next)
		}
		switch {
		case width > 0:
			blank += width
			escape = escape || m == name && (i == 0 || i+size == len(s)) || blank > most && m != assembled && (m != document || inString)
		case blank > 0 && unicode.IsMark(r):
			// An accent on a space hardly shows, so it doesn't end the
			// blank space.
		default:
			blank = 0
		}
		if escape {
			writeEscape(&b, r, m)
			before = other
			continue
		}
		b.WriteRune(r)
		before = kindAfter(before, r)
	}
	for i := range marks {
		marks[i] = b.Len()
	}
	return b.String()
}

func writeEscape(b *strings.Builder, r rune, m mode) {
	switch {
	case r <= 0xffff:
		fmt.Fprintf(b, `\u%04x`, r)
	case m == document:
		hi, lo := utf16.EncodeRune(r)
		fmt.Fprintf(b, `\u%04x\u%04x`, hi, lo)
	default:
		fmt.Fprintf(b, `\U%08x`, r)
	}
}

// looksEscaped reports whether s starts with what reads as an escape.
func looksEscaped(s string) bool {
	digits := 0
	switch {
	case strings.HasPrefix(s, `\u`):
		digits = 4
	case strings.HasPrefix(s, `\U`):
		digits = 8
	default:
		return false
	}
	return len(s) >= 2+digits && strings.Trim(s[2:2+digits], "0123456789abcdefABCDEF") == ""
}

// hidden reports whether r shows nothing of its own: control and format
// characters, those that change the direction of text among them, line and
// paragraph separators, and letters, marks and symbols without ink. U+FFFD
// is among them, as it mostly stands for a byte that wasn't UTF-8.
func hidden(r rune) bool {
	switch {
	case r < utf8.RuneSelf:
		return r < ' ' || r == 0x7f
	case r == utf8.RuneError || r == '\u2800':
		return true
	case unicode.Is(unicode.Prepended_Concatenation_Mark, r):
		// Arabic number signs and the like, which are drawn.
		return false
	}
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp,
		unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// kind is what a character is to a joiner or a variation selector after it.
type kind int

const (
	other kind = iota
	// joining is a letter of a script that is written with joiners, with the
	// marks after it, mongolian one of the script that has selectors of its
	// own, and ideograph a Chinese character.
	joining
	mongolian
	ideograph
	// picture is an emoji that others can be joined to, sign one that
	// stands alone, such as a trademark sign, and keycap what a box can go
	// around. dressed is a picture with its skin tone or selector.
	picture
	sign
	keycap
	dressed
)

// joiningScripts are those whose ordinary words have joiners in them.
var joiningScripts = []*unicode.RangeTable{unicode.Arabic, unicode.Syriac, unicode.Nko, unicode.Mandaic, unicode.Manichaean, unicode.Adlam,
	unicode.Hanifi_Rohingya, unicode.Phags_Pa, unicode.Devanagari, unicode.Bengali, unicode.Gurmukhi, unicode.Gujarati, unicode.Oriya,
	unicode.Tamil, unicode.Telugu, unicode.Kannada, unicode.Malayalam, unicode.Sinhala, unicode.Khmer, unicode.Myanmar}

// kindAfter is the kind of r, which was shown as it is after one of the kind
// before.
func kindAfter(before kind, r rune) kind {
	switch {
	case r < utf8.RuneSelf:
		if r >= '0' && r <= '9' || r == '#' || r == '*' {
			return keycap
		}
		return other
	case r == '\ufe0e' || r == '\ufe0f' || r >= '\U0001f3fb' && r <= '\U0001f3ff':
		if before == picture {
			return dressed
		}
		return other
	case hidden(r):
		return other
	case unicode.IsMark(r) && (before == joining || before == mongolian):
		// A vowel sign or a virama of the letter.
		return before
	case unicode.IsLetter(r) && unicode.Is(unicode.Mongolian, r):
		return mongolian
	case unicode.IsLetter(r) && unicode.In(r, joiningScripts...):
		return joining
	case unicode.Is(pictures, r):
		return picture
	case strings.ContainsRune("\u00a9\u00ae\u203c\u2049\u2122\u2139\u3030\u303d\u3297\u3299", r):
		return sign
	case unicode.Is(unicode.Unified_Ideograph, r):
		return ideograph
	}
	return other
}

// belongs reports whether r, which is hidden, is part of how ordinary text
// is written after a character of the kind before: a joiner in a script that
// needs it or between two emoji, or the variation selector of an emoji or a
// Chinese character. One is enough: a second in a row is escaped.
func belongs(before kind, r, next rune) bool {
	switch {
	case r == '\u200c':
		return before == joining || before == mongolian
	case r == '\u200d':
		return before == joining || before == mongolian || (before == picture || before == dressed) && unicode.Is(pictures, next)
	case r == '\ufe0e' || r == '\ufe0f':
		return before == picture || before == sign || before == keycap && next == '\u20e3'
	case r >= '\ufe00' && r <= '\ufe02' || r >= '\U000e0100' && r <= '\U000e01ef':
		return before == ideograph
	case r >= '\u180b' && r <= '\u180d' || r == '\u180f':
		return before == mongolian
	}
	return false
}
