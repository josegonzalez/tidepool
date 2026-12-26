package recording

import (
	"fmt"
	"unicode/utf8"
)

// inputText turns input into text that keeps every byte, for a recording
// that has to show all of it (TargetInfo.AllInput), as a cast holds only
// UTF-8: a byte that isn't part of it becomes \xNN, and the backslash of a
// \x that was there already \x5c, so the bytes can be told from what was
// typed. It holds back what the next input may complete.
type inputText struct{ held []byte }

func (x *inputText) add(p []byte) []byte {
	b := append(x.held, p...)
	n := incompleteTail(b)
	if n == 0 && len(b) > 0 && b[len(b)-1] == '\\' {
		n = 1
	}
	x.held = append([]byte(nil), b[len(b)-n:]...)
	return keepBytes(b[:len(b)-n])
}

// rest is what add still holds back, for the input's end.
func (x *inputText) rest() []byte {
	b := keepBytes(x.held)
	x.held = nil
	return b
}

func keepBytes(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			out = fmt.Appendf(out, `\x%02x`, b[i])
		case r == '\\' && i+1 < len(b) && b[i+1] == 'x':
			out = append(out, `\x5c`...)
		default:
			out = append(out, b[i:i+n]...)
		}
		i += n
	}
	return out
}
