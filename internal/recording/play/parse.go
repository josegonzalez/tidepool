// Package play shows a recording in the viewer's terminal (PRD §7.23). A
// recording holds what someone else's programs wrote, so none of it reaches
// the terminal as it is: it is read as a terminal reads it, and only what is
// known to draw text on the screen is written again (Screen). Everything
// else is left out, whether it is known to be harmful or not known at all.
package play

import "strings"

// Limits on a sequence; a longer one is left out.
const (
	maxParams = 128
	// maxNumber is the largest number a sequence is written with.
	maxNumber = 9999
)

// Parser states.
const (
	ground = iota
	escape
	escapeInter
	csi
	str
	strEscape
)

// sink takes what a parser read.
type sink interface {
	// text is a character that isn't a control character.
	text(r rune)
	// control is a C0 control character outside a sequence.
	control(r rune)
	// escape is an escape sequence: the characters between ESC and the
	// final one, and that.
	escape(inter string, final rune)
	// csi is a control sequence: its parameters, with any private prefix,
	// its intermediate characters and the final one.
	csi(params, inter string, final rune)
}

// parser splits terminal output into characters and whole sequences, across
// any split of the output. A sequence that never ends reaches no sink, and
// neither does the content of a string (OSC, DCS, APC, PM, SOS and the title
// of screen and tmux): window titles, hyperlinks, the clipboard, colors of
// the palette, images and queries.
type parser struct {
	out   sink
	state int
	// params and inter are the current sequence's.
	params, inter strings.Builder
	// broken is set for a control sequence that is left out.
	broken bool
	// osc is set in an OSC string, which BEL ends too.
	osc bool
}

func (p *parser) write(s string) {
	for _, r := range s {
		p.rune(r)
	}
}

func (p *parser) start(state int) {
	p.state, p.broken = state, false
	p.params.Reset()
	p.inter.Reset()
}

func (p *parser) rune(r rune) {
	// CAN and SUB end any sequence, and ESC any but a string, which it may
	// end.
	if r == 0x18 || r == 0x1a {
		p.state = ground
		return
	}
	switch p.state {
	case str:
		switch {
		case r == 0x1b:
			p.state = strEscape
		case r == 0x9c, r == 0x07 && p.osc:
			p.state = ground
		}
		return
	case strEscape:
		if r == '\\' {
			p.state = ground
			return
		}
		p.start(escape)
	}
	switch {
	case r == 0x1b:
		p.start(escape)
	case r >= 0x80 && r < 0xa0:
		// The one character forms of ESC and a letter, which some terminals
		// take from UTF-8 too.
		p.start(escape)
		p.escaped(r - 0x40)
	case p.state == escape || p.state == escapeInter:
		p.escaped(r)
	case p.state == csi:
		p.control(r)
	case r < 0x20 || r == 0x7f:
		p.out.control(r)
	default:
		p.out.text(r)
	}
}

// escaped takes a character after ESC.
func (p *parser) escaped(r rune) {
	switch {
	case r < 0x20 || r >= 0x7f:
		// Not a part of any sequence.
	case r < 0x30:
		p.state = escapeInter
		if p.inter.Len() < maxParams {
			p.inter.WriteRune(r)
		}
	case p.state == escape && r == '[':
		p.start(csi)
	case p.state == escape && strings.ContainsRune("]PX^_k", r):
		p.state, p.osc = str, r == ']'
	default:
		p.state = ground
		p.out.escape(p.inter.String(), r)
	}
}

// control takes a character of a control sequence.
func (p *parser) control(r rune) {
	switch {
	case r < 0x20 || r >= 0x7f:
		p.broken = p.broken || r >= 0x7f
	case r < 0x30:
		if p.inter.Len() < maxParams {
			p.inter.WriteRune(r)
		}
	case r < 0x40:
		// No parameter comes after an intermediate character.
		if p.inter.Len() > 0 || p.params.Len() >= maxParams {
			p.broken = true
			return
		}
		p.params.WriteRune(r)
	default:
		p.state = ground
		if !p.broken {
			p.out.csi(p.params.String(), p.inter.String(), r)
		}
	}
}
