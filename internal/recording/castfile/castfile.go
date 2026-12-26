// Package castfile reads asciicast v2 recordings (PRD §7.15.2) line by
// line, whatever their size.
package castfile

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// maxEventLine is the longest line read; a longer one, which the recorder
// never writes but an agent could send, is skipped.
const maxEventLine = 1 << 20

// Header is what a recording's first line says of its terminal.
type Header struct {
	Width  int               `json:"width"`
	Height int               `json:"height"`
	Env    map[string]string `json:"env"`
}

// Event is one event of a recording.
type Event struct {
	// At is its time in seconds from the recording's start.
	At float64
	// Code is "o" for output, "i" for input, "r" for a size change and
	// "m" for a marker.
	Code, Data string
}

// Reader reads a recording.
type Reader struct {
	br     *bufio.Reader
	header Header
	// started is set once the header was read.
	started bool
}

// NewReader returns a Reader of the recording r.
func NewReader(r io.Reader) *Reader { return &Reader{br: bufio.NewReaderSize(r, 64<<10)} }

// Header returns the recording's header, empty for one that doesn't parse.
func (r *Reader) Header() (Header, error) {
	for !r.started {
		line, err := r.line()
		if len(line) > 0 {
			r.started = true
			if json.Unmarshal(line, &r.header) != nil {
				r.header = Header{}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) && r.started {
				return r.header, nil
			}
			return Header{}, err
		}
	}
	return r.header, nil
}

// Next returns the next event, and io.EOF after the last. Lines that don't
// parse as events are skipped, so a damaged recording gives what it can.
func (r *Reader) Next() (Event, error) {
	if _, err := r.Header(); err != nil {
		return Event{}, err
	}
	for {
		line, err := r.line()
		if ev, ok := parse(line); ok {
			// An error comes back with the next read.
			return ev, nil
		}
		if err != nil {
			return Event{}, err
		}
	}
}

func parse(line []byte) (Event, bool) {
	var raw []json.RawMessage
	var ev Event
	if len(line) == 0 || json.Unmarshal(line, &raw) != nil || len(raw) != 3 {
		return ev, false
	}
	return ev, json.Unmarshal(raw[0], &ev.At) == nil && json.Unmarshal(raw[1], &ev.Code) == nil && json.Unmarshal(raw[2], &ev.Data) == nil
}

// line reads one line, without its line end. A line past maxEventLine
// comes back empty, the rest of it read and dropped.
func (r *Reader) line() ([]byte, error) {
	var buf []byte
	long := false
	for {
		part, err := r.br.ReadSlice('\n')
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
