package mosh

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

// The attach protocol, between mosh-attach (the child mosh-server runs)
// and the Service, over its Unix socket: frames of a type byte, a
// 4-byte big-endian length and that many bytes. mosh-attach sends hello
// first, then data (the user's input) and resize; the Service answers
// with data (the session's output), then exit or, instead of anything,
// fail.
const (
	frameHello  byte = 'h'
	frameData   byte = 'd'
	frameResize byte = 'r'
	frameExit   byte = 'x'
	frameFail   byte = 'e'
)

// maxFrame bounds a frame's payload.
const maxFrame = 64 << 10

// hello is mosh-attach's first frame: the bootstrap's token, and the
// terminal mosh-server gave it.
type hello struct {
	Token string `json:"token"`
	Term  string `json:"term"`
	Cols  int    `json:"cols"`
	Rows  int    `json:"rows"`
}

// errFrame is a frame the protocol doesn't allow.
var errFrame = errors.New("mosh: a malformed attach frame")

// frameWriter writes frames, one at a time.
type frameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (f *frameWriter) write(typ byte, p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var h [5]byte
	h[0] = typ
	binary.BigEndian.PutUint32(h[1:], uint32(len(p))) //nolint:gosec // callers write at most maxFrame bytes
	if _, err := f.w.Write(h[:]); err != nil {
		return err
	}
	_, err := f.w.Write(p)
	return err
}

// data writes p as data frames of at most maxFrame bytes.
func (f *frameWriter) data(p []byte) error {
	for len(p) > 0 {
		n := min(len(p), maxFrame)
		if err := f.write(frameData, p[:n]); err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

// readFrame reads one frame.
func readFrame(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > maxFrame {
		return 0, nil, fmt.Errorf("%w: %d bytes", errFrame, n)
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, err
	}
	return h[0], p, nil
}

// resizePayload is a resize frame's payload: columns and rows.
func resizePayload(cols, rows int) []byte {
	var p [4]byte
	binary.BigEndian.PutUint16(p[:2], uint16(clamp(cols))) //nolint:gosec // clamp bounds it to maxSize
	binary.BigEndian.PutUint16(p[2:], uint16(clamp(rows))) //nolint:gosec // clamp bounds it to maxSize
	return p[:]
}

// readResize reads a resize frame's payload.
func readResize(p []byte) (cols, rows int, err error) {
	if len(p) != 4 {
		return 0, 0, errFrame
	}
	return clamp(int(binary.BigEndian.Uint16(p[:2]))), clamp(int(binary.BigEndian.Uint16(p[2:]))), nil
}

// exitPayload is an exit frame's payload: the session's exit status, or
// -1 when it ended without one.
func exitPayload(status int, ok bool) []byte {
	if !ok {
		status = -1
	}
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], uint32(int32(status))) //nolint:gosec // an exit status, or -1, kept as its two's complement
	return p[:]
}

// readExit reads an exit frame's payload.
func readExit(p []byte) (int, error) {
	if len(p) != 4 {
		return 0, errFrame
	}
	return int(int32(binary.BigEndian.Uint32(p))), nil //nolint:gosec // exitPayload's two's complement
}

// maxSize bounds a terminal dimension.
const maxSize = 1000

// clamp is a terminal dimension from 1 to maxSize.
func clamp(n int) int {
	return min(max(n, 1), maxSize)
}
