package mosh

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestFrames(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	fw := &frameWriter{w: &buf}
	big := bytes.Repeat([]byte("x"), maxFrame+10)
	if err := fw.data(big); err != nil {
		t.Fatal(err)
	}
	if err := fw.write(frameResize, resizePayload(0, 5000)); err != nil {
		t.Fatal(err)
	}
	if err := fw.write(frameExit, exitPayload(3, true)); err != nil {
		t.Fatal(err)
	}
	if err := fw.write(frameExit, exitPayload(3, false)); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for range 2 {
		typ, p, err := readFrame(&buf)
		if err != nil || typ != frameData {
			t.Fatalf("readFrame() = %c, %v", typ, err)
		}
		got = append(got, p...)
	}
	if !bytes.Equal(got, big) {
		t.Fatalf("data = %d bytes, want %d", len(got), len(big))
	}
	_, p, _ := readFrame(&buf)
	if cols, rows, err := readResize(p); cols != 1 || rows != maxSize || err != nil {
		t.Fatalf("readResize() = %d, %d, %v", cols, rows, err)
	}
	_, p, _ = readFrame(&buf)
	if s, err := readExit(p); s != 3 || err != nil {
		t.Fatalf("readExit() = %d, %v", s, err)
	}
	_, p, _ = readFrame(&buf)
	if s, err := readExit(p); s != -1 || err != nil {
		t.Fatalf("readExit() = %d, %v", s, err)
	}
	if _, _, err := readFrame(&buf); !errors.Is(err, io.EOF) {
		t.Fatalf("readFrame() at the end = %v", err)
	}
}

func TestFrameErrors(t *testing.T) {
	t.Parallel()
	var h [5]byte
	h[0] = frameData
	binary.BigEndian.PutUint32(h[1:], maxFrame+1)
	if _, _, err := readFrame(bytes.NewReader(h[:])); !errors.Is(err, errFrame) {
		t.Fatalf("an oversized frame = %v", err)
	}
	binary.BigEndian.PutUint32(h[1:], 4)
	if _, _, err := readFrame(bytes.NewReader(append(h[:], 1))); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a short frame = %v", err)
	}
	if _, _, err := readResize([]byte{1}); !errors.Is(err, errFrame) {
		t.Fatalf("readResize() = %v", err)
	}
	if _, err := readExit([]byte{1}); !errors.Is(err, errFrame) {
		t.Fatalf("readExit() = %v", err)
	}
	fw := &frameWriter{w: failWriter{}}
	if err := fw.write(frameData, []byte("x")); err == nil {
		t.Fatal("write() to a failing writer succeeded")
	}
	if err := fw.data([]byte("x")); err == nil {
		t.Fatal("data() to a failing writer succeeded")
	}
}

// failWriter fails every write.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
