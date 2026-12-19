package gateway

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestMemPipe(t *testing.T) {
	t.Parallel()
	a, b := memPipe()
	// Both ends write before either reads, as an SSH handshake does.
	if _, err := a.Write([]byte("from a")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("from b")); err != nil {
		t.Fatal(err)
	}
	p := make([]byte, 16)
	if n, _ := b.Read(p); string(p[:n]) != "from a" {
		t.Errorf("b read %q", p[:n])
	}
	if n, _ := a.Read(p); string(p[:n]) != "from b" {
		t.Errorf("a read %q", p[:n])
	}

	// A write past the buffer waits for the reader.
	big := bytes.Repeat([]byte("x"), memPipeMax+10)
	done := make(chan error, 1)
	go func() { _, err := a.Write(big); done <- err }()
	got, err := io.ReadAll(io.LimitReader(b, int64(len(big))))
	if err != nil || len(got) != len(big) {
		t.Errorf("read %d, %v", len(got), err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}

	// Closing one end ends both.
	_ = b.Close()
	if _, err := a.Read(p); !errors.Is(err, io.EOF) {
		t.Errorf("read after close = %v", err)
	}
	if _, err := a.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("write after close = %v", err)
	}
	if a.LocalAddr().Network() != "memory" || a.RemoteAddr().String() != "web" {
		t.Errorf("addrs %v %v", a.LocalAddr(), a.RemoteAddr())
	}
	if a.SetDeadline(time.Time{}) != nil || a.SetReadDeadline(time.Time{}) != nil || a.SetWriteDeadline(time.Time{}) != nil {
		t.Error("deadlines failed")
	}
}
