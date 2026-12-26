package server

import (
	"encoding/binary"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"syscall"
	"testing"
	"time"
)

// TestClientLeftUnreachable: a client that a router calls unreachable for a
// while hasn't left. It makes that answer itself, which takes root, so
// test/e2e runs it in a container.
func TestClientLeftUnreachable(t *testing.T) {
	if os.Getenv("TIDEPOOL_TEST_UNREACHABLE") == "" {
		t.Skip("TIDEPOOL_TEST_UNREACHABLE isn't set")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	segments, err := net.ListenPacket("ip4:tcp", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = segments.Close() }()
	client, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	port := func(a net.Addr) uint16 { return uint16(a.(*net.TCPAddr).Port) } // #nosec G115 -- a port fits.
	from, to := port(l.Addr()), port(client.LocalAddr())

	// What the client acknowledges is where the server's next segment starts.
	if _, err := client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	_ = segments.SetReadDeadline(time.Now().Add(10 * time.Second))
	seg := make([]byte, 1500)
	for {
		n, _, err := segments.ReadFrom(seg)
		if err != nil {
			t.Fatal(err)
		}
		// One with data: the client's byte.
		if n > int(seg[12]>>4)*4 && binary.BigEndian.Uint16(seg) == to && binary.BigEndian.Uint16(seg[2:]) == from {
			break
		}
	}

	// "Host unreachable", with the start of that segment.
	msg := make([]byte, 8+20+8)
	msg[0], msg[1] = 3, 1
	ip := msg[8:]
	ip[0], ip[8], ip[9] = 0x45, 64, syscall.IPPROTO_TCP
	binary.BigEndian.PutUint16(ip[2:], 40)
	copy(ip[12:], []byte{127, 0, 0, 1, 127, 0, 0, 1})
	binary.BigEndian.PutUint16(ip[20:], from)
	binary.BigEndian.PutUint16(ip[22:], to)
	copy(ip[24:28], seg[8:12])
	var sum uint32
	for i := 0; i < len(msg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(msg[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(msg[2:], ^uint16(sum)) // #nosec G115 -- folded above.
	router, err := net.ListenPacket("ip4:icmp", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = router.Close() }()
	unreachable := func() {
		t.Helper()
		if _, err := router.WriteTo(msg, &net.IPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
			t.Fatal(err)
		}
	}
	soft := func() (v int) {
		rc, err := conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		_ = rc.Control(func(fd uintptr) { v, _ = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_ERROR) })
		return v
	}
	// Reading the error clears it, so it takes another answer after.
	unreachable()
	for deadline := time.Now().Add(10 * time.Second); syscall.Errno(soft()) != syscall.EHOSTUNREACH; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the connection has no temporary error")
		}
	}
	unreachable()
	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(ConnContext(t.Context(), conn))
	for range 50 {
		if ClientLeft(r) {
			t.Fatal("a client that can't be reached for a while left")
		}
		time.Sleep(time.Millisecond)
	}
	if v := syscall.Errno(soft()); v != syscall.EHOSTUNREACH {
		t.Errorf("the temporary error was %v while the client was looked for", v)
	}
	if _, err := conn.Write([]byte("still here")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 10)
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(client, got); err != nil || string(got) != "still here" {
		t.Errorf("the client got %q, %v", got, err)
	}
	_ = client.(*net.TCPConn).SetLinger(0)
	_ = client.Close()
	for deadline := time.Now().Add(10 * time.Second); !ClientLeft(r); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a client that is gone is still there")
		}
	}
}

// TestClientLeftBothFinished: a client whose last data still waits to be
// read hasn't left, though both sides finished sending.
func TestClientLeftBothFinished(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	client, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := client.Write([]byte("last")); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(client); err != nil || len(got) > 0 {
		t.Fatalf("the client got %q, %v", got, err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(ConnContext(t.Context(), conn))
	if ClientLeft(r) {
		t.Error("a client whose data waits left")
	}
	if got, err := io.ReadAll(conn); err != nil || string(got) != "last" {
		t.Errorf("the client's last data = %q, %v", got, err)
	}
}
