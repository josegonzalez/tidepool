package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
)

// TestUsersShareATunnel: users with many connections can't take the
// tunnel's last streams from those with few, nobody takes the control
// server's, and a connection that closes stops counting.
func TestUsersShareATunnel(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	addr := answering(t, func(c *net.TCPConn) { _, _ = io.Copy(c, c); _ = c.Close() })
	refreshed := make(chan struct{}, 1)
	go c.Serve(t.Context(), refreshing{containerHandler{addr: addr}, refreshed})
	tn := e.waitTunnel(t, "vm1")
	port := echoServer(t)
	conns := map[string][]net.Conn{}
	// open opens connections of the user's until one is refused, at most n,
	// and wants it to be want of them.
	open := func(user string, n, want int) {
		t.Helper()
		got := 0
		for range n {
			conn, err := tn.DialUser(t.Context(), user, port)
			if err != nil {
				if !errors.Is(err, ErrTooManyStreams) {
					t.Fatal(err)
				}
				break
			}
			conns[user] = append(conns[user], conn)
			got++
		}
		if got != want {
			t.Fatalf("%s got %d connections, want %d", user, got, want)
		}
	}
	open("ada", 20, 20)
	open("bob", 19, 19)
	// Forwards and previews get what a user with many connections does.
	forward, err := tn.DialForward(t.Context(), "localhost", 80)
	if err != nil {
		t.Fatalf("a forward beside 39 connections: %v", err)
	}
	others := func(what string) {
		t.Helper()
		if _, err := tn.DialPreview(t.Context(), 80, false); !errors.Is(err, ErrTooManyStreams) {
			t.Errorf("a preview %s = %v", what, err)
		}
		if _, err := tn.DialForward(t.Context(), "localhost", 80); !errors.Is(err, ErrTooManyStreams) {
			t.Errorf("a forward %s = %v", what, err)
		}
	}
	others("beside a forward and 39 connections")
	_ = forward.Close()
	eventually(t, func() bool { return len(tn.slots) == 39 })
	preview, err := tn.DialPreview(t.Context(), 80, false)
	if err != nil {
		t.Fatalf("a preview beside 39 connections: %v", err)
	}
	others("beside a preview and 39 connections")
	_ = preview.Close()
	eventually(t, func() bool { return len(tn.slots) == 39 })
	open("bob", 1, 1)
	// 40 are open: whoever has 4 gets no more, whoever has fewer does.
	open("bob", 1, 0)
	open("cat", 20, 4)
	open("dan", 1, 1)
	// The rest fill up with few each, but for what is kept.
	for i, want := range []int{4, 4, 3} {
		open("user"+strconv.Itoa(i), 20, want)
	}
	if n := len(tn.slots); n != MaxStreams-keptStreams {
		t.Fatalf("%d streams are open", n)
	}
	open("eve", 1, 0)
	others("on a full tunnel")
	if err := tn.Refresh(t.Context()); err != nil {
		t.Errorf("a refresh = %v", err)
	}
	waitDone(t, refreshed, "the refresh")

	// One that closes makes room for a user with few, not for its own.
	_ = conns["ada"][0].Close()
	eventually(t, func() bool { return len(tn.slots) < MaxStreams-keptStreams })
	open("ada", 1, 0)
	open("eve", 1, 1)
	for _, list := range conns {
		for _, conn := range list {
			_ = conn.Close()
		}
	}
	eventuallyFree(t, tn)
	tn.taking.Lock()
	defer tn.taking.Unlock()
	if len(tn.users) != 0 {
		t.Errorf("users who left still count: %v", tn.users)
	}
}

// TestPublicPreviewsLeaveRoom: public previews stop before private ones,
// and one that was refused is told when a stream is gone.
func TestPublicPreviewsLeaveRoom(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	addr := answering(t, func(c *net.TCPConn) { _, _ = io.Copy(c, c); _ = c.Close() })
	go c.Serve(t.Context(), containerHandler{addr: addr})
	tn := e.waitTunnel(t, "vm1")
	var open []net.Conn
	fill := func(public bool) *CrowdedError {
		t.Helper()
		for {
			conn, err := tn.DialPreview(t.Context(), 80, public)
			if err != nil {
				crowded, ok := errors.AsType[*CrowdedError](err)
				if !ok || err.Error() != ErrTooManyStreams.Error() {
					t.Fatalf("a preview = %v", err)
				}
				return crowded
			}
			open = append(open, conn)
		}
	}
	crowded := fill(true)
	if n := len(open); n != MaxStreams-keptFromPublic {
		t.Errorf("%d public previews", n)
	}
	select {
	case <-crowded.Freed:
		t.Fatal("told of a stream that is still there")
	default:
	}
	_ = fill(false)
	if n := len(open); n != MaxStreams-keptFromOthers {
		t.Errorf("%d previews", n)
	}
	for _, conn := range open {
		_ = conn.Close()
	}
	waitDone(t, crowded.Freed, "a free stream")
	eventuallyFree(t, tn)
}

// TestGuestWhoHangsUp: a guest who connects and hangs up again and again
// while the agent makes their account takes no more than their share, and
// an account can still be ended.
func TestGuestWhoHangsUp(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	addr := answering(t, func(c *net.TCPConn) { _, _ = io.Copy(c, c); _ = c.Close() })
	h := slowGuests{containerHandler: containerHandler{addr: addr}, asked: make(chan struct{}), over: make(chan struct{})}
	go c.Serve(t.Context(), h)
	tn := e.waitTunnel(t, "vm1")
	port := echoServer(t)
	for user, n := range map[string]int{"ada": 20, "bob": 19} {
		for range n {
			if _, err := tn.DialUser(t.Context(), user, port); err != nil {
				t.Fatal(err)
			}
		}
	}
	made, refused := 0, 0
	for range 30 {
		ctx, hangUp := context.WithCancel(t.Context())
		got := make(chan error, 1)
		go func() {
			_, err := tn.Guest(ctx, GuestRequest{Login: "gus", User: "gus"})
			got <- err
		}()
		select {
		case <-h.asked:
			made++
			hangUp()
			if err := <-got; !errors.Is(err, context.Canceled) {
				t.Fatalf("a guest who hung up = %v", err)
			}
		case err := <-got:
			refused++
			if !errors.Is(err, ErrTooManyStreams) {
				t.Fatalf("a guest = %v", err)
			}
		}
		hangUp()
	}
	if made != fewConns || refused != 30-fewConns {
		t.Errorf("the agent was asked %d times, and %d were refused", made, refused)
	}
	if conn, err := tn.DialUser(t.Context(), "owner", port); err != nil {
		t.Errorf("the owner's connection = %v", err)
	} else {
		_ = conn.Close()
	}
	// The control server's own requests may take what nobody else does.
	for tn.takeSlot(1) {
		continue
	}
	if r, err := tn.Guest(t.Context(), GuestRequest{Login: "gus", Remove: true}); err != nil || r.Killed != 1 {
		t.Errorf("ending the account = %+v, %v", r, err)
	}
	close(h.over)
	eventually(t, func() bool {
		tn.taking.Lock()
		defer tn.taking.Unlock()
		return tn.users["gus"] == 0
	})
}

// slowGuests is an agent that makes accounts only once over closes,
// whoever hung up meanwhile, and ends them at once.
type slowGuests struct {
	containerHandler
	asked, over chan struct{}
}

func (h slowGuests) ServeStream(ctx context.Context, hdr Header, s *Stream) {
	if hdr.Type == TypeDial {
		LoopbackDialer{}.ServeStream(ctx, hdr, s)
		return
	}
	_ = s.Accept()
	defer func() { _ = s.Close() }()
	req, err := ReadGuestRequest(s)
	if err == nil && !req.Remove {
		h.asked <- struct{}{}
		<-h.over
	}
	_ = WriteGuestResult(s, GuestResult{OK: true, Killed: 1})
}
