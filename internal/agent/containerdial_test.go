package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/devcontainer"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

var dialContainerID = strings.Repeat("d1", 32)

// hostStreams records the dial streams passed on to the server's own
// loopback.
type hostStreams struct {
	mu   sync.Mutex
	hdrs []tunnel.Header
}

func (h *hostStreams) ServeStream(_ context.Context, hdr tunnel.Header, s *tunnel.Stream) {
	h.mu.Lock()
	h.hdrs = append(h.hdrs, hdr)
	h.mu.Unlock()
	s.Refuse("host")
}

func (h *hostStreams) seen() []tunnel.Header {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]tunnel.Header(nil), h.hdrs...)
}

// containerFixture is a containerStreams for uid 1000 with a record of
// rec (none when nil), a docker binary, and inspect answering answer.
type containerFixture struct {
	c       *containerStreams
	host    *hostStreams
	mu      sync.Mutex
	answers []string
	inspect [][]string
}

func newContainerFixture(t *testing.T, rec *devcontainer.Record, answers ...string) *containerFixture {
	t.Helper()
	dir := t.TempDir()
	if rec != nil {
		rec.UID = 1000
		b, err := devcontainer.Marshal(*rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(devcontainer.File(dir, 1000), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	docker := filepath.Join(t.TempDir(), "docker")
	exectest.Write(t, docker, "")
	f := &containerFixture{host: &hostStreams{}, answers: answers}
	f.c = &containerStreams{next: f.host, host: f.host, account: func() *gen.AgentAccount { return &gen.AgentAccount{Uid: 1000} },
		dir: dir, trusted: func(os.FileInfo) bool { return true }, docker: []string{filepath.Join(dir, "missing"), docker},
		inspect: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.inspect = append(f.inspect, args)
			if len(f.answers) == 0 {
				return nil, devcontainer.ErrNoContainer
			}
			a := f.answers[0]
			if len(f.answers) > 1 {
				f.answers = f.answers[1:]
			}
			switch a {
			case "gone":
				return nil, devcontainer.ErrNoContainer
			case "error":
				return nil, errors.New("exit status 1")
			}
			return []byte(a), nil
		}}
	return f
}

// serve serves a stream with hdr and returns its reply and the stream's
// other end.
func (f *containerFixture) serve(t *testing.T, hdr tunnel.Header) (tunnel.Reply, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	go f.c.ServeStream(t.Context(), hdr, &tunnel.Stream{Conn: a})
	var rep tunnel.Reply
	if err := frames(b)(&rep); err != nil {
		t.Fatal(err)
	}
	return rep, b
}

func dialHeader(port int, fallback bool) tunnel.Header {
	return tunnel.Header{Type: tunnel.TypeContainer, Port: port, Fallback: fallback}
}

// here is a netnsDialer that dials in the test's own network, once the
// check passes, and notes the process it was to enter.
func (f *containerFixture) here(entered *[]int) netnsDialer {
	return func(_ context.Context, pid int, check func() error, dial func() (net.Conn, error)) (net.Conn, error) {
		if err := check(); err != nil {
			return nil, err
		}
		f.mu.Lock()
		*entered = append(*entered, pid)
		f.mu.Unlock()
		return dial()
	}
}

// never is a netnsDialer that fails the test when the check passes.
func never(t *testing.T) netnsDialer {
	return func(_ context.Context, _ int, check func() error, _ func() (net.Conn, error)) (net.Conn, error) {
		if err := check(); err != nil {
			return nil, err
		}
		t.Error("entered a container")
		return nil, errors.New("no")
	}
}

// listenOn answers with greeting on addr, or skips the test when the
// machine hasn't the address, and returns its port.
func listenOn(t *testing.T, addr, greeting string) int {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT) {
		t.Skipf("no %s here", addr)
	} else if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, greeting)
			_ = c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// refusedPort returns a port of 127.0.0.1 that refuses connections until
// the test ends: it is the near end of an open one, so no other test's
// listener gets it meanwhile.
func refusedPort(t *testing.T) int {
	t.Helper()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", listenOn(t, "127.0.0.1:0", "")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.LocalAddr().(*net.TCPAddr).Port
}

func liveRecord() *devcontainer.Record {
	return &devcontainer.Record{Container: dialContainerID[:12], RemoteUser: "vscode", Workspace: "/w"}
}

const liveState = " true false false 4242\n"

func TestContainerStreamsDialInTheContainer(t *testing.T) {
	t.Parallel()
	f := newContainerFixture(t, liveRecord(), dialContainerID+liveState)
	var entered []int
	f.c.inNetns = f.here(&entered)
	port := listenOn(t, "127.0.0.1:0", "container")
	rep, conn := f.serve(t, dialHeader(port, false))
	if !rep.OK {
		t.Fatalf("reply = %+v", rep)
	}
	if b, err := io.ReadAll(conn); err != nil || string(b) != "container" {
		t.Errorf("relayed %q, %v", b, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(entered, []int{4242}) {
		t.Errorf("entered %d", entered)
	}
	// The record's container is inspected before the dial and again once
	// its namespace is open, by name, never through a shell.
	want := "--config " + devcontainer.DockerConfigDir + " --host " + devcontainer.DockerSocket + " inspect --type container"
	if len(f.inspect) != 2 || !strings.HasPrefix(strings.Join(f.inspect[0], " "), want) ||
		!slices.Equal(f.inspect[0], f.inspect[1]) || f.inspect[0][len(f.inspect[0])-1] != dialContainerID[:12] {
		t.Errorf("inspected %q", f.inspect)
	}
	if len(f.host.seen()) != 0 {
		t.Errorf("passed on %+v", f.host.seen())
	}
}

// TestContainerStreamsTheAddress: a service that listens on ::1 alone is
// reached there and as localhost, a preview's address, but not at
// 127.0.0.1.
func TestContainerStreamsTheAddress(t *testing.T) {
	t.Parallel()
	f := newContainerFixture(t, liveRecord(), dialContainerID+liveState)
	var entered []int
	f.c.inNetns = f.here(&entered)
	port := listenOn(t, fmt.Sprintf("[::1]:%d", refusedPort(t)), "six")
	for host, ok := range map[string]bool{"::1": true, "localhost": true, "": true, "127.0.0.1": false} {
		for _, fallback := range []bool{false, true} {
			h := dialHeader(port, fallback)
			h.Host = host
			rep, conn := f.serve(t, h)
			if rep.OK != ok {
				t.Errorf("%q: reply = %+v", host, rep)
				continue
			}
			if !ok {
				continue
			}
			if b, _ := io.ReadAll(conn); string(b) != "six" {
				t.Errorf("%q: read %q", host, b)
			}
		}
	}
	// Only the loopback, and only a port.
	for _, h := range []tunnel.Header{{Type: tunnel.TypeContainer, Host: "10.0.0.5", Port: port},
		{Type: tunnel.TypeContainer, Host: "127.0.0.2", Port: port}, dialHeader(0, true), dialHeader(65536, false)} {
		if rep, _ := f.serve(t, h); rep.OK || !strings.Contains(rep.Error, "loopback") {
			t.Errorf("%+v: reply = %+v", h, rep)
		}
	}
}

// TestContainerStreamsWithoutOne: without a devcontainer sessions could
// enter, a forward is told so and a preview goes to the server.
func TestContainerStreamsWithoutOne(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		rec     *devcontainer.Record
		answer  string
		account *gen.AgentAccount
		// asks is how often docker is asked: only about a container a
		// record names.
		asks int
	}{
		"no record":    {answer: dialContainerID + liveState},
		"failed build": {rec: &devcontainer.Record{Error: "its build failed"}, answer: dialContainerID + liveState},
		"stopped":      {rec: liveRecord(), answer: dialContainerID + " false false false 0", asks: 1},
		"removed":      {rec: liveRecord(), answer: "gone", asks: 1},
		"paused":       {rec: liveRecord(), answer: dialContainerID + " true true false 1", asks: 1},
		"another":      {rec: liveRecord(), answer: strings.Repeat("ee", 32) + " true false false 1", asks: 1},
		"no account":   {rec: liveRecord(), answer: dialContainerID + liveState, account: &gen.AgentAccount{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newContainerFixture(t, tc.rec, tc.answer)
			if tc.account != nil {
				f.c.account = func() *gen.AgentAccount { return tc.account }
			}
			f.c.inNetns = never(t)
			if rep, _ := f.serve(t, dialHeader(22, false)); rep.Code != "no_container" || rep.OK {
				t.Errorf("a forward's reply = %+v", rep)
			}
			if len(f.inspect) != tc.asks {
				t.Errorf("inspected %q", f.inspect)
			}
			if got := f.host.seen(); len(got) != 0 {
				t.Errorf("a forward was passed on: %+v", got)
			}
			if rep, _ := f.serve(t, dialHeader(22, true)); rep.Error != "host" {
				t.Errorf("a preview's reply = %+v", rep)
			}
			if got := f.host.seen(); len(got) != 1 || got[0] != dialHeader(22, true) {
				t.Errorf("passed on %+v", got)
			}
		})
	}
	// Streams that aren't container streams pass on as they are.
	f := newContainerFixture(t, liveRecord(), dialContainerID+liveState)
	for _, hdr := range []tunnel.Header{{Type: tunnel.TypeDial, Port: 22}, {Type: tunnel.TypeSync}} {
		f.serve(t, hdr)
	}
	if got := f.host.seen(); len(got) != 2 || got[0].Port != 22 || got[1].Type != tunnel.TypeSync {
		t.Errorf("passed on %+v", got)
	}
}

// TestContainerStreamsRefuse: when it isn't known whether a devcontainer
// runs, or it changes, no stream goes to the server in its place, not
// even a preview's, and the reply says why.
func TestContainerStreamsRefuse(t *testing.T) {
	t.Parallel()
	state := func(pid int) string { return fmt.Sprintf("%s true false false %d", dialContainerID, pid) }
	for name, tc := range map[string]struct {
		answers []string
		set     func(*containerFixture)
		want    string
	}{
		"docker fails":  {answers: []string{"error"}, want: "docker didn't answer: exit status 1"},
		"garbled":       {answers: []string{"nonsense"}, want: "docker didn't answer"},
		"no process":    {answers: []string{state(0)}, want: "docker named no process of it"},
		"changed":       {answers: []string{state(10), state(11)}, want: "it changed while it was being entered"},
		"replaced":      {answers: []string{state(10), dialContainerID[:12] + strings.Repeat("0", 52) + " true false false 10"}, want: "it changed"},
		"stopped since": {answers: []string{state(10), "gone"}, want: "it stopped while it was being entered"},
		"fails since":   {answers: []string{state(10), "error"}, want: "docker didn't answer"},
		"no docker":     {set: func(f *containerFixture) { f.c.docker = []string{} }, want: "the docker CLI isn't installed"},
		"untrusted": {set: func(f *containerFixture) { f.c.trusted = func(os.FileInfo) bool { return false } },
			want: "isn't one root keeps"},
		"no plan yet": {set: func(f *containerFixture) { f.c.account = func() *gen.AgentAccount { return nil } },
			want: "hasn't read its plan yet"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newContainerFixture(t, liveRecord(), tc.answers...)
			if tc.set != nil {
				tc.set(f)
			}
			f.c.inNetns = never(t)
			answers := f.answers
			for _, fallback := range []bool{false, true} {
				f.answers = answers
				if rep, _ := f.serve(t, dialHeader(3000, fallback)); rep.OK || rep.Code != "refused" || !strings.Contains(rep.Error, tc.want) {
					t.Errorf("fallback %v: reply = %+v", fallback, rep)
				}
			}
			if got := f.host.seen(); len(got) != 0 {
				t.Errorf("passed on %+v", got)
			}
		})
	}
	// Without a record, a server whose plan isn't read has none.
	f := newContainerFixture(t, nil)
	f.c.account = func() *gen.AgentAccount { return nil }
	if rep, _ := f.serve(t, dialHeader(3000, false)); rep.Code != "no_container" {
		t.Errorf("no plan and no record: reply = %+v", rep)
	}
	// Nothing listening in the container: refused, or for a preview the
	// server's own port. Another failure to connect is refused.
	for _, tc := range []struct {
		err      error
		fallback bool
		want     string
	}{
		{syscall.ECONNREFUSED, false, "nothing in the devcontainer listens on port 3000"},
		{syscall.ECONNREFUSED, true, "host"},
		{syscall.ETIMEDOUT, true, "can't be reached"},
	} {
		f = newContainerFixture(t, liveRecord(), state(10))
		f.c.inNetns = func(context.Context, int, func() error, func() (net.Conn, error)) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", tc.err)}
		}
		if rep, _ := f.serve(t, dialHeader(3000, tc.fallback)); rep.OK || !strings.Contains(rep.Error, tc.want) {
			t.Errorf("%v, fallback %v: reply = %+v", tc.err, tc.fallback, rep)
		}
	}
}

// TestDialGivenUpOnDuringTheCheck: a dial whose stream ends while its
// container is checked again returns at once, and the check, which goes
// on, shares nothing with it.
func TestDialGivenUpOnDuringTheCheck(t *testing.T) {
	t.Parallel()
	f := newContainerFixture(t, liveRecord(), dialContainerID+liveState, "gone")
	ctx, cancel := context.WithCancel(t.Context())
	checked := make(chan error, 1)
	f.c.inNetns = func(ctx context.Context, _ int, check func() error, _ func() (net.Conn, error)) (net.Conn, error) {
		cancel()
		go func() { checked <- check() }()
		return nil, ctx.Err()
	}
	if _, err := f.c.dial(ctx, []string{"127.0.0.1"}, 80); !errors.Is(err, context.Canceled) {
		t.Errorf("dial = %v", err)
	}
	if err := <-checked; err == nil {
		t.Error("the check passed")
	}
}

// TestContainerDialsAreNotTheGateways: only the gateway's own dials are
// noted as its connections to sshd, so a direct connection made through
// a preview's fallback, or in the container, isn't taken for one and
// ends with direct access (§7.12).
func TestContainerDialsAreNotTheGateways(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	port := ln.Addr().(*net.TCPAddr).Port
	var mu sync.Mutex
	dialed := map[string]bool{}
	gateway := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err == nil {
			mu.Lock()
			defer mu.Unlock()
			dialed[c.LocalAddr().String()] = true
		}
		return c, err
	}
	f := newContainerFixture(t, liveRecord(), dialContainerID+liveState)
	streams := newStreams(nil, gateway, f.c.account)
	f.c.next, f.c.host = streams.next, streams.host
	var entered []int
	f.c.inNetns = f.here(&entered)
	for name, tc := range map[string]struct {
		hdr     tunnel.Header
		noted   bool
		another netnsDialer
	}{
		"gateway":   {hdr: tunnel.Header{Type: tunnel.TypeDial, Port: port}, noted: true},
		"container": {hdr: dialHeader(port, false)},
		"fallback": {hdr: dialHeader(port, true), another: func(context.Context, int, func() error, func() (net.Conn, error)) (net.Conn, error) {
			return nil, syscall.ECONNREFUSED
		}},
	} {
		if tc.another != nil {
			f.c.inNetns = tc.another
		} else {
			f.c.inNetns = f.here(&entered)
		}
		rep, conn := f.serve(t, tc.hdr)
		if !rep.OK {
			t.Fatalf("%s: reply = %+v", name, rep)
		}
		c, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		if got := dialed[c.RemoteAddr().String()]; got != tc.noted {
			t.Errorf("%s: noted = %v", name, got)
		}
		mu.Unlock()
		_, _ = c.Close(), conn.Close()
	}
	own := &hostStreams{}
	if s := newStreams(own, gateway, nil); s.next != own || s.host != own {
		t.Error("an agent's own stream handler isn't used")
	}
}

// TestSharedCheck: dials that arrive together ask Docker once, while a
// fresh question is never answered by one asked before it.
func TestSharedCheck(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var s sharedCheck
		asked := 0
		answer := make(chan struct{})
		ask := func(context.Context) (containerProcess, error) {
			asked++
			n := asked
			<-answer
			return containerProcess{pid: n}, nil
		}
		dial := func(fresh bool, want int) {
			go func() {
				if p, err := s.do(t.Context(), fresh, ask); err != nil || p.pid != want {
					t.Errorf("fresh %v = %+v, %v; want %d", fresh, p, err, want)
				}
			}()
			synctest.Wait()
		}
		for range 20 {
			dial(false, 1)
		}
		for range 20 {
			dial(true, 2)
		}
		// One whose stream ended doesn't wait.
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := s.do(ctx, false, ask); !errors.Is(err, context.Canceled) {
			t.Errorf("a canceled dial = %v", err)
		}
		answer <- struct{}{}
		synctest.Wait()
		answer <- struct{}{}
		synctest.Wait()
		if asked != 2 || s.now != nil {
			t.Errorf("docker was asked %d times", asked)
		}
	})
}

// TestSharedCheckAsksAnew: a dial that comes after an answer never gets
// that one.
func TestSharedCheckAsksAnew(t *testing.T) {
	t.Parallel()
	var s sharedCheck
	asked := 0
	ask := func(context.Context) (containerProcess, error) {
		asked++
		return containerProcess{pid: asked}, nil
	}
	for i := range 20000 {
		if p, err := s.do(t.Context(), i%2 == 0, ask); err != nil || p.pid != i+1 {
			t.Fatalf("question %d = %+v, %v", i+1, p, err)
		}
	}
}
