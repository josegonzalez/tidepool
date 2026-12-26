package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// netnsHelper marks the test binary run as TestNetnsHelper's listener.
const netnsHelper = "TIDEPOOL_TEST_NETNS_HELPER"

// TestNetnsHelper isn't a test of its own: in a network namespace made
// for it by TestNetnsDial, it brings the loopback up and answers there
// until its stdin ends.
func TestNetnsHelper(t *testing.T) {
	if os.Getenv(netnsHelper) == "" {
		t.Skip("run by TestNetnsDial")
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	ifr, _ := unix.NewIfreq("lo")
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	lns := []net.Listener{ln}
	if six, err := net.Listen("tcp", net.JoinHostPort("::1", port)); err == nil {
		lns = append(lns, six)
	}
	for _, ln := range lns {
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = io.WriteString(c, "inside")
				_ = c.Close()
			}
		}()
	}
	fmt.Println("listening", ln.Addr())
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// TestOffMain: nothing runs on the process's first thread, also when many
// ask at once.
func TestOffMain(t *testing.T) {
	t.Parallel()
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			if err := offMain(func() error {
				if unix.Gettid() == unix.Getpid() {
					return errors.New("on the first thread")
				}
				return nil
			}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

// TestNetnsDial: a dial reaches a port on another network namespace's
// loopback, which the caller's own doesn't have, only once its check
// passes, and leaves the caller's threads in their own namespace.
func TestNetnsDial(t *testing.T) {
	t.Parallel()
	cmd := exec.Command(os.Args[0], "-test.run=^TestNetnsHelper$") // #nosec G204 -- the test's own binary.
	cmd.Env = append(os.Environ(), netnsHelper+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); errors.Is(err, fs.ErrPermission) {
		t.Skip("making a network namespace needs root")
	} else if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close(); _ = cmd.Wait() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	addr, ok := strings.CutPrefix(strings.TrimSpace(line), "listening ")
	if !ok {
		t.Fatalf("the helper printed %q, %v", line, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	own, _ := os.Readlink("/proc/self/ns/net")

	pass := func() error { return nil }
	to := func(addr string) func() (net.Conn, error) {
		return func() (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) }
	}
	changed := errors.New("changed")
	if _, err := netnsDial(ctx, cmd.Process.Pid, func() error { return changed }, to(addr)); !errors.Is(err, changed) {
		t.Errorf("a failed check = %v", err)
	}
	for range 20 {
		c, err := netnsDial(ctx, cmd.Process.Pid, pass, to(addr))
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(c); err != nil || string(b) != "inside" {
			t.Errorf("read %q, %v", b, err)
		}
		_ = c.Close()
	}
	if _, err := netnsDial(ctx, cmd.Process.Pid, pass, to("127.0.0.1:1")); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("nothing listening = %v", err)
	}
	// A dial given up on while its container is checked still enters the
	// namespace it opened, and the connection it makes is closed.
	inside, _ := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", cmd.Process.Pid))
	gone, giveUp := context.WithCancel(ctx)
	left, entered := make(chan struct{}), make(chan string, 1)
	late, other := net.Pipe()
	_, err = netnsDial(gone, cmd.Process.Pid, func() error { giveUp(); <-left; return nil }, func() (net.Conn, error) {
		ns, _ := os.Readlink(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
		entered <- ns
		return late, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("a dial given up on = %v", err)
	}
	close(left)
	if ns := <-entered; ns != inside {
		t.Errorf("a dial given up on entered %s, not %s", ns, inside)
	}
	if _, err := other.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("its connection wasn't closed: %v", err)
	}
	if c, err := net.Dial("tcp", addr); err == nil {
		_ = c.Close()
		t.Error("the port answers in the caller's own namespace")
	}
	tasks, _ := os.ReadDir("/proc/self/task")
	for _, task := range tasks {
		if ns, err := os.Readlink("/proc/self/task/" + task.Name() + "/ns/net"); err == nil && ns != own {
			t.Errorf("thread %s was left in %s", task.Name(), ns)
		}
	}
	if _, err := netnsDial(ctx, 1<<30, pass, to(addr)); err == nil {
		t.Error("dialed in a process that doesn't exist")
	}
}
