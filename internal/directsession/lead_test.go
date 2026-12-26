package directsession

import (
	"bytes"
	"context"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/devcontainer"
	"github.com/josegonzalez/tidepool/internal/exectest"
)

// runningDocker is a docker whose exec runs the program itself, on this
// machine, with a workspace that isn't there.
const runningDocker = `#!/bin/sh
while [ "$1" != -- ]; do shift; done
shift 2
exec "$@"
`

// leadSession is a session in a devcontainer without a terminal, of the
// login shell or, direct, of the recorder, and its user's ends of it.
type leadSession struct {
	stdin  *os.File
	stdout *pipeReader
	stderr *pipeReader
	status chan int
	// recorded is what the agent was given as input, for a direct one.
	recorded func() string
}

func startLead(t *testing.T, direct bool, command string) *leadSession {
	t.Helper()
	docker := filepath.Join(t.TempDir(), "docker")
	exectest.Write(t, docker, runningDocker)
	c, _, _ := containerSetup(t, goodRecord(), map[string]string{"SSH_CONNECTION": "x"})
	h := newHarness(t, 1000)
	s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": command, "SSH_CONNECTION": "x"})
	s.o.DevcontainerDir, s.o.trusted, s.o.Inspect, s.o.DockerPaths = c.DevcontainerDir, c.trusted, c.Inspect, []string{docker}
	l := &leadSession{stdin: s.stdin, stdout: s.stdout, stderr: s.stderr, status: make(chan int, 1)}
	go func() {
		if direct {
			l.status <- s.run()
			return
		}
		code := Shell(context.Background(), ShellOptions{Args: []string{"tidepool-shell", "-c", command}, Wrap: s.o})
		_ = s.o.Stdout.Close()
		_ = s.o.Stderr.Close()
		l.status <- code
	}()
	l.recorded = func() string {
		tap := <-h.taps.taps
		<-tap.closed
		_, _, in, _ := tap.saw()
		return in
	}
	return l
}

func (l *leadSession) wait(t *testing.T) int {
	t.Helper()
	select {
	case code := <-l.status:
		return code
	case <-time.After(30 * time.Second):
		t.Fatalf("the session hangs: stdout of %d bytes, stderr %q", len(l.stdout.String()), l.stderr.String())
		return 0
	}
}

// kinds runs f for the login shell's sessions and the recorder's.
func kinds(t *testing.T, f func(t *testing.T, direct bool)) {
	t.Helper()
	for name, direct := range map[string]bool{"gateway": false, "direct": true} {
		t.Run(name, func(t *testing.T) { t.Parallel(); f(t, direct) })
	}
}

// TestLeadInput: the command reads the user's input and its end, byte for
// byte, without the line that comes before it, which isn't recorded.
func TestLeadInput(t *testing.T) {
	t.Parallel()
	random := make([]byte, 3<<20+1)
	r := rand.NewChaCha8([32]byte{1})
	_, _ = r.Read(random)
	kinds(t, func(t *testing.T, direct bool) {
		for name, in := range map[string][]byte{"empty": nil, "a newline": []byte("\n"), "no newline": []byte("x"),
			"lines": []byte("\n\n a \\\n\x00b"), "large": random} {
			l := startLead(t, direct, "cat; echo ended >&2; exit 3")
			if _, err := l.stdin.Write(in); err != nil {
				t.Fatal(err)
			}
			_ = l.stdin.Close()
			if code := l.wait(t); code != 3 || l.stderr.String() != "ended\n" {
				t.Errorf("%s: code %d, stderr %q", name, code, l.stderr.String())
			}
			if out := l.stdout.String(); out != string(in) {
				t.Errorf("%s: %d bytes came out of %d", name, len(out), len(in))
			}
			if !direct {
				continue
			}
			if got := l.recorded(); got != string(in) {
				t.Errorf("%s: recorded %d bytes of %d", name, len(got), len(in))
			}
		}
	})
}

// TestLeadInputStaysOpen: a command that ends ends the session with its
// status, whether it read the input, stopped halfway or never did, while
// the user's side stays open and may still send.
func TestLeadInputStaysOpen(t *testing.T) {
	t.Parallel()
	kinds(t, func(t *testing.T, direct bool) {
		for command, want := range map[string]int{
			"exit 5":                                 5,
			"kill -TERM $$":                          128 + int(syscall.SIGTERM),
			"head -c 10 >/dev/null; exit 6":          6,
			"head -c 10 >/dev/null; kill -KILL $$":   128 + int(syscall.SIGKILL),
			"exec <&-; echo closed; sleep 0; exit 8": 8,
		} {
			for _, sends := range []bool{false, true} {
				if !sends && strings.HasPrefix(command, "head") {
					continue
				}
				l := startLead(t, direct, command)
				if sends {
					// More than every pipe on the way holds. It fails
					// once the test has closed the other side.
					go func() { _, _ = l.stdin.Write(make([]byte, 4<<20)) }()
				}
				if code := l.wait(t); code != want {
					t.Errorf("%q, sending %v: code %d, want %d, stderr %q", command, sends, code, want, l.stderr.String())
				}
			}
		}
	})
}

// TestLeadInputEndsAlone: the copying ends once docker has, even when the
// user goes on sending, and with the input.
func TestLeadInputEndsAlone(t *testing.T) {
	t.Parallel()
	in, user, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close(); _ = user.Close() }()
	docker, start, err := leadIn([]byte("\n"), in)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Dup(int(docker.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	child := os.NewFile(uintptr(fd), "docker")
	start(true)
	_, _ = user.WriteString("ab")
	got := make([]byte, 3)
	if _, err := io.ReadFull(child, got); err != nil || string(got) != "\nab" {
		t.Fatalf("read %q, %v", got, err)
	}
	_ = user.Close()
	if rest, err := io.ReadAll(child); err != nil || len(rest) != 0 {
		t.Errorf("then %q, %v", rest, err)
	}
	_ = child.Close()

	// docker that couldn't start leaves the input alone.
	in2, user2, _ := os.Pipe()
	defer func() { _ = in2.Close(); _ = user2.Close() }()
	r, start, err := leadIn([]byte("\n"), in2)
	if err != nil {
		t.Fatal(err)
	}
	start(false)
	if _, err := r.Read(got); err == nil {
		t.Error("the pipe is still open")
	}
	// Without a lead docker gets the input itself.
	if f, start, err := leadIn(nil, in2); f != in2 || err != nil {
		t.Errorf("%v, %v", f, err)
	} else {
		start(true)
	}
}

// TestLeadInEveryShell: the script reads one line and nothing after it,
// with each shell that is an image's /bin/sh and is here.
func TestLeadInEveryShell(t *testing.T) {
	t.Parallel()
	o, _, _ := containerSetup(t, goodRecord(), nil)
	p := devcontainer.Enter(context.Background(), o.devcontainerOptions(), devcontainer.Request{Kind: devcontainer.KindCommand, Command: "cat"})
	i := 0
	for i < len(p.Argv) && p.Argv[i] != "-c" {
		i++
	}
	for _, shell := range [][]string{{"sh"}, {"dash"}, {"bash", "--posix"}, {"busybox", "sh"}, {"mksh"}} {
		path, err := exec.LookPath(shell[0])
		if err != nil {
			continue
		}
		for _, in := range []string{"", "\n", "\nx", "a\nb\n", strings.Repeat("y\n", 100<<10)} {
			cmd := exec.Command(path, append(append([]string{}, shell[1:]...), p.Argv[i:]...)...) // #nosec G204 -- a shell of the test's.
			cmd.Stdin = io.MultiReader(bytes.NewReader(p.Lead), strings.NewReader(in))
			if out, err := cmd.Output(); err != nil || string(out) != in {
				t.Errorf("%s: %d bytes came out of %d, %v", shell[0], len(out), len(in), err)
			}
		}
	}
}
