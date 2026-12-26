package directsession

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// session is one Wrap run with pipes for its standard files.
type session struct {
	t              *testing.T
	o              WrapOptions
	stdin          *os.File
	stdout, stderr *pipeReader
}

// pipeReader collects what a pipe gets.
type pipeReader struct {
	mu   sync.Mutex
	b    strings.Builder
	done chan struct{}
	// wrote is signaled after each read.
	wrote chan struct{}
}

// waitFor waits until what was read holds sub, or the pipe ends.
func (p *pipeReader) waitFor(sub string) bool {
	for {
		p.mu.Lock()
		has := strings.Contains(p.b.String(), sub)
		p.mu.Unlock()
		if has {
			return true
		}
		select {
		case <-p.wrote:
		case <-p.done:
			p.mu.Lock()
			defer p.mu.Unlock()
			return strings.Contains(p.b.String(), sub)
		}
	}
}

func (p *pipeReader) String() string {
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.b.String()
}

func collect(r *os.File) *pipeReader {
	p := &pipeReader{done: make(chan struct{}), wrote: make(chan struct{}, 1)}
	go func() {
		defer close(p.done)
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			p.mu.Lock()
			p.b.Write(buf[:n])
			p.mu.Unlock()
			select {
			case p.wrote <- struct{}{}:
			default:
			}
			if err != nil {
				return
			}
		}
	}()
	return p
}

func newSession(t *testing.T, socket string, env map[string]string) *session {
	t.Helper()
	inR, inW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	t.Cleanup(func() { _ = inR.Close(); _ = inW.Close(); _ = outR.Close(); _ = errR.Close() })
	if env["SHELL"] == "" {
		env["SHELL"] = "/bin/sh"
	}
	s := &session{t: t, stdin: inW, stdout: collect(outR), stderr: collect(errR)}
	s.o = WrapOptions{Getenv: func(k string) string { return env[k] }, Environ: []string{"PATH=/usr/bin:/bin", "SSH_ORIGINAL_COMMAND=x"},
		Stdin: inR, Stdout: outW, Stderr: errW, Socket: socket, Shell: env["SHELL"]}
	return s
}

// run runs the session and closes the wrapper's ends of the pipes.
func (s *session) run() int {
	code := Wrap(context.Background(), s.o)
	_ = s.o.Stdout.Close()
	_ = s.o.Stderr.Close()
	return code
}

func TestWrapExec(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "echo out; echo err >&2; read x; echo got $x; exit 3",
		"SSH_CONNECTION": "203.0.113.5 50000 10.0.0.1 22"})
	_, _ = s.stdin.WriteString("hi\n")
	_ = s.stdin.Close()
	if code := s.run(); code != 3 {
		t.Fatalf("code = %d, stderr %q", code, s.stderr.String())
	}
	if s.stdout.String() != "out\ngot hi\n" || s.stderr.String() != "err\n" {
		t.Errorf("stdout %q stderr %q", s.stdout.String(), s.stderr.String())
	}
	tap := <-h.taps.taps
	if r := <-tap.closed; r != gateway.EndTarget {
		t.Errorf("reason = %q", r)
	}
	reqs, out, in, stderr := tap.saw()
	if strings.Join(reqs, ",") != "exec,exit-status" || out != "out\ngot hi\n" || in != "hi\n" || stderr != "err\n" ||
		tap.info.ClientIP != "203.0.113.5" {
		t.Errorf("tap saw %v %q %q %q %+v", reqs, out, in, stderr, tap.info)
	}
}

func TestWrapShellAndSignal(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	s := newSession(t, h.path, map[string]string{})
	_, _ = s.stdin.WriteString("echo shell; kill -9 $$\n")
	_ = s.stdin.Close()
	if code := s.run(); code != 128+9 {
		t.Fatalf("code = %d, stderr %q", code, s.stderr.String())
	}
	tap := <-h.taps.taps
	<-tap.closed
	if reqs, out, _, _ := tap.saw(); strings.Join(reqs, ",") != "shell,exit-signal" || out != "shell\n" {
		t.Errorf("tap saw %v %q", reqs, out)
	}
}

func TestWrapPTY(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	ptm, pts, err := OpenPTY()
	if err != nil {
		t.Skip("no pty:", err)
	}
	defer func() { _ = ptm.Close() }()
	s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "echo tty; exit 4", "TERM": "xterm"})
	s.o.Stdin, s.o.Stdout = pts, pts
	// A terminal's read isn't ended by closing it: chunks are read until
	// the output is seen.
	chunks := make(chan string, 64)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := ptm.Read(buf)
			if n > 0 {
				chunks <- string(buf[:n])
			}
			if err != nil {
				close(chunks)
				return
			}
		}
	}()
	code := Wrap(context.Background(), s.o)
	_ = s.o.Stderr.Close()
	if code != 4 {
		t.Fatalf("code = %d, stderr %q", code, s.stderr.String())
	}
	var got strings.Builder
	for c := range chunks {
		got.WriteString(c)
		if strings.Contains(got.String(), "tty") {
			break
		}
	}
	if !strings.Contains(got.String(), "tty") {
		t.Errorf("terminal = %q", got.String())
	}
	tap := <-h.taps.taps
	<-tap.closed
	if reqs, out, _, _ := tap.saw(); len(reqs) < 3 || reqs[0] != "pty-req" || reqs[1] != "exec" || !strings.Contains(out, "tty") {
		t.Errorf("tap saw %v %q", reqs, out)
	}
}

// TestWrapLongCommand: a command as long as sshd passes on runs, whatever
// it looks like as JSON, and a longer one is refused at once.
func TestWrapLongCommand(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]string{"plain": "x", "escaped": ">", "control": "\x01", "not UTF-8": "\xff"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, 1000)
			// As long as it gets with the variable's name on Linux.
			cmd := "echo ran #"
			cmd += strings.Repeat(c, MaxCommand-len("SSH_ORIGINAL_COMMAND=")-1-len(cmd))
			s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": cmd})
			if code := s.run(); code != 0 || s.stdout.String() != "ran\n" {
				t.Fatalf("code = %d, stdout %q, stderr %.200q", code, s.stdout.String(), s.stderr.String())
			}
			tap := <-h.taps.taps
			<-tap.closed
			// What isn't valid UTF-8 is recorded as U+FFFD, byte for byte.
			if tap.command != string([]rune(cmd)) {
				t.Errorf("the agent saw %d bytes of the command, want %d", len(tap.command), len(cmd))
			}

			s = newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "echo ran #" + strings.Repeat(c, MaxCommand)})
			if code := s.run(); code != 1 || !strings.Contains(s.stderr.String(), "at most 128 KiB") || s.stdout.String() != "" {
				t.Errorf("too long: code = %d, stdout %q, stderr %.200q", code, s.stdout.String(), s.stderr.String())
			}
		})
	}
}

func TestWrapRefused(t *testing.T) {
	t.Parallel()
	s := newSession(t, filepath.Join(socketDir(t), "none.sock"), map[string]string{})
	if code := s.run(); code != 1 || !strings.Contains(s.stderr.String(), "isn't running") {
		t.Errorf("no agent: %d %q", code, s.stderr.String())
	}
	h := newHarness(t, 1001)
	s = newSession(t, h.path, map[string]string{})
	if code := s.run(); code != 1 || !strings.Contains(s.stderr.String(), "no direct access") {
		t.Errorf("refused: %d %q", code, s.stderr.String())
	}
	// A program that can't start.
	h = newHarness(t, 1000)
	s = newSession(t, h.path, map[string]string{"SHELL": "/nonexistent/sh"})
	if code := s.run(); code != 1 || !strings.Contains(s.stderr.String(), "couldn't start") {
		t.Errorf("no shell: %d %q", code, s.stderr.String())
	}
	<-(<-h.taps.taps).closed
}

func TestWrapEndedByAgent(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "read x"})
	done := make(chan int)
	go func() { done <- s.run() }()
	tap := <-h.taps.taps
	for h.srv.End(1000, "access went away") == 0 {
		// The session is accepted just after its tap opens.
		select {
		case code := <-done:
			t.Fatalf("ended early: %d", code)
		default:
		}
	}
	if code := <-done; code != 1 || !strings.Contains(s.stderr.String(), "access went away") {
		t.Errorf("ended: %d %q", code, s.stderr.String())
	}
	if r := <-tap.closed; r != EndedReason {
		t.Errorf("reason = %q", r)
	}
	_ = s.stdin.Close()
}

func TestWrapSFTP(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	dir := t.TempDir()
	server := filepath.Join(dir, "sftp-server")
	exectest.Write(t, server, "#!/bin/sh\necho sftp $0\n")
	s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "internal-sftp"})
	s.o.SFTPServers = []string{filepath.Join(dir, "missing"), server}
	_ = s.stdin.Close()
	if code := s.run(); code != 0 || s.stdout.String() != "sftp "+server+"\n" {
		t.Errorf("sftp: %d %q %q", code, s.stdout.String(), s.stderr.String())
	}
	tap := <-h.taps.taps
	<-tap.closed
	if reqs, _, _, _ := tap.saw(); reqs[0] != "subsystem" {
		t.Errorf("requests = %v", reqs)
	}
	s = newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "internal-sftp"})
	s.o.SFTPServers = []string{}
	if code := s.run(); code != 1 || !strings.Contains(s.stderr.String(), "no sftp-server") {
		t.Errorf("none: %d %q", code, s.stderr.String())
	}
	// Only the paths sshd may name are the subsystem, with their
	// arguments; sshd's configuration names one more, through an include.
	conf := filepath.Join(dir, "sshd_config")
	drop := filepath.Join(dir, "conf.d")
	_ = os.MkdirAll(drop, 0o755)
	_ = os.WriteFile(conf, []byte("# comment\n\nInclude "+drop+"/*.conf\nSubsystem sftp /ignored\n"), 0o644)
	_ = os.WriteFile(filepath.Join(drop, "a.conf"), []byte("Port 22\nSubsystem sftp /opt/ssh/sftp-server -l INFO\n"), 0o644)
	w := &wrapper{o: WrapOptions{SFTPServers: defaultSFTPServers, SSHDConfig: conf}}
	for cmd, want := range map[string]string{
		"/usr/lib/openssh/sftp-server -l INFO": "/usr/lib/openssh/sftp-server -l INFO",
		"/opt/ssh/sftp-server -f AUTH":         "/opt/ssh/sftp-server -f AUTH",
		"/x/sftp-server":                       "", "sftp-server": "", "/usr/lib/openssh/sftp-server; rm -rf /": "",
		"": "", "ls": "", "/ignored": ""} {
		argv, ok, _ := w.sftp(cmd)
		got := ""
		if ok {
			got = strings.Join(argv[1:], " ")
		}
		if got != want {
			t.Errorf("sftp(%q) = %q, want %q", cmd, got, want)
		}
	}
	// What follows a Match isn't every connection's.
	_ = os.WriteFile(conf, []byte("Match User x\nSubsystem sftp /m/sftp-server\n"), 0o644)
	if s := sftpSubsystem(conf); s != "" {
		t.Errorf("subsystem after Match = %q", s)
	}
	if s := sftpSubsystem(filepath.Join(dir, "none")); s != "" {
		t.Errorf("no config = %q", s)
	}
	// An include loop ends.
	loop := filepath.Join(dir, "loop.conf")
	_ = os.WriteFile(loop, []byte("Include "+loop+"\n"), 0o644)
	if s := sftpSubsystem(loop); s != "" {
		t.Errorf("loop = %q", s)
	}
	// A relative include is under /etc/ssh.
	_ = os.WriteFile(conf, []byte("Include nonexistent-tidepool-test/*.conf\n"), 0o644)
	if s := sftpSubsystem(conf); s != "" {
		t.Errorf("relative = %q", s)
	}
}

func TestWrapKey(t *testing.T) {
	t.Parallel()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	path := filepath.Join(t.TempDir(), "auth")
	_ = os.WriteFile(path, []byte("password\npublickey nope\npublickey "+string(ssh.MarshalAuthorizedKey(k))), 0o600)
	env := map[string]string{"SSH_USER_AUTH": path}
	w := &wrapper{o: WrapOptions{Getenv: func(k string) string { return env[k] }}}
	if got := w.key(); got != ssh.FingerprintSHA256(k) {
		t.Errorf("key = %q", got)
	}
	env["SSH_USER_AUTH"] = path + ".missing"
	if w.key() != "" {
		t.Error("a missing file has a key")
	}
	_ = os.WriteFile(path, []byte("password\n"), 0o600)
	env["SSH_USER_AUTH"] = path
	if w.key() != "" {
		t.Error("no publickey line has a key")
	}
	env["SSH_USER_AUTH"] = ""
	if w.key() != "" {
		t.Error("no file has a key")
	}
	w.o.Mosh, env[keyEnv] = true, "SHA256:x"
	if w.key() != "SHA256:x" {
		t.Error("a mosh session's key isn't its bootstrap's")
	}
	if clientAddr("") != "" {
		t.Error("an empty SSH_CONNECTION has an address")
	}
}

func TestWrapMosh(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fake := filepath.Join(dir, "mosh-server")
	exectest.Write(t, fake, "#!/bin/sh\necho \"$@\"\necho key=$"+keyEnv+"\nexit 5\n")
	s := newSession(t, "", map[string]string{"SSH_ORIGINAL_COMMAND": "mosh-server new -s -c 256 -l LANG=C.UTF-8 -- htop"})
	s.o.MoshServers, s.o.Self = []string{fake}, "/usr/local/bin/tidepool"
	if code := s.run(); code != 5 {
		t.Fatalf("code = %d %q", code, s.stderr.String())
	}
	if got := s.stdout.String(); got != "new -c 256 -l LANG=C.UTF-8 -- /usr/local/bin/tidepool session-record --mosh -- 'htop'\nkey=\n" {
		t.Errorf("mosh-server ran with %q", got)
	}
	s = newSession(t, "", map[string]string{"SSH_ORIGINAL_COMMAND": "mosh-server new -x"})
	if code := s.run(); code != 1 || !strings.HasPrefix(s.stderr.String(), "tidepool: ") {
		t.Errorf("bad bootstrap: %d %q", code, s.stderr.String())
	}
	s = newSession(t, "", map[string]string{"SSH_ORIGINAL_COMMAND": "mosh-server new"})
	s.o.MoshServers = []string{filepath.Join(dir, "missing")}
	if code := s.run(); code != 1 || !strings.Contains(s.stderr.String(), "isn't installed") {
		t.Errorf("no mosh-server: %d %q", code, s.stderr.String())
	}
	ok := filepath.Join(dir, "ok")
	exectest.Write(t, ok, "#!/bin/sh\nexit 0\n")
	s = newSession(t, "", map[string]string{"SSH_ORIGINAL_COMMAND": "mosh-server new"})
	s.o.MoshServers = []string{ok}
	if code := s.run(); code != 0 {
		t.Errorf("mosh-server = %d %q", code, s.stderr.String())
	}
	notExec := filepath.Join(dir, "notexec")
	exectest.Write(t, notExec, "#!/nonexistent/interp\n")
	s = newSession(t, "", map[string]string{"SSH_ORIGINAL_COMMAND": "mosh-server new"})
	s.o.MoshServers = []string{notExec}
	if code := s.run(); code != 1 || !strings.Contains(s.stderr.String(), "couldn't start") {
		t.Errorf("broken mosh-server: %d %q", code, s.stderr.String())
	}
}

func TestWrapMoshSession(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	s := newSession(t, h.path, map[string]string{keyEnv: "SHA256:k"})
	s.o.Mosh, s.o.Command = true, []string{"echo", "m"}
	_ = s.stdin.Close()
	if code := s.run(); code != 0 || s.stdout.String() != "m\n" {
		t.Errorf("mosh session: %d %q %q", code, s.stdout.String(), s.stderr.String())
	}
	tap := <-h.taps.taps
	<-tap.closed
	if !tap.info.Mosh || tap.info.Key != "SHA256:k" {
		t.Errorf("info = %+v", tap.info)
	}
}

func TestWrapAgentGone(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "read x"})
	done := make(chan int)
	go func() { done <- s.run() }()
	tap := <-h.taps.taps
	// The agent stops: its side of every session closes.
	for {
		h.srv.mu.Lock()
		n := 0
		for c, l := range h.srv.conns {
			l.mu.Lock()
			if l.started {
				_ = c.Close()
				n++
			}
			l.mu.Unlock()
		}
		h.srv.mu.Unlock()
		if n > 0 {
			break
		}
	}
	if code := <-done; code != 1 || !strings.Contains(s.stderr.String(), "stopped") {
		t.Errorf("agent gone: %d %q", code, s.stderr.String())
	}
	<-tap.closed
	_ = s.stdin.Close()
	_, _ = io.Copy(io.Discard, strings.NewReader(""))
}
