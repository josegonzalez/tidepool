package directsession

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/devcontainer"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/mosh"
)

// WrapOptions configures Wrap.
type WrapOptions struct {
	// Mosh is set when mosh-server runs the wrapper in its terminal, for
	// a direct mosh session's shell, or Command when it has one.
	Mosh    bool
	Command []string
	// Lease is set for a direct login to a registered host (§7.35.4), whose
	// accounts keep the login shells they have there: the session runs the
	// one sshd names in SHELL, and never enters a devcontainer.
	Lease string
	// Getenv reads the environment; os.Getenv when nil. sshd sets
	// SSH_ORIGINAL_COMMAND to what the client asked for, and
	// SSH_CONNECTION, SSH_TTY and SSH_USER_AUTH.
	Getenv func(string) string
	// Environ is the environment the session's process gets, without
	// SSH_ORIGINAL_COMMAND; os.Environ when nil. Its SHELL is the
	// account's shell.
	Environ []string
	Stdin   *os.File
	Stdout  *os.File
	Stderr  *os.File
	// Socket is the agent's socket; SocketPath when empty.
	Socket string
	// Self is the Tidepool binary, which mosh-server runs for a mosh
	// session; os.Executable when empty.
	Self string
	// Shell is the account's shell, which the session runs; read from
	// ShellFile when empty. The account's login shell is Tidepool's
	// (ShellPath), so $SHELL is never read.
	Shell string
	// ShellFile names the server's default shell (ShellFile when empty),
	// and ShellsDir holds each account's own (ShellsDir when empty), a
	// file named by its uid, read first. Each is read only when root
	// owns it and only root may write it.
	ShellFile string
	ShellsDir string
	// SecretEnvDir holds each account's secret variables (§7.19), which
	// the session's process gets; SecretEnvDir when empty.
	SecretEnvDir string
	// trusted reports whether a file or a folder is one only root may
	// change; rootOnly when nil.
	trusted func(os.FileInfo) bool
	// MoshServers are where mosh-server may be, by absolute path, so
	// what the session's environment says can't change it;
	// defaultMoshServers when nil.
	MoshServers []string
	// SFTPServers are where sftp-server may be, for a client that asks
	// for sshd's internal-sftp, and paths sshd may name for its sftp
	// subsystem; defaultSFTPServers when nil.
	SFTPServers []string
	// SSHDConfig is sshd's configuration, read for the path of its sftp
	// subsystem; /etc/ssh/sshd_config when empty.
	SSHDConfig string
	Clock      clock.Clock
	// DevcontainerDir holds the accounts' devcontainer records
	// (devcontainer.Dir when empty), DockerPaths where the docker CLI may
	// be (devcontainer.DockerPaths when nil), Inspect runs docker and
	// returns its stdout (devcontainer.RunDocker when nil), and
	// DockerConfigDir is its configuration (devcontainer.DockerConfigDir
	// when empty): a session enters the account's running devcontainer
	// (container.go).
	DevcontainerDir string
	DockerPaths     []string
	Inspect         func(ctx context.Context, docker string, args ...string) ([]byte, error)
	DockerConfigDir string
	// UserCAFile holds the SSH CA's keys, and PrincipalsDir each login's
	// principals, which the login shell checks a host connection's
	// certificate against; devcontainer.UserCAFile and
	// devcontainer.PrincipalsDir when empty. Login is the account's
	// login, its name in passwd when empty.
	UserCAFile    string
	PrincipalsDir string
	Login         string
	// ResumeWindow is how long the session waits for an agent that went
	// away, and MaxBuffer how much it holds meanwhile;
	// DefaultResumeWindow and DefaultMaxBuffer when zero.
	ResumeWindow time.Duration
	MaxBuffer    int
	// agentPeer reports whether what connected to an agent socket is in the
	// container with the control groups; peerInCgroups when nil. procCgroup
	// reads the control groups of a process; from /proc when nil.
	agentPeer  func(c *net.UnixConn, groups []string) bool
	procCgroup func(pid int) ([]byte, error)
}

// drainTime is how long a terminal's output is read after its shell
// exited, while a process it left running still holds the terminal.
const drainTime = 250 * time.Millisecond

var (
	// defaultSFTPServers are where distributions put sftp-server.
	defaultSFTPServers = []string{"/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server",
		"/usr/lib/ssh/sftp-server", "/usr/libexec/sftp-server", "/usr/lib/misc/sftp-server"}
	// defaultMoshServers are where distributions put mosh-server.
	defaultMoshServers = []string{"/usr/bin/mosh-server", "/usr/local/bin/mosh-server", "/bin/mosh-server"}
	// fallbackShells are the account's shell when ShellFile can't be read,
	// the first that exists.
	fallbackShells = []string{"/bin/bash", "/bin/sh"}
)

// Messages the user sees.
const (
	msgNoAgent = "direct sessions to this server are recorded, and the Tidepool agent that records them isn't running; " +
		"connect through the Tidepool gateway instead"
	msgTooLong = "the command is too long: a direct session to this server takes at most 128 KiB; " +
		"put it in a file on the server and run that"
	msgNoMosh    = "mosh isn't available for direct logins to a registered host; connect through the Tidepool gateway instead"
	msgAgentGone = "the Tidepool agent that records this session stopped, so the session ended"
)

// Wrap runs one direct session as sshd started it, and returns its exit
// status: the session's process's, or 1 when the agent refused or ended
// it, with `tidepool: <reason>` on stderr.
func Wrap(ctx context.Context, o WrapOptions) int {
	// A write to a client that went away fails rather than kills the
	// wrapper. Notify, unlike Ignore, leaves the session's processes
	// SIGPIPE's default.
	pipes := make(chan os.Signal, 1)
	signal.Notify(pipes, syscall.SIGPIPE)
	defer signal.Stop(pipes)
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.Environ == nil {
		o.Environ = os.Environ()
	}
	if o.Socket == "" {
		o.Socket = SocketPath
	}
	if o.MoshServers == nil {
		o.MoshServers = defaultMoshServers
	}
	if o.SFTPServers == nil {
		o.SFTPServers = defaultSFTPServers
	}
	if o.SSHDConfig == "" {
		o.SSHDConfig = "/etc/ssh/sshd_config"
	}
	if o.ResumeWindow <= 0 {
		o.ResumeWindow = DefaultResumeWindow
	}
	if o.MaxBuffer <= 0 {
		o.MaxBuffer = DefaultMaxBuffer
	}
	w := &wrapper{o: o, clk: o.Clock}
	if w.clk == nil {
		w.clk = clock.New()
	}
	w.o.Shell = w.accountShell()
	w.o.Environ = append(without(without(o.Environ, "SSH_ORIGINAL_COMMAND"), "SHELL"), "SHELL="+w.o.Shell)
	original := o.Getenv("SSH_ORIGINAL_COMMAND")
	if !o.Mosh {
		rest, ok := mosh.CutRemoteIP(original)
		if o.Lease != "" && (ok || mosh.Match(original)) {
			return w.fail(msgNoMosh)
		}
		if ok {
			// The client asked for the server's address, as the command
			// it sent would have printed it.
			if conn := o.Getenv("SSH_CONNECTION"); conn != "" {
				_, _ = fmt.Fprintf(o.Stdout, "\nMOSH SSH_CONNECTION %s\n", conn)
			}
			return w.moshBootstrap(ctx, rest)
		}
		if mosh.Match(original) {
			return w.moshBootstrap(ctx, original)
		}
	}
	h, argv, err := w.plan(original)
	if err != nil {
		return w.fail(err.Error())
	}
	return w.run(ctx, h, argv)
}

type wrapper struct {
	o    WrapOptions
	clk  clock.Clock
	link *link
	// agent relays the session's SSH agent into the devcontainer, nil when
	// it doesn't.
	agent *agentRelay
}

// notice writes the agent's notice on stderr, which is the session's
// terminal when it has one: it isn't recorded.
func (w *wrapper) notice(msg string) {
	_, _ = fmt.Fprintf(w.o.Stderr, "tidepool: %s\r\n", msg)
}

// fail writes a refusal on stderr and returns exit status 1.
func (w *wrapper) fail(msg string) int {
	_, _ = fmt.Fprintf(w.o.Stderr, "tidepool: %s\r\n", msg)
	return 1
}

// failSoon is fail, waiting at most stopGrace for a client that doesn't
// read what it is sent.
func (w *wrapper) failSoon(msg string) int {
	told := make(chan int, 1)
	go func() { told <- w.fail(msg) }()
	select {
	case status := <-told:
		return status
	case <-w.clk.After(stopGrace):
		return 1
	}
}

// accountShell is the account's shell: Shell, what the account's own
// file or else ShellFile names when only root may change it, or the
// first fallback shell that exists. Tidepool's own shell is never it.
func (w *wrapper) accountShell() string {
	if w.o.Shell != "" {
		return w.o.Shell
	}
	if w.o.Lease != "" {
		s := w.o.Getenv("SHELL")
		if info, err := os.Stat(s); err == nil && path.IsAbs(s) && info.Mode().IsRegular() && !IsShell(s) {
			return s
		}
	} else {
		for _, file := range w.shellFiles(os.Getuid()) {
			if s, err := ReadShellFile(file); err == nil {
				return s
			}
		}
	}
	for _, s := range fallbackShells {
		if info, err := os.Stat(s); err == nil && info.Mode().IsRegular() {
			return s
		}
	}
	return "/bin/sh"
}

// shellFiles are the files that may name the shell of the account with
// the uid, in the order they are read.
func (w *wrapper) shellFiles(uid int) []string {
	dir, file := w.o.ShellsDir, w.o.ShellFile
	if dir == "" {
		dir = ShellsDir
	}
	if file == "" {
		file = ShellFile
	}
	return []string{AccountShellFile(dir, uid), file}
}

// plan is the Hello for the session and the program it runs.
func (w *wrapper) plan(original string) (Hello, []string, error) {
	h := Hello{ClientAddr: clientAddr(w.o.Getenv("SSH_CONNECTION")), Mosh: w.o.Mosh, Key: w.key(), Lease: w.o.Lease}
	h.PTY = term.IsTerminal(int(w.o.Stdin.Fd()))
	if h.PTY {
		h.Term = w.o.Getenv("TERM")
		h.Cols, h.Rows, _ = term.GetSize(int(w.o.Stdin.Fd()))
	}
	sh := w.o.Shell
	command := original
	if w.o.Mosh {
		command = strings.Join(w.o.Command, " ")
	}
	if command == "" {
		h.Request = RequestShell
		return h, []string{sh, "-" + path.Base(sh)}, nil
	}
	if !h.PTY && !w.o.Mosh {
		argv, ok, err := w.sftp(command)
		if ok {
			h.Request, h.Command = RequestSubsystem, "sftp"
			return h, argv, err
		}
	}
	h.Request, h.Command = RequestExec, command
	return h, []string{sh, path.Base(sh), "-c", command}, nil
}

// sftp reads a forced command's original command as sshd's sftp
// subsystem: sshd hands a subsystem's command to a forced command as it
// is configured, so only internal-sftp, one of SFTPServers, or the path
// sshd's configuration names for its subsystem, with no shell syntax,
// are the subsystem, with their arguments. internal-sftp, which only
// sshd runs, runs the first SFTPServers that exists. Anything else is a
// command.
func (w *wrapper) sftp(command string) ([]string, bool, error) {
	f := strings.Fields(command)
	if len(f) == 0 || strings.ContainsAny(command, ";|&$`()<>\n\r\\'\"*?[]{}~#") {
		return nil, false, nil
	}
	bin := f[0]
	switch {
	case bin == "internal-sftp":
		bin = ""
		for _, p := range w.o.SFTPServers {
			if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
				bin = p
				break
			}
		}
		if bin == "" {
			return nil, true, errors.New("this server has no sftp-server")
		}
	case contains(w.o.SFTPServers, bin), bin == sftpSubsystem(w.o.SSHDConfig):
	default:
		return nil, false, nil
	}
	return append([]string{bin, bin}, f[1:]...), true, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// keyEnv carries the login's key fingerprint from a mosh bootstrap to
// the wrapper mosh-server runs, after sshd has removed its file.
const keyEnv = "TIDEPOOL_DIRECT_KEY"

// key is the SHA256 fingerprint of the key the session logged in with:
// the first publickey line of the file sshd names in SSH_USER_AUTH, or
// for a mosh session what its bootstrap read. "" when there is none.
func (w *wrapper) key() string {
	if w.o.Mosh {
		return w.o.Getenv(keyEnv)
	}
	path := w.o.Getenv("SSH_USER_AUTH")
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: sshd's file of the login's own methods, read as the user
	if err != nil || len(b) > 64<<10 {
		return ""
	}
	for line := range strings.Lines(string(b)) {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "publickey ")
		if !ok {
			continue
		}
		if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rest)); err == nil {
			return ssh.FingerprintSHA256(pub)
		}
	}
	return ""
}

// clientAddr is the client's address from SSH_CONNECTION.
func clientAddr(conn string) string {
	if f := strings.Fields(conn); len(f) > 0 {
		return f[0]
	}
	return ""
}

// without is env without the variable name.
func without(env []string, name string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if !strings.HasPrefix(kv, name+"=") {
			out = append(out, kv)
		}
	}
	return out
}

// connect opens the agent's socket and starts the session, returning the
// refusal's message when it can't.
func (w *wrapper) connect(h Hello) (net.Conn, Accepted, string) {
	if len(h.Command) > MaxCommand {
		return nil, Accepted{}, msgTooLong
	}
	c, err := net.DialTimeout("unix", w.o.Socket, 5*time.Second)
	if err != nil {
		return nil, Accepted{}, msgNoAgent
	}
	_ = c.SetDeadline(time.Now().Add(helloTimeout))
	// The agent may refuse before it reads the Hello, as it does a user
	// with no account: its answer is read even when the Hello can't be
	// written.
	_ = WriteJSON(c, FrameHello, h)
	typ, b, err := ReadFrame(c)
	if err != nil {
		_ = c.Close()
		return nil, Accepted{}, msgNoAgent
	}
	_ = c.SetDeadline(time.Time{})
	if typ != FrameAccept {
		var m Message
		if typ != FrameRefuse || json.Unmarshal(b, &m) != nil || m.Message == "" {
			m.Message = "the Tidepool agent refused this session"
		}
		_ = c.Close()
		return nil, Accepted{}, m.Message
	}
	var acc Accepted
	if len(b) > 0 {
		_ = json.Unmarshal(b, &acc)
	}
	return c, acc, ""
}

// relayBuffer is how much pump and feed read at once, within MaxFrame.
const relayBuffer = 32 << 10

// send writes a frame to the agent; a frame that can't be sent means the
// agent is gone, which the reader sees.
func (w *wrapper) send(typ byte, b []byte) error { return w.link.send(typ, b) }

func (w *wrapper) sendJSON(typ byte, v any) error {
	b, _ := json.Marshal(v)
	return w.send(typ, b)
}

// close tells the agent why the session ended, which ends the link: the
// wrapper sends nothing after it.
func (w *wrapper) close(reason string) {
	b, _ := json.Marshal(Close{Reason: reason})
	_ = w.link.finish(FrameClose, b)
}

// errStopped is the end of a session whose processes outlived even
// SIGKILL's wait.
var errStopped = errors.New("directsession: the session's processes didn't end")

// run runs the session's program, passing what it sends and receives to
// the agent before it reaches the user or the program.
func (w *wrapper) run(ctx context.Context, h Hello, argv []string) int {
	c, acc, msg := w.connect(h)
	if c == nil {
		return w.fail(msg)
	}
	w.link = newLink(w, c, acc)
	defer w.link.kill()
	// The session's process gets the account's secret variables; the
	// recorder, this process, never takes them. A session in the
	// devcontainer is planned only once the agent records it, so nothing
	// the docker CLI runs is unrecorded, and gets them through the env
	// file.
	env := w.o.Environ
	var extra []*os.File
	defer func() { w.agent.close() }()
	var plan *devcontainer.Plan
	if w.o.Lease == "" {
		env = w.o.secretEnv(env)
		plan = w.enterDirect(ctx, h)
	}
	if plan != nil {
		argv, env = append([]string{plan.Path}, plan.Argv...), plan.Env
		envFile, err := envPipe(plan)
		if err != nil {
			w.close(gateway.EndTarget)
			return w.fail("the session couldn't start: " + err.Error())
		}
		defer func() { _ = envFile.Close() }()
		extra = []*os.File{envFile}
	}
	cmd := &exec.Cmd{Path: argv[0], Args: argv[1:], Env: env, ExtraFiles: extra, SysProcAttr: &syscall.SysProcAttr{Setsid: true}}
	if !strings.Contains(argv[0], "/") {
		if p, err := exec.LookPath(argv[0]); err == nil {
			cmd.Path = p
		}
	}
	// Before the program starts: when the wrapper was started with SIGHUP
	// ignored, as under nohup, the program would inherit that and outlive
	// its hang-up until the kill. A signal the wrapper handles starts at
	// its default in the program.
	hups := make(chan os.Signal, 1)
	signal.Notify(hups, syscall.SIGHUP)
	defer signal.Stop(hups)
	// gone says a write to the client failed: it went away.
	gone := make(chan struct{}, 1)
	var ptm *os.File
	var relays sync.WaitGroup
	if h.PTY {
		var pts *os.File
		var err error
		if ptm, pts, err = OpenPTY(); err != nil {
			w.close(gateway.EndTarget)
			return w.fail("the session's terminal couldn't be made: " + err.Error())
		}
		defer func() { _ = ptm.Close() }()
		if h.Cols > 0 && h.Rows > 0 {
			_ = unix.IoctlSetWinsize(int(ptm.Fd()), unix.TIOCSWINSZ, winsize(h.Cols, h.Rows))
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = pts, pts, pts
		cmd.SysProcAttr.Setctty = true
		if err := cmd.Start(); err != nil {
			_ = pts.Close()
			w.close(gateway.EndTarget)
			return w.fail("the session couldn't start: " + err.Error())
		}
		_ = pts.Close()
		if st, err := term.MakeRaw(int(w.o.Stdin.Fd())); err == nil {
			defer func() { _ = term.Restore(int(w.o.Stdin.Fd()), st) }()
		}
		relays.Add(1)
		go func() { defer relays.Done(); w.pump(ptm, w.o.Stdout, FrameOutput, gone) }()
		go w.feed(w.o.Stdin, ptm)
	} else {
		stdinPipe, err := cmd.StdinPipe()
		if err != nil {
			return w.fail("the session couldn't start: " + err.Error())
		}
		stdout, err1 := cmd.StdoutPipe()
		stderr, err2 := cmd.StderrPipe()
		if err := errors.Join(err1, err2); err != nil {
			return w.fail("the session couldn't start: " + err.Error())
		}
		if err := cmd.Start(); err != nil {
			w.close(gateway.EndTarget)
			return w.fail("the session couldn't start: " + err.Error())
		}
		relays.Add(2)
		go func() { defer relays.Done(); w.pump(stdout, w.o.Stdout, FrameOutput, gone) }()
		go func() { defer relays.Done(); w.pump(stderr, w.o.Stderr, FrameStderr, gone) }()
		go func() {
			defer func() { _ = stdinPipe.Close() }()
			if plan != nil {
				// Not the user's, so the agent doesn't get it.
				if _, err := stdinPipe.Write(plan.Lead); err != nil {
					return
				}
			}
			w.feed(w.o.Stdin, stdinPipe)
		}()
	}
	ended := make(chan string, 2)
	go w.link.watch(ended)
	// A termination has a channel of its own, as a hang-up has, so a burst
	// of window changes can't crowd them out.
	terms, winches := make(chan os.Signal, 1), make(chan os.Signal, 1)
	signal.Notify(terms, syscall.SIGTERM)
	signal.Notify(winches, syscall.SIGWINCH)
	defer signal.Stop(terms)
	defer signal.Stop(winches)
	// Window changes go to the agent from a goroutine of their own, only
	// the latest kept, so a send that waits for an agent that is away
	// never holds up signals or the session's end.
	resizes := make(chan Size, 1)
	defer close(resizes)
	go func() {
		for sz := range resizes {
			_ = w.sendJSON(FrameResize, sz)
		}
	}()
	done := make(chan error, 1)
	go func() {
		if !h.PTY {
			// A pipe's output is read whole before the process is
			// waited for.
			relays.Wait()
			done <- cmd.Wait()
			return
		}
		// A terminal's output ends only once every process holding it
		// has closed it, so the shell's exit ends the session, after
		// what it wrote has been read for a moment.
		err := cmd.Wait()
		drained := make(chan struct{})
		go func() { relays.Wait(); close(drained) }()
		select {
		case <-drained:
		case <-w.clk.After(drainTime):
		}
		done <- err
	}()
	// stopped ends a session the wrapper stopped: its processes ended
	// because the client or the server went, which is the reason, so
	// their exit isn't recorded.
	stopped := func(reason string) int {
		w.cleanup(ctx, plan)
		status, _ := exitOf(w.stop(cmd, done), cmd)
		w.close(reason)
		return status
	}
	for {
		select {
		case err := <-done:
			status, x := exitOf(err, cmd)
			_ = w.sendJSON(FrameExit, x)
			w.close(gateway.EndTarget)
			return status
		case msg := <-ended:
			// No part of the session runs on unrecorded.
			w.cleanup(ctx, plan)
			_ = w.stop(cmd, done)
			return w.failSoon(msg)
		case <-winches:
			if ptm != nil {
				if cols, rows, err := term.GetSize(int(w.o.Stdin.Fd())); err == nil {
					_ = unix.IoctlSetWinsize(int(ptm.Fd()), unix.TIOCSWINSZ, winsize(cols, rows))
					resizeTo(resizes, Size{Cols: cols, Rows: rows})
				}
			}
		case <-hups:
			// sshd hangs up when the client goes away.
			return stopped(gateway.EndClient)
		case <-gone:
			return stopped(gateway.EndClient)
		case <-terms:
			// Something on the server ended the session.
			return stopped(gateway.EndTarget)
		case <-ctx.Done():
			return stopped(gateway.EndTarget)
		}
	}
}

// stopGrace is how long a session's processes have after a hang-up
// before they are killed, and then before the wrapper gives up on them.
const stopGrace = 5 * time.Second

// stop hangs up the session's process group, kills it when it is still
// running after stopGrace, and returns how the process ended, or
// errStopped when it outlived the kill's wait too.
func (w *wrapper) stop(cmd *exec.Cmd, done <-chan error) error {
	hangUp(cmd)
	select {
	case err := <-done:
		return err
	case <-w.clk.After(stopGrace):
	}
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	select {
	case err := <-done:
		return err
	case <-w.clk.After(stopGrace):
		return errStopped
	}
}

// pump copies the program's output to the agent and then to the user. A
// write to the user that fails means the client went away: it says so
// on gone.
func (w *wrapper) pump(r io.Reader, out io.Writer, typ byte, gone chan<- struct{}) {
	buf := make([]byte, relayBuffer)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if w.send(typ, buf[:n]) != nil {
				return
			}
			if _, werr := out.Write(buf[:n]); werr != nil {
				select {
				case gone <- struct{}{}:
				default:
				}
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// feed copies the user's input to the agent and then to the program.
func (w *wrapper) feed(in io.Reader, to io.Writer) {
	buf := make([]byte, relayBuffer)
	for {
		n, err := in.Read(buf)
		if n > 0 {
			if w.send(FrameInput, buf[:n]) != nil {
				return
			}
			if _, werr := to.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// winsize is a terminal size for TIOCSWINSZ.
// resizeTo queues the window's size for the agent, in place of one not
// sent yet.
func resizeTo(resizes chan Size, sz Size) {
	select {
	case resizes <- sz:
		return
	default:
	}
	select {
	case <-resizes:
	default:
	}
	select {
	case resizes <- sz:
	default:
	}
}

func winsize(cols, rows int) *unix.Winsize {
	return &unix.Winsize{Col: uint16(dim(cols)), Row: uint16(dim(rows))} //nolint:gosec // dim bounds both to 10000
}

// hangUp ends the program's process group, as a terminal hanging up
// does.
func hangUp(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGHUP)
	}
}

// exitOf is the session's exit status and how its program ended.
func exitOf(err error, cmd *exec.Cmd) (int, Exit) {
	st := cmd.ProcessState
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		st = ee.ProcessState
	}
	if st == nil {
		return 1, Exit{}
	}
	if ws, ok := st.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), Exit{Signal: signalName(ws.Signal())}
	}
	n := st.ExitCode()
	return n, Exit{Status: &n}
}

// signalName is a signal's name as SSH's exit-signal names it.
func signalName(s syscall.Signal) string {
	name := unix.SignalName(s)
	return strings.TrimPrefix(name, "SIG")
}

// moshBootstrap runs mosh-server for a direct mosh session, with the
// wrapper as the program in its terminal, so the session is recorded
// (§7.13.4). The bootstrap itself is no session of its own. mosh-server
// is found by absolute path only, so the session's environment can't
// put another program in its place.
func (w *wrapper) moshBootstrap(ctx context.Context, original string) int {
	req, err := mosh.ParseDirect(original)
	if err != nil {
		return w.fail(err.Error())
	}
	self := w.o.Self
	if self == "" {
		if self, err = os.Executable(); err != nil {
			return w.fail("the Tidepool binary can't be found to record the mosh session")
		}
	}
	args := []string{"new", "-c", fmt.Sprint(req.Colors)}
	for _, kv := range req.Env {
		args = append(args, "-l", kv[0]+"="+kv[1])
	}
	args = append(args, "--", self, "session-record", "--mosh")
	if req.Command != "" {
		args = append(args, "--", req.Command)
	}
	bin := ""
	for _, p := range w.o.MoshServers {
		if info, err := os.Stat(p); err == nil && path.IsAbs(p) && info.Mode().IsRegular() {
			bin = p
			break
		}
	}
	if bin == "" {
		return w.fail("mosh-server isn't installed on this server")
	}
	//nolint:gosec // G204: mosh-server by absolute path, with arguments mosh.ParseDirect read and checked
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(without(w.o.Environ, keyEnv), keyEnv+"="+w.key())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = w.o.Stdin, w.o.Stdout, w.o.Stderr
	err = cmd.Run()
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return ee.ExitCode()
	case err != nil:
		return w.fail("mosh-server couldn't start: " + err.Error())
	}
	return 0
}
