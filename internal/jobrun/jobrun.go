// Package jobrun runs a non-interactive job's command on its server
// (PRD §7.31), as `tidepool job-run`, which the control server runs as
// the job's user through the gateway.
//
// The command belongs to a supervisor, a process of its own session that
// outlives the SSH session that started it, the agent and the control
// server: it runs the command with the account's shell, writes its
// stdout and stderr, in order, to a spool file, ends it at the job's
// longest runtime, and writes its result to a file when it ends. Run
// starts the supervisor when it is told to (Options.Start), which the
// control server does until a job's command was started once, and then
// attaches: it prints the spool from an offset and follows it until the
// result is there, then writes the result as one line on its stderr. A
// control server that restarted, or lost its session, calls Run again
// with the offset it has, and gets the rest. A Run that isn't told to
// start and finds no spool reports the job lost: the command is never
// started a second time. Stop ends the command, and Tar writes a job's
// artifacts.
//
// The spool is a directory of the user's own under /tmp, lost with a
// reboot. It is not under $XDG_RUNTIME_DIR, which the system removes
// when the user's last session ends, as when the control server
// restarts. Another account of the server can make the user's folder
// under /tmp first; it is then refused (ownDir) and the job errors,
// which is all that account gains. Nothing in it is trusted beyond what the job's user could do
// anyway: the result carries a MAC under a token only the control server
// and the supervisor hold, so the command, which runs as the same user,
// can't write a result of its own.
package jobrun

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

const (
	// MaxOutput is the most output a job's spool holds; the rest of the
	// command's output is read and dropped, and the result says so.
	MaxOutput = 16 << 20
	// ResultPrefix starts the line of Run's stderr that holds the job's
	// result, as JSON.
	ResultPrefix = "tidepool-job-result: "
	// DefaultPoll is how often Run looks for more output and the result.
	DefaultPoll = 200 * time.Millisecond
	// KillGrace is how long a command that was asked to end (SIGTERM) has
	// before it is killed.
	KillGrace = 5 * time.Second
	// MaxToken bounds the token line a first Run reads.
	MaxToken = 256

	outputFile = "output"
	resultFile = "result.json"
	// failedFile is left by a supervisor that couldn't write its result,
	// with why.
	failedFile = "result.failed"
	lockFile   = "lock"
	pidFile    = "pid"
)

// How a job's command ended, for Result.State.
const (
	// StateExited is a command that ended by itself, or by a signal that
	// wasn't the supervisor's.
	StateExited = "exited"
	// StateTimedOut is a command the supervisor ended at the job's
	// longest runtime.
	StateTimedOut = "timed_out"
	// StateCanceled is a command Stop ended.
	StateCanceled = "canceled"
	// StateLost is a command whose supervisor is gone without a result,
	// as after a reboot. Run reports it; no supervisor writes it.
	StateLost = "lost"
	// StateUnwritten is a command that ended while its supervisor couldn't
	// write the result, as on a full disk. Run reports it, with why in
	// Result.Error.
	StateUnwritten = "unwritten"
)

// Result is how a job's command ended.
type Result struct {
	State string `json:"state"`
	// ExitCode is the command's exit status, or 128 plus the signal's
	// number for one a signal ended.
	ExitCode int    `json:"exit_code"`
	Signal   string `json:"signal,omitempty"`
	// Truncated is set when the command wrote more than MaxOutput.
	Truncated bool      `json:"truncated,omitempty"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
	// Error is why a result is StateUnwritten. It isn't signed.
	Error string `json:"error,omitempty"`
	// MAC is the result's HMAC-SHA256 under the job's token, in hex.
	MAC string `json:"mac,omitempty"`
}

// Sign returns the MAC of r under token.
func (r Result) Sign(token string) string {
	m := hmac.New(sha256.New, []byte(token))
	_, _ = fmt.Fprintf(m, "%s|%d|%s|%t|%d|%d", r.State, r.ExitCode, r.Signal, r.Truncated, r.StartedAt.UnixNano(), r.EndedAt.UnixNano())
	return hex.EncodeToString(m.Sum(nil))
}

// Verify reports whether r's MAC is the one token gives it.
func (r Result) Verify(token string) bool {
	return token != "" && hmac.Equal([]byte(r.MAC), []byte(r.Sign(token)))
}

// ParseResult reads the result from Run's stderr: the last line that
// starts with ResultPrefix. ok is false when there is none.
func ParseResult(stderr string) (r Result, ok bool) {
	for _, line := range strings.Split(stderr, "\n") {
		rest, found := strings.CutPrefix(strings.TrimRight(line, "\r"), ResultPrefix)
		if !found {
			continue
		}
		var got Result
		if json.Unmarshal([]byte(rest), &got) == nil {
			r, ok = got, true
		}
	}
	return r, ok
}

var idRE = regexp.MustCompile(`^[a-z2-7]{26}$`)

// Options configures Run, Supervise and Stop.
type Options struct {
	// ID is the job's id.
	ID string
	// Start lets Run start the job's command when the job has no spool.
	// Without it a job without a spool is reported lost.
	Start bool
	// Path is the folder Tar reads.
	Path string
	// Offset is how much of the job's output the caller has: Run prints
	// what follows it.
	Offset int64
	// MaxRuntime is how long the command may run; 0 is no limit.
	MaxRuntime time.Duration
	// Command is the job's command, run by the account's shell.
	Command string
	// Stdin carries the job's token, one line, for the Run that starts
	// the job and for Supervise.
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Base is the folder the user's jobs are spooled in; BaseDir of the
	// process's user when empty.
	Base string
	// Self is the Tidepool binary, which Run starts the supervisor with;
	// os.Executable when empty.
	Self string
	// Shell runs the command; $SHELL, else /bin/sh, when empty.
	Shell string
	// MaxOutput replaces MaxOutput, Poll DefaultPoll and Grace KillGrace
	// when set.
	MaxOutput int64
	Poll      time.Duration
	Grace     time.Duration
	Clock     clock.Clock
	// Signals tells the supervisor to end the command, as Stop's SIGTERM
	// does.
	Signals <-chan os.Signal
	// LockFD, when set, is the descriptor the supervisor inherited the
	// job's lock on, which the command must not inherit in turn.
	LockFD int
}

func (o *Options) defaults() error {
	if !idRE.MatchString(o.ID) {
		return errors.New("the job's id isn't one")
	}
	if o.Base == "" {
		o.Base = BaseDir(os.Geteuid())
	}
	if o.MaxOutput <= 0 {
		o.MaxOutput = MaxOutput
	}
	if o.Poll <= 0 {
		o.Poll = DefaultPoll
	}
	if o.Grace <= 0 {
		o.Grace = KillGrace
	}
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	if o.Stdout == nil {
		o.Stdout = io.Discard
	}
	if o.Stderr == nil {
		o.Stderr = io.Discard
	}
	return nil
}

func (o *Options) dir() string { return filepath.Join(o.Base, o.ID) }

// BaseDir is where the jobs of the user uid are spooled.
func BaseDir(uid int) string { return "/tmp/tidepool-jobs-" + strconv.Itoa(uid) }

// ownDir checks that path is a folder of the process's user alone: not a
// symlink, owned by them, and mode 0700.
func ownDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.IsDir():
		return fmt.Errorf("%s isn't a folder", path)
	case !ok || int(st.Uid) != os.Geteuid():
		return fmt.Errorf("%s belongs to another user", path)
	case info.Mode().Perm() != 0o700:
		return fmt.Errorf("%s has mode %04o, not 0700", path, info.Mode().Perm())
	}
	return nil
}

// makeDir makes path as a folder of the user alone, and reports whether
// it made it. One that exists must pass ownDir.
func makeDir(path string) (bool, error) {
	err := os.Mkdir(path, 0o700)
	if err == nil {
		// The umask can't widen it, but it can narrow it.
		return true, os.Chmod(path, 0o700) // #nosec G302 -- a folder of the user's alone.
	}
	if !errors.Is(err, os.ErrExist) {
		return false, err
	}
	return false, ownDir(path)
}

// open opens a file of the job's folder, never through a symlink.
func (o *Options) open(name string, flag int) (*os.File, error) {
	return os.OpenFile(filepath.Join(o.dir(), name), flag|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600) // #nosec G304 -- a fixed name in the job's own folder.
}

// fail writes why Run or Stop couldn't go on, and returns status 1.
func fail(o Options, format string, args ...any) int {
	_, _ = fmt.Fprintf(o.Stderr, "tidepool: "+format+"\n", args...)
	return 1
}

// readToken reads the job's token, one line of at most MaxToken bytes.
func readToken(r io.Reader) (string, error) {
	if r == nil {
		return "", errors.New("no token was given")
	}
	line, err := bufio.NewReader(io.LimitReader(r, MaxToken)).ReadString('\n')
	token := strings.TrimSpace(line)
	if token == "" {
		if err == nil || errors.Is(err, io.EOF) {
			err = errors.New("no token was given")
		}
		return "", err
	}
	return token, nil
}

// NotStarted starts the message of a Run that was told to start the job
// and started nothing: the caller may tell the next one to start it.
const NotStarted = "the job couldn't be started: "

// StartedLine is the line a Run that was told to start the job writes on
// its stderr once the server has the command: its supervisor runs, now
// or since an earlier Run.
const StartedLine = "tidepool-job-started"

// report writes the result r as Run's last line.
func report(o Options, r Result) int {
	b, _ := json.Marshal(r)
	_, _ = fmt.Fprintf(o.Stderr, "%s%s\n", ResultPrefix, b)
	return 0
}

// Run starts the job when o.Start says so and it has no spool, then
// prints its output from o.Offset until its command ended, and writes its
// result on stderr. Without o.Start a job without a spool is lost, as
// after a reboot: its command ran once already and isn't run again. It
// returns the process's exit status: 0 once the result was written, and 1
// when the job couldn't be started or followed, with why on stderr.
func Run(ctx context.Context, o Options) int {
	if err := o.defaults(); err != nil {
		return fail(o, "%s", err.Error())
	}
	if !o.Start {
		if _, err := os.Lstat(o.dir()); errors.Is(err, os.ErrNotExist) {
			return report(o, Result{State: StateLost})
		}
		if err := ownDir(o.Base); err != nil {
			return fail(o, "the folder for job output can't be used: %s", err.Error())
		}
		if err := ownDir(o.dir()); err != nil {
			return fail(o, "the job's folder can't be used: %s", err.Error())
		}
		return attach(ctx, o)
	}
	if _, err := makeDir(o.Base); err != nil {
		return fail(o, NotStarted+"the folder for job output can't be used: %s", err.Error())
	}
	made, err := makeDir(o.dir())
	if err != nil {
		return fail(o, NotStarted+"the job's folder can't be used: %s", err.Error())
	}
	if made {
		if err := start(o); err != nil {
			// Nothing started: the next call may try again.
			_ = os.RemoveAll(o.dir())
			return fail(o, NotStarted+"%s", err.Error())
		}
	}
	// The server has the command from here on.
	_, _ = fmt.Fprintln(o.Stderr, StartedLine)
	return attach(ctx, o)
}

// start starts the job's supervisor, holding the job's lock, and hands
// it the token.
func start(o Options) error {
	token, err := readToken(o.Stdin)
	if err != nil {
		return err
	}
	out, err := o.open(outputFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	_ = out.Close()
	lock, err := o.open(lockFile, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	// The lock is the open file's, so the supervisor holds it from here
	// on through the descriptor it inherits, with no moment unlocked. It
	// waits for a Run that looks at the lock just now (locked), which
	// lets go at once.
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil { // #nosec G115 -- a file descriptor.
		return err
	}
	self := o.Self
	if self == "" {
		if self, err = os.Executable(); err != nil {
			return err
		}
	}
	args := []string{"job-run", "--mode", ModeSupervise, "--id", o.ID, "--max-runtime", o.MaxRuntime.String()}
	if o.Base != BaseDir(os.Geteuid()) {
		args = append(args, "--base", o.Base)
	}
	cmd := exec.Command(self, append(args, "--", o.Command)...) // #nosec G204 -- the binary itself.
	cmd.Stdin = strings.NewReader(token + "\n")
	cmd.ExtraFiles = []*os.File{lock}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	// The supervisor is on its own: nothing waits for it.
	return cmd.Process.Release()
}

// locked reports whether the job's supervisor holds its lock. It looks
// with a shared lock, so two Runs that look at once don't see each other
// as the supervisor.
func (o *Options) locked() bool {
	f, err := o.open(lockFile, os.O_RDWR)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil { // #nosec G115 -- a file descriptor.
		return true
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) // #nosec G115 -- a file descriptor.
	return false
}

// result reads the job's result file; ok is false while there is none.
func (o *Options) result() (Result, bool) {
	f, err := o.open(resultFile, os.O_RDONLY)
	if err != nil {
		return Result{}, false
	}
	defer func() { _ = f.Close() }()
	var r Result
	if json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&r) != nil {
		return Result{}, false
	}
	return r, true
}

// unwritten reads why the job's supervisor couldn't write its result;
// ok is false when it left no such note.
func (o *Options) unwritten() (string, bool) {
	f, err := o.open(failedFile, os.O_RDONLY)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	b, _ := io.ReadAll(io.LimitReader(f, 1<<10))
	return strings.TrimSpace(string(b)), true
}

// attach prints the job's output from o.Offset and follows it until its
// result is there, or its supervisor is gone.
func attach(ctx context.Context, o Options) int {
	f, err := o.open(outputFile, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		// Another Run made the folder and is starting the job: its files
		// come in a moment.
		t := o.Clock.NewTimer(o.Poll)
		select {
		case <-ctx.Done():
			t.Stop()
			return 1
		case <-t.C():
		}
		f, err = o.open(outputFile, os.O_RDONLY)
	}
	if err != nil {
		return fail(o, "the job's output can't be read: %s", err.Error())
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || o.Offset < 0 || o.Offset > info.Size() {
		return fail(o, "the job's output is shorter than the offset %d", o.Offset)
	}
	if _, err := f.Seek(o.Offset, io.SeekStart); err != nil {
		return fail(o, "the job's output can't be read: %s", err.Error())
	}
	tick := o.Clock.NewTicker(o.Poll)
	defer tick.Stop()
	unlocked := 0
	for {
		// The result is read before the output, so output written before
		// it is all printed.
		r, done := o.result()
		if !done && !o.locked() {
			// The supervisor may have ended between the two reads.
			if r, done = o.result(); !done {
				if why, ok := o.unwritten(); ok {
					r, done = Result{State: StateUnwritten, Error: why}, true
				} else if unlocked++; unlocked > 1 {
					// A folder without a lock is looked at twice: a Run that
					// is starting the job takes the lock a moment after it
					// makes the folder.
					r, done = Result{State: StateLost}, true
				}
			}
		} else {
			unlocked = 0
		}
		if _, err := io.Copy(o.Stdout, f); err != nil {
			return fail(o, "the job's output couldn't be written: %s", err.Error())
		}
		if done {
			return report(o, r)
		}
		select {
		case <-ctx.Done():
			return 1
		case <-tick.C():
		}
	}
}

// capped writes at most max bytes to w and drops the rest.
type capped struct {
	mu        sync.Mutex
	w         io.Writer
	left      int64
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(p)
	if int64(n) > c.left {
		p, c.truncated = p[:c.left], true
	}
	c.left -= int64(len(p))
	if len(p) > 0 {
		if _, err := c.w.Write(p); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// Modes of `tidepool job-run`.
const (
	ModeRun       = "run"
	ModeSupervise = "supervise"
	ModeStop      = "stop"
	ModeTar       = "tar"
)

// Tar writes the files under o.Path, a job's artifacts, as a tar on
// stdout, and returns tar's exit status. The control server runs it in
// place of a shell line, so the path is never quoted for a shell.
func Tar(ctx context.Context, o Options) int {
	if o.Path == "" || strings.ContainsRune(o.Path, 0) {
		_, _ = fmt.Fprintln(o.Stderr, "tidepool: no folder to read was given")
		return 1
	}
	cmd := exec.CommandContext(ctx, "tar", "-cf", "-", "-C", o.Path, ".") // #nosec G204 G702 -- tar, as the job's user, on the folder they named.
	cmd.Stdout, cmd.Stderr = o.Stdout, o.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			return max(ee.ExitCode(), 1)
		}
		_, _ = fmt.Fprintf(o.Stderr, "tidepool: tar couldn't be run: %s\n", err.Error())
		return 1
	}
	return 0
}

// Supervise runs the job's command to its end and writes its result. It
// is the process Run starts, holding the job's lock on descriptor 3.
func Supervise(ctx context.Context, o Options) int {
	if err := o.defaults(); err != nil {
		return fail(o, "%s", err.Error())
	}
	if err := ownDir(o.dir()); err != nil {
		return fail(o, "the job's folder can't be used: %s", err.Error())
	}
	if o.LockFD > 0 {
		// A process the command leaves running would otherwise hold the
		// lock, and the job would never read as lost.
		syscall.CloseOnExec(o.LockFD)
	}
	token, err := readToken(o.Stdin)
	if err != nil {
		return fail(o, "%s", err.Error())
	}
	out, err := o.open(outputFile, os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return fail(o, "%s", err.Error())
	}
	defer func() { _ = out.Close() }()
	shell := o.Shell
	if shell == "" {
		if shell = os.Getenv("SHELL"); shell == "" {
			shell = "/bin/sh"
		}
	}
	w := &capped{w: out, left: o.MaxOutput}
	cmd := exec.Command(shell, "-c", o.Command) // #nosec G204 G702 -- the job's command, run as its user.
	cmd.Stdout, cmd.Stderr = w, w
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// The command's children may hold its output open after it ended.
	cmd.WaitDelay = o.Grace
	// The supervisor's pid is there before the command runs, so a stop
	// asked for as soon as the command is seen finds it.
	if f, err := o.open(pidFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC); err == nil {
		_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
		_ = f.Close()
	}
	res := Result{State: StateExited, StartedAt: o.Clock.Now().UTC()}
	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprintf(w, "tidepool: the command couldn't be started: %s\n", err.Error())
		res.ExitCode, res.EndedAt = 127, o.Clock.Now().UTC()
		return o.finish(res, token)
	}
	pid := cmd.Process.Pid
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	var (
		mu    sync.Mutex
		state = StateExited
	)
	// end asks the command's process group to end, then kills it.
	end := func(why string) {
		mu.Lock()
		first := state == StateExited
		if first {
			state = why
		}
		mu.Unlock()
		if !first {
			return
		}
		_ = syscall.Kill(-pid, syscall.SIGTERM)
		o.Clock.AfterFunc(o.Grace, func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })
	}
	if o.MaxRuntime > 0 {
		timer := o.Clock.AfterFunc(o.MaxRuntime, func() { end(StateTimedOut) })
		defer timer.Stop()
	}
	var werr error
	for waiting := true; waiting; {
		select {
		case <-o.Signals:
			end(StateCanceled)
		case <-ctx.Done():
			end(StateCanceled)
			ctx = context.Background()
		case werr = <-waited:
			waiting = false
		}
	}
	// Whatever the command left running goes with it.
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	mu.Lock()
	res.State = state
	mu.Unlock()
	res.EndedAt = o.Clock.Now().UTC()
	res.Truncated = w.truncated
	if ps := cmd.ProcessState; ps != nil {
		res.ExitCode = ps.ExitCode()
		if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			res.ExitCode, res.Signal = 128+int(ws.Signal()), ws.Signal().String()
		}
	} else if werr != nil {
		res.ExitCode = 1
	}
	return o.finish(res, token)
}

// finish writes the job's signed result, in one rename. When it can't,
// as on a full disk, it leaves a note of why, which Run reports in place
// of a lost job.
func (o *Options) finish(r Result, token string) int {
	r.MAC = r.Sign(token)
	b, _ := json.Marshal(r)
	err := o.write(resultFile, b)
	if err == nil {
		return 0
	}
	// The note may be cut short or empty on a full disk; that it is
	// there is what says the command ended.
	if f, ferr := o.open(failedFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC); ferr == nil {
		_, _ = io.WriteString(f, err.Error()+"\n")
		_ = f.Close()
	}
	return 1
}

// write writes a file of the job's folder in one rename.
func (o *Options) write(name string, b []byte) error {
	tmp := name + ".tmp"
	f, err := o.open(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(filepath.Join(o.dir(), tmp), filepath.Join(o.dir(), name))
}

// Stop asks the job's supervisor to end its command, and returns 0 when
// it did or there was nothing left to end.
func Stop(o Options) int {
	if err := o.defaults(); err != nil {
		return fail(o, "%s", err.Error())
	}
	if err := ownDir(o.dir()); err != nil {
		return fail(o, "the job's folder can't be used: %s", err.Error())
	}
	if !o.locked() {
		return 0
	}
	f, err := o.open(pidFile, os.O_RDONLY)
	if err != nil {
		return fail(o, "the job's supervisor can't be found: %s", err.Error())
	}
	defer func() { _ = f.Close() }()
	b, _ := io.ReadAll(io.LimitReader(f, 32))
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return fail(o, "the job's supervisor can't be found")
	}
	// The lock is held, so the supervisor that wrote the pid is alive.
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return fail(o, "the job's supervisor couldn't be told to stop: %s", err.Error())
	}
	return 0
}
