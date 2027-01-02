// Package script runs script providers (PRD §7.3.1): an executable run
// once per call, as "<path> <mode>", with no shell between. The request
// is JSON on its stdin and the response JSON on its stdout; what it
// writes to stderr is kept, cut to its last providers.MaxStderr bytes,
// for the progress log. Exit 0 is success, 64 (EX_USAGE) means the mode
// isn't supported, 73 (EX_CANTCREAT) from a mode that makes a volume or a
// snapshot is a failure that made nothing, and anything else is a failure.
//
// The script gets only the environment it is given: a fixed PATH,
// LANG, HOME and TMPDIR set to a working directory of its own that is
// removed after the call, TIDEPOOL_PROVIDER and TIDEPOOL_PROVIDER_MODE,
// and the provider's env and pass_env. Nothing else of the control
// server's own environment, where its secrets are, is passed on. The
// script still runs as the server's user, so it can read what that user
// can.
//
// The script runs in a process group of its own. When the call runs
// past its timeout, or its context ends, the group gets SIGTERM and,
// KillDelay later, SIGKILL; once the script exits, whatever it left
// running in the group is killed too. On Linux the script also gets
// SIGKILL if the server dies first. A script can still leave the group
// (setsid) and outlive the call, and nothing limits its resources yet.
//
// A script that exits 0 with a valid response has done what it was
// asked, so its response is returned even when the call ran out of time
// or was cancelled as it finished.
package script

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// ExitUnsupported is the exit status of a script that doesn't support
// the mode (EX_USAGE).
const ExitUnsupported = 64

// ExitNothingMade is the exit status of a script that was asked to make a
// volume or a snapshot, failed, and is sure that it made nothing
// (EX_CANTCREAT), as when a quota is full. Any other failure may have made
// it. For other modes, and with anything on stdout, it is a failure as any
// other.
const ExitNothingMade = 73

// makes reports whether mode makes a volume or a snapshot.
func makes(mode providers.Mode) bool {
	return mode == providers.ModeVolumeCreate || mode == providers.ModeSnapshotCreate || mode == providers.ModeVolumeFromSnapshot
}

// DefaultPath is the PATH a script gets unless the provider sets one.
const DefaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// DefaultKillDelay is how long a script has to exit after SIGTERM before
// it gets SIGKILL. It is shorter than the time the server gives calls to
// end when it stops (the job queue's shutdown timeout, 4 seconds), so a
// script is gone before the server is.
const DefaultKillDelay = 3 * time.Second

// Options configures a Runner beyond its declaration.
type Options struct {
	// RunDir is the directory the calls' working directories are made
	// in (storage.data_dir/provider-runs). Required.
	RunDir string
	// KillDelay is DefaultKillDelay when zero.
	KillDelay time.Duration
	// LookupEnv reads the control server's environment for pass_env;
	// os.LookupEnv when nil.
	LookupEnv func(string) (string, bool)
	Clock     clock.Clock
}

// Runner is a script provider.
type Runner struct {
	decl config.Provider
	opts Options
}

// New returns the Runner for a declared script provider.
func New(decl config.Provider, o Options) *Runner {
	if o.KillDelay <= 0 {
		o.KillDelay = DefaultKillDelay
	}
	if o.LookupEnv == nil {
		o.LookupEnv = os.LookupEnv
	}
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	return &Runner{decl: decl, opts: o}
}

// Factory returns a providers.Factory making Runners with o.
func Factory(o Options) providers.Factory {
	return func(decl config.Provider) (providers.Provider, error) {
		if decl.Type != config.ProviderTypeScript {
			return nil, fmt.Errorf("providers: provider %s has the type %q, which isn't supported yet", decl.Name, decl.Type)
		}
		return New(decl, o), nil
	}
}

// env is the script's whole environment.
func (r *Runner) env(dir string, mode providers.Mode) []string {
	vars := map[string]string{"PATH": DefaultPath, "LANG": "C.UTF-8"}
	for _, name := range r.decl.PassEnv {
		if v, ok := r.opts.LookupEnv(name); ok {
			vars[name] = v
		}
	}
	for _, e := range r.decl.Env {
		vars[e.Name] = e.Value.Reveal()
	}
	vars["HOME"], vars["TMPDIR"] = dir, dir
	vars["TIDEPOOL_PROVIDER"], vars["TIDEPOOL_PROVIDER_MODE"] = r.decl.Name, string(mode)
	out := make([]string, 0, len(vars))
	for k, v := range vars {
		out = append(out, k+"="+v)
	}
	return out
}

func (r *Runner) fail(mode providers.Mode, kind providers.Kind, code int, stderr string, err error) *providers.Error {
	return &providers.Error{Provider: r.decl.Name, Mode: mode, Kind: kind, ExitCode: code, Stderr: stderr, Err: err}
}

var (
	errTimeout  = errors.New("timed out")
	errDeadline = errors.New("timed out: the caller's deadline passed")
)

// Call runs the script for req.
func (r *Runner) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	if err := ctx.Err(); err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindCancelled, 0, "", err)
	}
	in, err := json.Marshal(req)
	if err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "", err)
	}
	dir, err := r.workDir()
	if err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	callCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	timer := r.opts.Clock.AfterFunc(r.decl.Script.Timeout.Std(), func() { cancel(errTimeout) })
	defer timer.Stop()

	res, err := Exec(callCtx, Command{Path: r.decl.Script.Path, Args: []string{string(req.Mode)}, Dir: dir,
		Env: r.env(dir, req.Mode), Stdin: in, KillDelay: r.opts.KillDelay, Clock: r.opts.Clock})
	stderr := res.Stderr
	if err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, stderr, err)
	}
	// A script that finished what it was asked answers it, even if the
	// call was cut short as it did: the work is done.
	interrupted := callCtx.Err() != nil
	if res.Code == 0 && !res.StdoutOver {
		resp, err := providers.ParseResponse(res.Stdout)
		if err == nil {
			return resp, nil
		}
		if !interrupted {
			return providers.Response{}, r.fail(req.Mode, providers.KindResponse, 0, stderr, err)
		}
	}
	switch {
	case errors.Is(context.Cause(callCtx), errTimeout):
		return providers.Response{}, r.fail(req.Mode, providers.KindTimeout, res.Code, stderr, errTimeout)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		// The caller's own deadline is a timeout too.
		return providers.Response{}, r.fail(req.Mode, providers.KindTimeout, res.Code, stderr, errDeadline)
	case interrupted:
		return providers.Response{}, r.fail(req.Mode, providers.KindCancelled, res.Code, stderr, ctx.Err())
	case res.Code == ExitUnsupported:
		return providers.Response{}, r.fail(req.Mode, providers.KindUnsupported, res.Code, stderr, providers.ErrUnsupported)
	case res.Code != 0:
		perr := r.fail(req.Mode, providers.KindExit, res.Code, stderr, fmt.Errorf("exited with status %d", res.Code))
		// One that wrote anything as well may name what it made there.
		perr.Untouched = res.Code == ExitNothingMade && makes(req.Mode) && len(res.Stdout) == 0 && !res.StdoutOver
		return providers.Response{}, perr
	}
	return providers.Response{}, r.fail(req.Mode, providers.KindResponse, 0, stderr,
		fmt.Errorf("the output is over %d bytes", providers.MaxResponse))
}

// workDir makes the call's own working directory.
func (r *Runner) workDir() (string, error) {
	return MakeRunDir(r.opts.RunDir)
}

// RunNameLen is the length of a call's working directory's name.
const RunNameLen = 8

// MakeRunDir makes a call's working directory in runDir, made first if
// needed, with mode 0700. Its name is RunNameLen random characters
// rather than the provider's name, so the paths under it stay short: a
// plugin's Unix socket has to fit in 104 bytes on macOS and 108 on
// Linux.
func MakeRunDir(runDir string) (string, error) {
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return "", fmt.Errorf("making the run directory: %w", err)
	}
	dir := filepath.Join(runDir, strings.ToLower(rand.Text()[:RunNameLen]))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", fmt.Errorf("making the run directory: %w", err)
	}
	return dir, nil
}

// Command is a process Exec runs.
type Command struct {
	// Path is the executable, run with Args and no shell.
	Path string
	Args []string
	// Dir is its working directory, and Env its whole environment.
	Dir string
	Env []string
	// Stdin is written to its standard input, which is then closed.
	Stdin []byte
	// MaxStdout is how much of its standard output is kept, from the
	// start; providers.MaxResponse when zero. With TailStdout, the last
	// MaxStdout bytes are kept instead, after TruncatedMarker.
	MaxStdout  int
	TailStdout bool
	// KillDelay is how long it has after SIGTERM before SIGKILL.
	KillDelay time.Duration
	// Hurry, once closed, cuts the time left after SIGTERM to
	// HurryDelay: a server shutting down can't wait out a long
	// KillDelay. Both are optional.
	Hurry      <-chan struct{}
	HurryDelay time.Duration
	Clock      clock.Clock
}

// Result is how a process Exec ran ended.
type Result struct {
	// Code is its exit status; -1 when it was killed.
	Code int
	// Stdout is what it wrote to standard output, as Command says;
	// StdoutOver reports that a head-kept output was cut.
	Stdout     []byte
	StdoutOver bool
	// Stderr is the last providers.MaxStderr bytes of its standard
	// error, after TruncatedMarker when cut.
	Stderr string
}

// Exec runs c in a process group of its own and waits for it, stopping
// the group as Runner.Call describes when ctx ends: SIGTERM, and SIGKILL
// c.KillDelay later, or c.HurryDelay after c.Hurry closes if that is
// sooner; whatever it leaves in its group is killed when it exits. The error is one starting it. Other provider types that run a
// program, such as OpenTofu, run it with Exec too.
func Exec(ctx context.Context, c Command) (Result, error) {
	if c.MaxStdout <= 0 {
		c.MaxStdout = providers.MaxResponse
	}
	if c.KillDelay <= 0 {
		c.KillDelay = DefaultKillDelay
	}
	if c.Clock == nil {
		c.Clock = clock.New()
	}
	// The pipes are the runner's own, rather than exec's, so Wait returns
	// when the process exits even if something it started still holds
	// them; that is killed with the group afterwards.
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return Result{}, err
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		closeAll(stdinR, stdinW)
		return Result{}, err
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		closeAll(stdinR, stdinW, stdoutR, stdoutW)
		return Result{}, err
	}
	// #nosec G204 -- the operator declares the program; its arguments
	// are fixed words or paths Tidepool made, and no shell is involved.
	cmd := exec.Command(c.Path, c.Args...)
	cmd.Dir, cmd.Env = c.Dir, c.Env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdinR, stdoutW, stderrW
	cmd.SysProcAttr = sysProcAttr()
	err = cmd.Start()
	closeAll(stdinR, stdoutW, stderrW)
	if err != nil {
		closeAll(stdinW, stdoutR, stderrR)
		return Result{}, err
	}
	pgid := cmd.Process.Pid

	var out interface {
		ReadFrom(*os.File) (int64, error)
	}
	head := &limitedBuffer{max: c.MaxStdout}
	tail := &tailBuffer{max: c.MaxStdout}
	out = head
	if c.TailStdout {
		out = tail
	}
	errOut := &tailBuffer{max: providers.MaxStderr}
	var wg sync.WaitGroup
	wg.Go(func() {
		// A process that exits without reading its input is not an error.
		_, _ = stdinW.Write(c.Stdin)
		_ = stdinW.Close()
	})
	wg.Go(func() { _, _ = out.ReadFrom(stdoutR) })
	wg.Go(func() { _, _ = errOut.ReadFrom(stderrR) })

	// exited is closed, and the kill timer armed, under killMu, so a
	// process that exits as its context ends isn't signalled afterwards.
	exited := make(chan struct{})
	var kill, hurried clock.Timer
	var killMu sync.Mutex
	killGroup := func() { _ = syscall.Kill(-pgid, syscall.SIGKILL) }
	go func() {
		select {
		case <-ctx.Done():
			killMu.Lock()
			defer killMu.Unlock()
			select {
			case <-exited:
				return
			default:
			}
			_ = syscall.Kill(-pgid, syscall.SIGTERM)
			kill = c.Clock.AfterFunc(c.KillDelay, killGroup)
			if c.Hurry != nil {
				go func() {
					select {
					case <-c.Hurry:
						killMu.Lock()
						defer killMu.Unlock()
						select {
						case <-exited:
							return
						default:
						}
						// The sooner of the two kills the group; both
						// stop once it exits.
						hurried = c.Clock.AfterFunc(c.HurryDelay, killGroup)
					case <-exited:
					}
				}()
			}
		case <-exited:
		}
	}()
	_ = cmd.Wait()
	killMu.Lock()
	close(exited)
	for _, t := range []clock.Timer{kill, hurried} {
		if t != nil {
			t.Stop()
		}
	}
	killMu.Unlock()
	// Whatever the process left running goes with it, so the pipes
	// close. Something that left the group could still hold them: they
	// are closed on this side KillDelay later.
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	backstopDelay := c.KillDelay
	if c.Hurry != nil && c.HurryDelay > 0 {
		backstopDelay = c.HurryDelay
	}
	backstop := c.Clock.AfterFunc(backstopDelay, func() { closeAll(stdinW, stdoutR, stderrR) })
	wg.Wait()
	backstop.Stop()
	closeAll(stdoutR, stderrR)
	res := Result{Code: cmd.ProcessState.ExitCode(), Stdout: head.buf.Bytes(), StdoutOver: head.over, Stderr: errOut.String()}
	if c.TailStdout {
		res.Stdout = []byte(tail.String())
	}
	return res, nil
}

func closeAll(fs ...*os.File) {
	for _, f := range fs {
		_ = f.Close()
	}
}

// limitedBuffer keeps the first max bytes and notes there were more.
type limitedBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (b *limitedBuffer) ReadFrom(r *os.File) (int64, error) {
	chunk := make([]byte, 32<<10)
	var n int64
	for {
		k, err := r.Read(chunk)
		n += int64(k)
		if room := max(b.max-b.buf.Len(), 0); k > room {
			b.buf.Write(chunk[:room])
			b.over = true
		} else {
			b.buf.Write(chunk[:k])
		}
		if err != nil {
			return n, err
		}
	}
}

// TruncatedMarker starts kept stderr that was cut.
const TruncatedMarker = "[earlier output cut]\n"

// tailBuffer keeps the last max bytes.
type tailBuffer struct {
	buf []byte
	max int
	cut bool
}

func (b *tailBuffer) ReadFrom(r *os.File) (int64, error) {
	chunk := make([]byte, 32<<10)
	var n int64
	for {
		k, err := r.Read(chunk)
		n += int64(k)
		b.buf = append(b.buf, chunk[:k]...)
		if len(b.buf) > b.max {
			b.buf = append(b.buf[:0], b.buf[len(b.buf)-b.max:]...)
			b.cut = true
		}
		if err != nil {
			return n, err
		}
	}
}

func (b *tailBuffer) String() string {
	if b.cut {
		return TruncatedMarker + string(b.buf)
	}
	return string(b.buf)
}
