// Package script runs script providers (PRD §7.3.1): an executable run
// once per call, as "<path> <mode>", with no shell between. The request
// is JSON on its stdin and the response JSON on its stdout; what it
// writes to stderr is kept, cut to its last providers.MaxStderr bytes,
// for the progress log. Exit 0 is success, 64 (EX_USAGE) means the mode
// isn't supported, and anything else is a failure.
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

	res, err := r.run(callCtx, dir, req.Mode, in)
	stderr := res.stderr
	if err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, stderr, err)
	}
	// A script that finished what it was asked answers it, even if the
	// call was cut short as it did: the work is done.
	interrupted := callCtx.Err() != nil
	if res.code == 0 && !res.stdoutOver {
		resp, err := providers.ParseResponse(res.stdout)
		if err == nil {
			return resp, nil
		}
		if !interrupted {
			return providers.Response{}, r.fail(req.Mode, providers.KindResponse, 0, stderr, err)
		}
	}
	switch {
	case errors.Is(context.Cause(callCtx), errTimeout):
		return providers.Response{}, r.fail(req.Mode, providers.KindTimeout, res.code, stderr, errTimeout)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		// The caller's own deadline is a timeout too.
		return providers.Response{}, r.fail(req.Mode, providers.KindTimeout, res.code, stderr, errDeadline)
	case interrupted:
		return providers.Response{}, r.fail(req.Mode, providers.KindCancelled, res.code, stderr, ctx.Err())
	case res.code == ExitUnsupported:
		return providers.Response{}, r.fail(req.Mode, providers.KindUnsupported, res.code, stderr, providers.ErrUnsupported)
	case res.code != 0:
		return providers.Response{}, r.fail(req.Mode, providers.KindExit, res.code, stderr,
			fmt.Errorf("exited with status %d", res.code))
	}
	return providers.Response{}, r.fail(req.Mode, providers.KindResponse, 0, stderr,
		fmt.Errorf("the output is over %d bytes", providers.MaxResponse))
}

// workDir makes the call's own working directory.
func (r *Runner) workDir() (string, error) {
	if err := os.MkdirAll(r.opts.RunDir, 0o700); err != nil {
		return "", fmt.Errorf("making the run directory: %w", err)
	}
	dir := filepath.Join(r.opts.RunDir, r.decl.Name+"-"+rand.Text())
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", fmt.Errorf("making the run directory: %w", err)
	}
	return dir, nil
}

type result struct {
	code       int
	stdout     []byte
	stdoutOver bool
	stderr     string
}

// run starts the script and waits for it, stopping its process group
// when ctx ends. The error is one starting it; an exit status of -1
// means it was killed.
func (r *Runner) run(ctx context.Context, dir string, mode providers.Mode, in []byte) (result, error) {
	// The pipes are the runner's own, rather than exec's, so Wait returns
	// when the script exits even if something it started still holds
	// them; that is killed with the group afterwards.
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return result{}, err
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		closeAll(stdinR, stdinW)
		return result{}, err
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		closeAll(stdinR, stdinW, stdoutR, stdoutW)
		return result{}, err
	}
	// #nosec G204 -- the operator declares the script; the mode is one of
	// providers.Modes, and no shell is involved.
	cmd := exec.Command(r.decl.Script.Path, string(mode))
	cmd.Dir, cmd.Env = dir, r.env(dir, mode)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdinR, stdoutW, stderrW
	cmd.SysProcAttr = sysProcAttr()
	err = cmd.Start()
	closeAll(stdinR, stdoutW, stderrW)
	if err != nil {
		closeAll(stdinW, stdoutR, stderrR)
		return result{}, err
	}
	pgid := cmd.Process.Pid

	out := &limitedBuffer{max: providers.MaxResponse}
	errOut := &tailBuffer{max: providers.MaxStderr}
	var wg sync.WaitGroup
	wg.Go(func() {
		// A script that exits without reading its input is not an error.
		_, _ = stdinW.Write(in)
		_ = stdinW.Close()
	})
	wg.Go(func() { _, _ = out.ReadFrom(stdoutR) })
	wg.Go(func() { _, _ = errOut.ReadFrom(stderrR) })

	// exited is closed, and the kill timer armed, under killMu, so a
	// script that exits as its context ends isn't signalled afterwards.
	exited := make(chan struct{})
	var kill clock.Timer
	var killMu sync.Mutex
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
			kill = r.opts.Clock.AfterFunc(r.opts.KillDelay, func() { _ = syscall.Kill(-pgid, syscall.SIGKILL) })
		case <-exited:
		}
	}()
	_ = cmd.Wait()
	killMu.Lock()
	close(exited)
	if kill != nil {
		kill.Stop()
	}
	killMu.Unlock()
	// Whatever the script left running goes with it, so the pipes close.
	// Something that left the group could still hold them: they are
	// closed on this side KillDelay later.
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	backstop := r.opts.Clock.AfterFunc(r.opts.KillDelay, func() { closeAll(stdinW, stdoutR, stderrR) })
	wg.Wait()
	backstop.Stop()
	closeAll(stdoutR, stderrR)
	return result{code: cmd.ProcessState.ExitCode(), stdout: out.buf.Bytes(), stdoutOver: out.over, stderr: errOut.String()}, nil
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
