package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/agentbin"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Self-upgrade (PRD §7.6.4). When the control server names a version
// other than the agent's as its tunnel opens, the agent downloads the
// server's binary for its architecture over the agent listener, checks
// its signature against the TLS CA and its hash, checks that it runs
// and names that version, keeps the running binary beside it as .old,
// renames the new one into place and runs it in its own process (exec)
// with the same arguments and environment.
//
// The new agent is on trial until a tunnel has stayed open for
// stableAfter. It rolls back, putting the old binary in place and
// running it, when it exited or crashed during the trial (it finds the
// trial started and not ended cleanly as it starts again), or when the
// control server refuses its tunnel, over a TLS connection the agent
// verified, with a 4xx other than 401, 408 and 429. A TLS failure, a
// server that is down or unreachable, a timeout or a 5xx is retried
// with the usual backoff: a network attacker can cause those.
//
// A download that fails for a temporary reason (the network, a timeout,
// any answer but 200) is tried again on a backoff of its own, without
// being recorded. A binary the agent refused after checking it, or
// couldn't install, is recorded, reported in the next tunnel's hello and
// not tried again for FailedRetry.
const (
	// FailedRetry is how long a binary whose upgrade failed isn't tried
	// again.
	FailedRetry = time.Hour
	// downloadTimeout bounds a download.
	downloadTimeout = 10 * time.Minute
	// versionTimeout bounds the new binary's `version`.
	versionTimeout = 10 * time.Second
	// busyTries and busyWait bound running a new binary that is "text
	// file busy".
	busyTries = 20
	busyWait  = 50 * time.Millisecond
	// upgradeFile keeps the upgrade's state in the state directory.
	upgradeFile = "upgrade.json"
	// tempPrefix starts the temporary files of downloads.
	tempPrefix = ".tidepool-upgrade-"
	// maxDownloadWait bounds the wait after a download that failed for
	// a temporary reason.
	maxDownloadWait = 15 * time.Minute
	// maxReported bounds a reported error; the control server logs and
	// audits at most 128 bytes of it.
	maxReported = 128
)

// errSameBinary means the server serves the binary the agent runs,
// though it names another version, as for a build without one: there is
// nothing to upgrade to.
var errSameBinary = errors.New("agent: the control server serves the binary the agent runs")

// errSkipped means the served binary failed less than FailedRetry ago.
var errSkipped = errors.New("agent: the binary failed recently")

// tempError is a download that failed for a reason that may pass: it is
// tried again, and not recorded.
type tempError struct {
	err        error
	retryAfter time.Duration
}

func (e *tempError) Error() string { return e.err.Error() }
func (e *tempError) Unwrap() error { return e.err }

// upgradeState is upgradeFile: an upgrade on trial, and the last one
// that failed.
type upgradeState struct {
	Pending *pendingUpgrade `json:"pending,omitempty"`
	Failed  *failedUpgrade  `json:"failed,omitempty"`
}

// pendingUpgrade is an upgrade whose new binary is, or is about to be,
// in place. The old binary is the executable's path with ".old".
type pendingUpgrade struct {
	From   string    `json:"from"`
	To     string    `json:"to"`
	SHA256 string    `json:"sha256"`
	At     time.Time `json:"at"`
	// Started is set when the new binary starts, and Clean when it
	// stops cleanly: started and not clean means it exited or crashed.
	Started bool `json:"started"`
	Clean   bool `json:"clean"`
}

// failedUpgrade is an upgrade that failed or was rolled back.
type failedUpgrade struct {
	Version  string    `json:"version"`
	Target   string    `json:"target"`
	SHA256   string    `json:"sha256,omitempty"`
	Error    string    `json:"error"`
	At       time.Time `json:"at"`
	Reported bool      `json:"reported"`
}

// skipKey names what a failure keeps the agent from trying again: the
// binary, or the version when the binary's hash isn't known.
func skipKey(target, sum string) string {
	if sum != "" {
		return "sha256:" + sum
	}
	return "version:" + target
}

// upgrader is the agent's upgrade state, used only from Run.
type upgrader struct {
	exe  string
	arch string
	// keys are the trusted TLS CA roots' keys, any of which may sign a
	// binary (§8.7.4).
	keys       func() []*ecdsa.PublicKey
	exec       func(path string, args, env []string) error
	args       []string
	runVersion func(ctx context.Context, path string) (string, error)

	// skip holds what not to upgrade to, until when; same the versions
	// whose binary is the agent's own.
	skip map[string]time.Time
	same map[string]bool
	// next is when a download that failed for a temporary reason is
	// tried again, on backoff.
	next    time.Time
	backoff Backoff
	// last is the last failure; reported once a hello carried it.
	last *failedUpgrade
	// pending is the upgrade this binary is on trial for.
	pending *pendingUpgrade
}

// newUpgrader sets up upgrades, which are off without an executable or
// with no trusted root whose key is ECDSA; New sets keys.
func newUpgrader(o Options) *upgrader {
	u := &upgrader{exe: o.Executable, arch: o.Arch, exec: o.Exec, args: o.Args, runVersion: o.RunVersion,
		skip: map[string]time.Time{}, same: map[string]bool{}}
	// The CA file's keys, until New gives the agent's trusted roots.
	var static []*ecdsa.PublicKey
	for _, c := range certificates(o.CAPEM) {
		if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok {
			static = append(static, k)
		}
	}
	u.keys = func() []*ecdsa.PublicKey { return static }
	if u.exec == nil {
		u.exec = execSelf
	}
	if u.args == nil {
		u.args = os.Args
	}
	if u.runVersion == nil {
		u.runVersion = runVersion
	}
	return u
}

// verify reports whether sig is a trusted root's signature of the
// binary of version target whose SHA-256 is sum.
func (u *upgrader) verify(target string, sum [sha256.Size]byte, sig []byte) bool {
	for _, k := range u.keys() {
		if agentbin.Verify(k, u.arch, target, sum, sig) {
			return true
		}
	}
	return false
}

// execSelf replaces the process with path, every file descriptor but
// stdin, stdout and stderr closed: Go opens its own close-on-exec, and
// any the agent inherited are marked so here.
func execSelf(path string, args, env []string) error {
	closeOnExec()
	return syscall.Exec(path, args, env) // #nosec G204 -- the agent's own binary, checked before it was installed.
}

// closeOnExec marks every open file descriptor above stderr
// close-on-exec.
func closeOnExec() {
	for _, dir := range []string{"/proc/self/fd", "/dev/fd"} {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if fd, err := strconv.Atoi(e.Name()); err == nil && fd > 2 {
				syscall.CloseOnExec(fd)
			}
		}
		return
	}
}

// runVersion runs `path version` and returns what it printed.
func runVersion(ctx context.Context, path string) (string, error) {
	out, err := exec.CommandContext(ctx, path, "version").Output() // #nosec G204 -- the binary the agent just checked.
	return string(out), err
}

// on reports whether the agent can upgrade.
func (u *upgrader) on() bool { return u.exe != "" && len(u.keys()) > 0 }

// backup is where the running binary is kept during an upgrade.
func (u *upgrader) backup() string { return u.exe + ".old" }

// saveUpgrade writes the upgrade state, logging a failure.
func (a *Agent) saveUpgrade() {
	if err := saveUpgrade(a.dir, upgradeState{Pending: a.up.pending, Failed: a.up.last}); err != nil {
		a.log.Error("agent: saving the upgrade state", slog.String("error", err.Error()))
	}
}

// resumeUpgrade reads the upgrade state as the agent starts: it removes
// downloads a crash left, starts the trial of a new binary, rolls back
// one that exited or crashed during its trial, notes one that didn't
// start, and loads the last failure.
func (a *Agent) resumeUpgrade() {
	u := a.up
	if !u.on() {
		return
	}
	if stale, _ := filepath.Glob(filepath.Join(filepath.Dir(u.exe), tempPrefix+"*")); len(stale) > 0 {
		for _, f := range stale {
			_ = os.Remove(f)
		}
		a.log.Info("agent: removed unfinished downloads", slog.Int("files", len(stale)))
	}
	st, err := loadUpgrade(a.dir)
	if err != nil {
		a.log.Warn("agent: reading the upgrade state; starting without it", slog.String("error", err.Error()))
		return
	}
	if f := st.Failed; f != nil {
		u.last = f
		u.skip[skipKey(f.Target, f.SHA256)] = f.At.Add(FailedRetry)
	}
	p := st.Pending
	switch {
	case p == nil:
		return
	case p.To != a.version:
		_ = os.Remove(u.backup())
		if sum, err := hashFile(u.exe); err == nil && hex.EncodeToString(sum) != p.SHA256 {
			// The agent stopped before the new binary was put in place:
			// it never ran, so nothing failed.
			a.saveUpgrade()
			a.log.Info("agent: an upgrade stopped before its binary was installed", slog.String("target", p.To))
			return
		}
		a.fail(a.version, p.To, p.SHA256, errors.New("the upgraded agent didn't start"))
		return
	case p.Started && !p.Clean:
		u.pending = p
		a.rollback(errors.New("the upgraded agent exited before its tunnel stayed open"))
		return
	}
	p.Started, p.Clean = true, false
	u.pending = p
	a.saveUpgrade()
	a.log.Info("agent: running an upgraded binary on trial", slog.String("from", p.From), slog.String("version", a.version))
}

// stopUpgrade notes, as the agent stops cleanly, that a binary on
// trial didn't crash.
func (a *Agent) stopUpgrade() {
	if p := a.up.pending; p != nil {
		p.Clean = true
		a.saveUpgrade()
	}
}

// commitUpgrade ends a new binary's trial once its tunnel has stayed
// open, keeping it, and reports whether there was one.
func (a *Agent) commitUpgrade() bool {
	u := a.up
	p := u.pending
	if p == nil {
		return false
	}
	u.pending = nil
	_ = os.Remove(u.backup())
	a.saveUpgrade()
	a.log.Info("agent: upgraded", slog.String("from", p.From), slog.String("version", a.version))
	return true
}

// fail records a failed upgrade from version to target, to report and
// not to try again for FailedRetry.
func (a *Agent) fail(version, target, sum string, err error) {
	msg := err.Error()
	if len(msg) > maxReported {
		msg = strings.ToValidUTF8(msg[:maxReported-3], "") + "..."
	}
	f := &failedUpgrade{Version: version, Target: target, SHA256: sum, Error: msg, At: a.clock.Now()}
	a.up.last = f
	a.up.skip[skipKey(target, sum)] = f.At.Add(FailedRetry)
	a.saveUpgrade()
	a.log.Error("agent: the upgrade failed", slog.String("version", version), slog.String("target", target),
		slog.String("error", err.Error()), slog.String("retry_after", FailedRetry.String()))
}

// hello is the agent's hello, with the last failed upgrade until a
// hello carried it.
func (a *Agent) hello() tunnel.Hello {
	h := tunnel.Hello{Version: a.version, Arch: a.up.arch}
	if f := a.up.last; f != nil && !f.Reported {
		h.UpgradeTarget, h.UpgradeError = f.Target, f.Error
	}
	return h
}

// helloSent notes that a tunnel's hello carried the last failure.
func (a *Agent) helloSent(h tunnel.Hello) {
	if f := a.up.last; f != nil && h.UpgradeError != "" && !f.Reported {
		f.Reported = true
		a.saveUpgrade()
	}
}

// trialFault rolls back a binary on trial when err, the control
// server's answer to its tunnel, points at the agent, once the bootstrap
// under way ends, and reports whether it tried.
func (a *Agent) trialFault(ctx context.Context, err error) bool {
	if a.up.pending == nil || !agentFault(err) {
		return false
	}
	// The bootstrap under way ends first, and none starts, as for an
	// upgrade.
	if !a.boot.claimWhenIdle(ctx) {
		return false
	}
	defer a.boot.release()
	a.rollback(fmt.Errorf("the upgraded agent's tunnel failed: %w", err))
	return true
}

// agentFault reports whether the control server's answer to a tunnel
// points at the agent: a 4xx other than a refused certificate, a timeout
// or a limit. Only an HTTP answer counts, which arrives over a TLS
// connection the agent verified; a TLS failure doesn't, since a network
// attacker can cause one.
func agentFault(err error) bool {
	var se *tunnel.StatusError
	return errors.As(err, &se) && se.Status >= 400 && se.Status < 500 && se.Status != http.StatusUnauthorized &&
		se.Status != http.StatusRequestTimeout && se.Status != http.StatusTooManyRequests
}

// rollback puts the old binary back and runs it. When that fails, the
// agent goes on with the new binary.
func (a *Agent) rollback(why error) {
	u := a.up
	p := u.pending
	u.pending = nil
	// The old binary may not know the setting that has a host's sshd take
	// only certificates that name it. This comes before the rename: until
	// that, the next start rolls back again.
	if err := a.handOverNames(); err != nil {
		a.log.Error("agent: couldn't have the old binary take the setting for certificates that name this host out; take "+nameSetting+
			" and "+nameUserSetting+" out of sshd's settings before the control server is downgraded", slog.String("error", err.Error()))
	}
	if err := os.Rename(u.backup(), u.exe); err != nil {
		a.log.Error("agent: rolling back the upgrade failed; keeping the new binary", slog.String("why", why.Error()),
			slog.String("error", err.Error()))
		a.saveUpgrade()
		return
	}
	_ = syncDir(filepath.Dir(u.exe))
	a.fail(p.From, p.To, p.SHA256, fmt.Errorf("rolled back: %w", why))
	a.log.Warn("agent: rolled back the upgrade; restarting", slog.String("version", p.From))
	err := a.replace()
	a.log.Error("agent: restarting after the rollback failed", slog.String("error", err.Error()))
}

// replace runs the binary in place in this process's stead, once the
// direct sessions whose access was taken away have ended. It returns only
// when that fails.
func (a *Agent) replace() error {
	defer a.direct.settle()()
	return a.up.exec(a.up.exe, a.up.args, os.Environ())
}

// upgradeAt returns when the agent should next try to upgrade to sv,
// the version the control server named, and false when it shouldn't.
func (a *Agent) upgradeAt(sv string) (time.Time, bool) {
	u := a.up
	if !u.on() || sv == "" || sv == a.version || u.pending != nil || u.same[sv] {
		return time.Time{}, false
	}
	at := u.next
	if until, ok := u.skip[skipKey(sv, "")]; ok && until.After(at) {
		at = until
	}
	return at, true
}

// upgrade tries to upgrade the agent to target, the server's version,
// with id's certificate. When it succeeds the process is replaced and it
// doesn't return: closeTunnel ends the tunnel first. It reports whether
// it recorded a failure, which the next tunnel's hello reports.
func (a *Agent) upgrade(ctx context.Context, id Identity, target string, closeTunnel func()) bool {
	u := a.up
	a.log.Info("agent: the control server runs another version; upgrading", slog.String("version", a.version),
		slog.String("target", target))
	sum, err := a.tryUpgrade(ctx, id, target, closeTunnel)
	var te *tempError
	switch {
	case ctx.Err() != nil:
	case errors.Is(err, errSameBinary):
		u.same[target] = true
		a.log.Info("agent: the control server serves this agent's own binary; not upgrading", slog.String("target", target))
	case errors.Is(err, errSkipped):
		u.next = u.skip[skipKey(target, sum)]
		a.log.Info("agent: not trying a binary that failed again yet", slog.String("target", target), slog.String("sha256", sum),
			slog.String("until", u.next.Format(time.RFC3339)))
	case errors.As(err, &te):
		wait := max(u.backoff.Next(), te.retryAfter)
		u.next = a.clock.Now().Add(wait)
		a.log.Warn("agent: downloading the upgrade failed; trying again", slog.String("target", target),
			slog.String("error", err.Error()), slog.String("wait", wait.String()))
	default:
		u.backoff.Reset()
		u.next = time.Time{}
		a.fail(a.version, target, sum, err)
		return true
	}
	return false
}

func (a *Agent) tryUpgrade(ctx context.Context, id Identity, target string, closeTunnel func()) (string, error) {
	u := a.up
	dctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	tmp, sum, err := a.download(dctx, id, target)
	if err != nil {
		return sum, err
	}
	defer func() { _ = os.Remove(tmp) }()
	vctx, vcancel := context.WithTimeout(ctx, versionTimeout)
	out, err := a.newVersion(vctx, tmp)
	vcancel()
	if err != nil {
		return sum, fmt.Errorf("the new binary doesn't run: %w", err)
	}
	if v := strings.TrimSpace(out); v != target {
		return sum, fmt.Errorf("the new binary is version %q, not %q", clipServer(v), target)
	}
	backup := u.backup()
	_ = os.Remove(backup)
	if err := os.Link(u.exe, backup); err != nil {
		return sum, fmt.Errorf("keeping the running binary: %w", err)
	}
	u.pending = &pendingUpgrade{From: a.version, To: target, SHA256: sum, At: a.clock.Now()}
	if err := saveUpgrade(a.dir, upgradeState{Pending: u.pending, Failed: u.last}); err != nil {
		u.pending = nil
		_ = os.Remove(backup)
		return sum, fmt.Errorf("saving the upgrade state: %w", err)
	}
	// putBack restores the running binary when the new one won't run.
	putBack := func() error {
		u.pending = nil
		err := os.Rename(backup, u.exe)
		a.saveUpgrade()
		return err
	}
	if err := os.Rename(tmp, u.exe); err != nil {
		u.pending = nil
		_ = os.Remove(backup)
		a.saveUpgrade()
		return sum, fmt.Errorf("replacing the binary: %w", err)
	}
	_ = syncDir(filepath.Dir(u.exe))
	if ctx.Err() != nil {
		// The agent is stopping: a new binary started now would be
		// stopped during its trial.
		return sum, errors.Join(ctx.Err(), putBack())
	}
	a.log.Info("agent: installed the new binary; restarting", slog.String("version", a.version), slog.String("target", target))
	closeTunnel()
	eerr := a.replace()
	// The exec failed: the old binary goes back.
	return sum, fmt.Errorf("starting the new binary: %w", errors.Join(eerr, putBack()))
}

// newVersion runs the new binary's `version`. Linux doesn't run a file
// that is open for writing: a process the agent started while the
// download was being written holds a copy of the open file until its own
// exec, so the binary may be busy a moment longer, which says nothing
// about the binary.
func (a *Agent) newVersion(ctx context.Context, path string) (string, error) {
	for try := 1; ; try++ {
		out, err := a.up.runVersion(ctx, path)
		if !errors.Is(err, syscall.ETXTBSY) || try == busyTries {
			return out, err
		}
		select {
		case <-ctx.Done():
			return "", err
		case <-a.clock.After(busyWait):
		}
	}
}

// readErrs records whether a read failed, to tell a download that broke
// off from a file that couldn't be written.
type readErrs struct {
	r   io.Reader
	err error
}

func (r *readErrs) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		r.err = err
	}
	return n, err
}

// download fetches target's binary for the agent's architecture from
// the agent listener into a temporary file beside the agent's binary,
// checking its signature and hash, and returns the file and the hash.
func (a *Agent) download(ctx context.Context, id Identity, target string) (string, string, error) {
	u := a.up
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, a.url+"/agent/binary?arch="+u.arch, nil)
	tr := &http.Transport{TLSClientConfig: tlsConfig(a.trust.pool(), a.clock.Now, &id.Cert), DialContext: a.dial, DisableKeepAlives: true,
		TLSHandshakeTimeout: tunnel.HandshakeTimeout, ResponseHeaderTimeout: tunnel.ResponseTimeout}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, CheckRedirect: tunnel.NoRedirects}).Do(req)
	if err != nil {
		return "", "", &tempError{err: fmt.Errorf("downloading: %w", err)}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
		err := responseError(resp, data)
		te := &tempError{err: fmt.Errorf("downloading: %w", err)}
		var ae *APIError
		if errors.As(err, &ae) {
			te.retryAfter = ae.RetryAfter
		}
		return "", "", te
	}
	if v := resp.Header.Get(agentbin.HeaderBinaryVersion); v != target {
		return "", "", fmt.Errorf("the control server serves a binary of version %q, not its own %q", clipServer(v), target)
	}
	sum, err := hex.DecodeString(resp.Header.Get(agentbin.HeaderSHA256))
	if err != nil || len(sum) != sha256.Size {
		return "", "", errors.New("the binary's hash is missing or malformed")
	}
	hexSum := hex.EncodeToString(sum)
	if until, ok := u.skip[skipKey(target, hexSum)]; ok && a.clock.Now().Before(until) {
		return "", hexSum, errSkipped
	}
	sig, err := base64.StdEncoding.DecodeString(resp.Header.Get(agentbin.HeaderSignature))
	if err != nil || !u.verify(target, [sha256.Size]byte(sum), sig) {
		return "", hexSum, errors.New("the binary's signature doesn't match the control server's CA")
	}
	if own, err := hashFile(u.exe); err == nil && bytes.Equal(own, sum) {
		return "", hexSum, errSameBinary
	}
	f, err := os.CreateTemp(filepath.Dir(u.exe), tempPrefix+"*")
	if err != nil {
		return "", hexSum, fmt.Errorf("writing the new binary: %w", err)
	}
	h := sha256.New()
	body := &readErrs{r: io.LimitReader(resp.Body, agentbin.MaxSize+1)}
	n, cerr := io.Copy(io.MultiWriter(f, h), body)
	switch {
	case body.err != nil:
		err = &tempError{err: fmt.Errorf("downloading: %w", body.err)}
	case cerr != nil:
		err = fmt.Errorf("writing the new binary: %w", cerr)
	case n > agentbin.MaxSize:
		err = fmt.Errorf("the binary is larger than %d bytes", agentbin.MaxSize)
	case !bytes.Equal(h.Sum(nil), sum):
		err = errors.New("the binary doesn't match its signed hash")
	default:
		err = a.likeOwn(f)
	}
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		_ = os.Remove(f.Name())
		return "", hexSum, err
	}
	return f.Name(), hexSum, nil
}

// likeOwn gives the new binary, once its hash matched, the running
// binary's mode, and its owner where the agent may.
func (a *Agent) likeOwn(f *os.File) error {
	fi, err := os.Stat(a.up.exe)
	if err != nil {
		return fmt.Errorf("reading the running binary's mode: %w", err)
	}
	if err := f.Chmod(fi.Mode().Perm()); err != nil {
		return fmt.Errorf("writing the new binary: %w", err)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		_ = f.Chown(int(st.Uid), int(st.Gid))
	}
	return nil
}

// hashFile returns path's SHA-256.
func hashFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the agent's own binary.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// clipServer cuts a string the server sent to 64 bytes for an error.
func clipServer(s string) string {
	if len(s) <= 64 {
		return s
	}
	return strings.ToValidUTF8(s[:64], "") + "..."
}

// loadUpgrade reads upgradeFile; a missing one is an empty state.
func loadUpgrade(dir string) (upgradeState, error) {
	var st upgradeState
	data, err := os.ReadFile(filepath.Join(dir, upgradeFile)) // #nosec G304 -- the operator's state directory.
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return upgradeState{}, fmt.Errorf("%s: %w", upgradeFile, err)
	}
	return st, nil
}

// saveUpgrade writes upgradeFile, or removes it for an empty state.
func saveUpgrade(dir string, st upgradeState) error {
	if st.Pending == nil && st.Failed == nil {
		if err := os.Remove(filepath.Join(dir, upgradeFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(st)
	return writeFile(dir, upgradeFile, b)
}
