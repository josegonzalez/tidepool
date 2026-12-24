package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Network homes (§7.9.6). The network_mount step runs the template's
// mount script as root, at every boot, with the owner's account and the
// home's path in its environment, and checks the home is a mount point
// afterwards, so nothing the user writes lands on the server's disk by
// mistake. A script that keeps failing fails the step, or, when the
// template says so, gives the server a temporary home on its own disk.
// The control server asks the agent to run the unmount script before a
// stop or terminate, through an unmount stream.
//
// Each script gets TIDEPOOL_USER (the login), TIDEPOOL_UID, TIDEPOOL_GID,
// TIDEPOOL_HOME (the home's path), TIDEPOOL_SERVER_ID and TIDEPOOL_HOME_NEW,
// a path in the agent's state folder the mount script creates when the
// home it mounted is new, as when it made the user's folder, which seeds
// it (§7.9.2.1).

// Names in the state folder.
const (
	mountScriptName   = "home-mount"
	unmountScriptName = "home-unmount"
	homeNewName       = "home-new"
)

// networkEnv is a network home script's environment.
func networkEnv(a gen.AgentAccount, home, serverID, newFile string) []string {
	return []string{"TIDEPOOL_USER=" + a.Login, "TIDEPOOL_UID=" + strconv.Itoa(a.Uid), "TIDEPOOL_GID=" + strconv.Itoa(a.Gid),
		"TIDEPOOL_HOME=" + home, "TIDEPOOL_SERVER_ID=" + serverID, "TIDEPOOL_HOME_NEW=" + newFile}
}

// checkNetworkHome checks the account and home path a plan names: the
// scripts get them in their environment, and the home is made and
// checked at that path.
func checkNetworkHome(a gen.AgentAccount, nh *gen.AgentNetworkHome) error {
	if nh == nil {
		return errors.New("the plan names no network home")
	}
	if !loginRE.MatchString(a.Login) || a.Uid <= 0 || a.Gid <= 0 {
		return fmt.Errorf("the account %q isn't one the agent makes", a.Login)
	}
	h := nh.Home
	if !path.IsAbs(h) || path.Clean(h) != h || h == "/" || strings.ContainsAny(h, "\n\r\x00") {
		return fmt.Errorf("the network home's path %q isn't a clean absolute path", h)
	}
	return nil
}

// runScript writes script to the state folder as name, private to the
// agent with mode 0700, runs it as root with env through env(1), and
// removes it. It fails with the end of its output.
func (s steps) runScript(ctx context.Context, name, what, script string, env []string) (string, error) {
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return "", err
	}
	p := filepath.Join(s.stateDir, name)
	_ = os.Remove(p)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700) // #nosec G302 G304 -- the agent's own script, private to it.
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(script)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	defer func() { _ = os.Remove(p) }()
	if err != nil {
		return "", err
	}
	envCmd, err := s.sys.LookPath("env")
	if err != nil {
		return "", fmt.Errorf("env isn't installed: %w", err)
	}
	out := newTail(maxStepOutput)
	args := append(append([]string{}, env...), "/bin/sh", p)
	if err := s.sys.Run(ctx, out, envCmd, args...); err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("it ran out of time: %w", ctx.Err())
		}
		return "", &outputError{err: fmt.Errorf("the %s failed: %w", what, err), output: out.String()}
	}
	return out.String(), nil
}

// mounted reports whether p is a mount point.
func (s steps) mounted(p string) (bool, error) {
	info, err := s.sys.ReadFile(mountInfo)
	if err != nil {
		return false, fmt.Errorf("reading the mounts: %w", err)
	}
	return mountPoints(string(info))[p], nil
}

// networkMount is one attempt of the network_mount step: the template's
// mount script, unless the home is mounted already (as when the agent
// restarted during a run), and a check that the home is then a mount
// point. It reports whether the script said the home is new.
func (s steps) networkMount(ctx context.Context, a gen.AgentAccount, nh *gen.AgentNetworkHome, serverID string) (string, bool, error) {
	if err := checkNetworkHome(a, nh); err != nil {
		return "", false, err
	}
	if ok, err := s.mounted(nh.Home); err != nil || ok {
		return "the network home is already mounted at " + nh.Home, false, err
	}
	if err := s.sys.MkdirAll(nh.Home, 0o700); err != nil {
		return "", false, err
	}
	newFile := filepath.Join(s.stateDir, homeNewName)
	_ = os.Remove(newFile)
	out, err := s.runScript(ctx, mountScriptName, "mount script", nh.MountScript, networkEnv(a, nh.Home, serverID, newFile))
	if err != nil {
		return "", false, err
	}
	ok, err := s.mounted(nh.Home)
	if err != nil {
		return "", false, err
	}
	if !ok {
		return "", false, &outputError{err: fmt.Errorf("the mount script succeeded, but nothing is mounted at %s", nh.Home), output: out}
	}
	_, serr := os.Stat(newFile)
	isNew := serr == nil
	_ = os.Remove(newFile)
	msg := "mounted the network home at " + nh.Home
	if isNew {
		msg += "; the home is new"
	}
	if out != "" {
		msg += "\n" + out
	}
	return msg, isNew, nil
}

// localHome gives the server a temporary home on its own disk, as the
// network home couldn't be mounted: the home's folder, owned by the
// owner with mode 0700. A home that is a mount point is left as it is.
// It reports whether the folder is new.
func (s steps) localHome(ctx context.Context, a gen.AgentAccount, nh *gen.AgentNetworkHome) (string, bool, error) {
	if err := checkNetworkHome(a, nh); err != nil {
		return "", false, err
	}
	if ok, err := s.mounted(nh.Home); err != nil || ok {
		return "the network home is mounted at " + nh.Home, false, err
	}
	_, err := s.sys.Stat(nh.Home)
	isNew := errors.Is(err, fs.ErrNotExist)
	if err != nil && !isNew {
		return "", false, err
	}
	if err := s.sys.MkdirAll(nh.Home, 0o700); err != nil {
		return "", false, err
	}
	chown, err := s.sys.LookPath("chown")
	if err != nil {
		return "", false, fmt.Errorf("chown isn't installed: %w", err)
	}
	// -h: a link someone put at the path is never followed.
	if err := s.run(ctx, chown, "-h", strconv.Itoa(a.Uid)+":"+strconv.Itoa(a.Gid), nh.Home); err != nil {
		return "", false, err
	}
	return "a temporary home on the server's own disk at " + nh.Home + ": the network home couldn't be mounted", isNew, nil
}

// networkUnmount runs the template's unmount script, when the home is a
// mount point and there is one.
func (s steps) networkUnmount(ctx context.Context, a gen.AgentAccount, nh *gen.AgentNetworkHome, serverID string) (string, error) {
	if err := checkNetworkHome(a, nh); err != nil {
		return "", err
	}
	ok, err := s.mounted(nh.Home)
	switch {
	case err != nil:
		return "", err
	case !ok:
		return "nothing is mounted at " + nh.Home, nil
	case strings.TrimSpace(nh.UnmountScript) == "":
		return "the template has no unmount script", nil
	}
	out, err := s.runScript(ctx, unmountScriptName, "unmount script", nh.UnmountScript,
		networkEnv(a, nh.Home, serverID, filepath.Join(s.stateDir, homeNewName)))
	if err != nil {
		return "", err
	}
	if out == "" {
		out = "ran the unmount script"
	}
	return out, nil
}

// homeState is what the agent knows of its server's network home: the
// account and home its last plan named, for the unmount stream, and
// whether the last mount gave a temporary home, which every direct
// session is told of.
type homeState struct {
	mu       sync.Mutex
	account  gen.AgentAccount
	nh       *gen.AgentNetworkHome
	serverID string
	local    bool
	// isNew is whether the last mount's home was new, nil before one
	// says: home seeding reads it (§7.9.2.1).
	isNew *bool
}

// set records the network home a plan names, and the server's id.
func (h *homeState) set(p gen.AgentBootstrap, serverID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.account, h.nh = p.Account, p.NetworkHome
	if serverID != "" {
		h.serverID = serverID
	}
	if h.nh == nil {
		h.local = false
	}
}

// get returns the network home, nil when the last plan named none.
func (h *homeState) get() (gen.AgentAccount, *gen.AgentNetworkHome, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.account, h.nh, h.serverID
}

// mountedHome records the last mount: a temporary local home or the
// network home, and whether it was new.
func (h *homeState) mountedHome(local, isNew bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.local, h.isNew = local, &isNew
}

// notice is the line written into each new direct session, "" for none:
// a temporary home's warning.
func (h *homeState) notice() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.local {
		return localHomeNotice
	}
	return ""
}

// localHomeNotice is the warning of a temporary home, as the control
// server's (vms.LocalHomeMessage).
const localHomeNotice = "your network home couldn't be mounted, so this server has a temporary home on its own disk; " +
	"what you save in it isn't in your network home"

// networkMount is an attempt of the network_mount step.
func (b *booter) networkMount(ctx context.Context, p gen.AgentBootstrap) (string, error) {
	_, _, id := b.home().get()
	out, isNew, err := b.steps.networkMount(ctx, p.Account, p.NetworkHome, id)
	if err == nil {
		b.lastNew = isNew
	}
	return out, err
}

// localHome makes the temporary home of a network home that couldn't be
// mounted.
func (b *booter) localHome(ctx context.Context, p gen.AgentBootstrap) (string, error) {
	out, isNew, err := b.steps.localHome(ctx, p.Account, p.NetworkHome)
	if err == nil {
		b.lastNew = isNew
	}
	return out, err
}

// homeMounted records that the network_mount step got the network home,
// or a temporary local one, and returns what its success reports. A
// temporary home is said in the direct sessions open now.
func (b *booter) homeMounted(local bool) *gen.AgentStepMessageHome {
	b.home().mountedHome(local, b.lastNew)
	home := gen.AgentStepMessageHomeNetwork
	if local {
		home = gen.AgentStepMessageHomeLocal
		if b.homeNotice != nil {
			b.homeNotice(localHomeNotice)
		}
	}
	return &home
}

// unmountStream serves an unmount stream (§7.9.6): it answers, runs the
// network home's unmount script within the control server's limit, and
// writes the result.
func (a *Agent) unmountStream(ctx context.Context, s *tunnel.Stream) {
	if err := s.Accept(); err != nil {
		return
	}
	acct, nh, id := a.homes.get()
	uctx, cancel := context.WithTimeout(ctx, unmountTimeout)
	defer cancel()
	var r tunnel.UnmountResult
	out, err := a.boot.steps.networkUnmount(uctx, acct, nh, id)
	if err != nil {
		msg, output := details(err)
		r = tunnel.UnmountResult{Error: keepStart(msg, maxReportedError), Output: keepEnd(output, maxStepOutput)}
		a.log.Warn("agent: unmounting the network home failed", slog.String("error", msg))
	} else {
		r = tunnel.UnmountResult{OK: true, Output: keepEnd(out, maxStepOutput)}
		a.log.Info("agent: unmounted the network home")
	}
	_ = tunnel.WriteUnmountResult(s, r)
}

// unmountTimeout bounds the unmount script, as the control server's
// wait does (vms.UnmountTimeout).
const unmountTimeout = 2 * time.Minute

// home is the booter's network home state, an empty one when it has
// none, as in tests.
func (b *booter) home() *homeState {
	if b.homes == nil {
		b.homes = &homeState{}
	}
	return b.homes
}
