package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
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
// stop or terminate, through an unmount stream whose request carries
// what the script needs, so an agent that restarted can still run it.
// At each tunnel open outside a bootstrap run, as after a reboot
// Tidepool didn't make, the agent mounts the home again when it isn't
// mounted, and says so in a home message.
//
// Each script gets TIDEPOOL_USER (the login), TIDEPOOL_UID, TIDEPOOL_GID,
// TIDEPOOL_HOME (the home's path), TIDEPOOL_SERVER_ID, TIDEPOOL_HOME_NEW,
// a path in the agent's state folder the mount script creates when the
// home it mounted is new, as when it made the user's folder, which seeds
// it (§7.9.2.1), and TIDEPOOL_HOME_CREDENTIALS, a root-only folder with
// one file per home credential of the owner's (§7.9.6.1), there only
// while the script runs.

// Names in the state folder.
const (
	mountScriptName   = "home-mount"
	unmountScriptName = "home-unmount"
	homeNewName       = "home-new"
	// homePendingName is there while a network home a mount found new
	// waits for a home_seed step, as after a remount outside a run.
	homePendingName = "home-new-pending"
	credentialsName = "home-credentials"
)

// credentialNameRE is a home credential's name, as templates name them
// (config.HomeCredentialNameRE): never a path.
var credentialNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// permanentError is a step's failure that another attempt can't mend,
// such as a credential the owner doesn't have: the step fails at once.
type permanentError struct{ err error }

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

// networkEnv is a network home script's environment.
func networkEnv(a gen.AgentAccount, home, serverID, newFile, credDir string) []string {
	return []string{"TIDEPOOL_USER=" + a.Login, "TIDEPOOL_UID=" + strconv.Itoa(a.Uid), "TIDEPOOL_GID=" + strconv.Itoa(a.Gid),
		"TIDEPOOL_HOME=" + home, "TIDEPOOL_SERVER_ID=" + serverID, "TIDEPOOL_HOME_NEW=" + newFile,
		"TIDEPOOL_HOME_CREDENTIALS=" + credDir}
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

// credentialsDir is the folder of the owner's home credentials.
func (s steps) credentialsDir() string { return filepath.Join(s.stateDir, credentialsName) }

// removeCredentials removes the owner's home credentials from the
// server's disk.
func (s steps) removeCredentials() { _ = os.RemoveAll(s.credentialsDir()) }

// writeCredentials writes the owner's home credentials the network home
// carries to a new folder in the state folder, mode 0700, one file of
// mode 0600 per credential, named by it, and returns the folder. When
// all is set, a credential the template names that the owner hasn't set
// is a permanentError. The values are never logged.
func (s steps) writeCredentials(nh *gen.AgentNetworkHome, all bool) (string, error) {
	s.removeCredentials()
	s.owner.rememberCredentials(nh)
	var missing []string
	for _, name := range nh.Credentials {
		if _, ok := nh.CredentialValues[name]; !ok {
			missing = append(missing, name)
		}
	}
	if all && len(missing) > 0 {
		return "", permanentError{fmt.Errorf("the owner's home credentials %s aren't set; an admin sets them on the user's page",
			strings.Join(missing, ", "))}
	}
	dir := s.credentialsDir()
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return "", err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	for name, v := range nh.CredentialValues {
		if !credentialNameRE.MatchString(name) {
			s.removeCredentials()
			return "", fmt.Errorf("the home credential name %q isn't one templates use", name)
		}
		if err := writePrivate(filepath.Join(dir, name), v); err != nil {
			s.removeCredentials()
			return "", err
		}
	}
	return dir, nil
}

// writePrivate writes a new file of mode 0600.
func writePrivate(p string, b []byte) error {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- a name checked against credentialNameRE.
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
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

// bootIDFile is the kernel's id of the current boot, new at each boot,
// and pid1Stat PID 1's status, whose 22nd field is when it started: a
// container, or a machine that shares its kernel, restarted outside
// Tidepool keeps the kernel's boot id but has a new PID 1.
const (
	bootIDFile = "/proc/sys/kernel/random/boot_id"
	pid1Stat   = "/proc/1/stat"
)

// homeBootName is the file in the state folder that holds the boot id of
// the last network home mount or temporary home, so a tunnel that opens
// again in the same boot, as after a network blip or an agent upgrade,
// doesn't mount the network home again (§7.9.6).
const homeBootName = "home-boot"

// bootID is the current boot's id, the kernel's boot id and PID 1's
// start time, "" when either can't be read.
func (s steps) bootID() string {
	b, err := s.sys.ReadFile(bootIDFile)
	if err != nil {
		return ""
	}
	st, err := s.sys.ReadFile(pid1Stat)
	if err != nil {
		return ""
	}
	start := startTime(st)
	if start == "" {
		return ""
	}
	return strings.TrimSpace(string(b)) + ":" + start
}

// setHomePending records whether a network home a mount found new waits
// for a home_seed step (§7.9.2.1), in the state folder, so a run after a
// remount, or after the agent restarted, still seeds it.
func (s steps) setHomePending(on bool) {
	p := filepath.Join(s.stateDir, homePendingName)
	if !on {
		_ = os.Remove(p)
		return
	}
	if os.MkdirAll(s.stateDir, 0o700) == nil {
		_ = writePrivate(p, nil)
	}
}

// seedDone ends the wait of a network home found new once a home_seed
// step ran on it. A temporary home's step leaves the network home
// waiting.
func (b *booter) seedDone() {
	if b.home().currentMode() != string(gen.AgentNetworkHomeModeLocal) {
		b.steps.setHomePending(false)
	}
}

// homePending reports whether a network home found new waits for a
// home_seed step.
func (s steps) homePending() bool {
	_, err := os.Stat(filepath.Join(s.stateDir, homePendingName))
	return err == nil
}

// recordBoot records that this boot's network home was mounted, or
// given a temporary home, or tried.
func (s steps) recordBoot() {
	id := s.bootID()
	if id == "" {
		return
	}
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return
	}
	p := filepath.Join(s.stateDir, homeBootName)
	_ = os.Remove(p + ".new")
	if writePrivate(p+".new", []byte(id+"\n")) == nil {
		_ = os.Rename(p+".new", p)
	}
}

// sameBoot reports whether the network home was mounted, or tried, in
// this boot already. A boot id that can't be read counts as the same
// boot, so nothing is mounted over a live home.
func (s steps) sameBoot(log *slog.Logger) bool {
	id := s.bootID()
	if id == "" {
		log.Warn("agent: the boot can't be told from " + bootIDFile + " and " + pid1Stat + "; the network home isn't mounted again")
		return true
	}
	b, err := os.ReadFile(filepath.Join(s.stateDir, homeBootName))
	return err == nil && strings.TrimSpace(string(b)) == id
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
// mount script, with the owner's credentials, unless the home is
// mounted already (as when the agent restarted during a run), and a
// check that the home is then a mount point. It reports whether the
// script said the home is new.
func (s steps) networkMount(ctx context.Context, a gen.AgentAccount, nh *gen.AgentNetworkHome, serverID string) (stepSaid, bool, error) {
	if err := checkNetworkHome(a, nh); err != nil {
		return stepSaid{}, false, err
	}
	if ok, err := s.mounted(nh.Home); err != nil || ok {
		return stepSaid{own: "the network home is already mounted at " + nh.Home}, false, err
	}
	if err := s.sys.MkdirAll(nh.Home, 0o700); err != nil {
		return stepSaid{}, false, err
	}
	credDir, err := s.writeCredentials(nh, true)
	if err != nil {
		return stepSaid{}, false, err
	}
	defer s.removeCredentials()
	newFile := filepath.Join(s.stateDir, homeNewName)
	_ = os.Remove(newFile)
	out, err := s.runScript(ctx, mountScriptName, "mount script", nh.MountScript, networkEnv(a, nh.Home, serverID, newFile, credDir))
	if err != nil {
		return stepSaid{}, false, err
	}
	ok, err := s.mounted(nh.Home)
	if err != nil {
		return stepSaid{}, false, err
	}
	if !ok {
		return stepSaid{}, false, &outputError{err: fmt.Errorf("the mount script succeeded, but nothing is mounted at %s", nh.Home), output: out}
	}
	_, serr := os.Stat(newFile)
	isNew := serr == nil
	_ = os.Remove(newFile)
	msg := "mounted the network home at " + nh.Home
	if isNew {
		msg += "; the home is new"
	}
	return stepSaid{own: msg, printed: out}, isNew, nil
}

// localHome gives the server a temporary home on its own disk, as the
// network home couldn't be mounted: the home's folder, owned by the
// owner with mode 0700. A home that is a mount point is left as it is,
// and reported mounted: the network home is there after all. It reports
// whether the folder is new: missing, or empty, as the mount point an
// attempt of the mount script made.
func (s steps) localHome(ctx context.Context, a gen.AgentAccount, nh *gen.AgentNetworkHome) (msg string, isNew, mounted bool, err error) {
	if err := checkNetworkHome(a, nh); err != nil {
		return "", false, false, err
	}
	if ok, err := s.mounted(nh.Home); err != nil || ok {
		return "the network home is mounted at " + nh.Home, false, ok, err
	}
	info, err := s.sys.Stat(nh.Home)
	isNew = errors.Is(err, fs.ErrNotExist)
	if err != nil && !isNew {
		return "", false, false, err
	}
	if err == nil && info.IsDir() {
		entries, err := s.sys.ReadDir(nh.Home)
		if err != nil {
			return "", false, false, err
		}
		isNew = len(entries) == 0
	}
	if err := s.sys.MkdirAll(nh.Home, 0o700); err != nil {
		return "", false, false, err
	}
	chown, err := s.sys.LookPath("chown")
	if err != nil {
		return "", false, false, fmt.Errorf("chown isn't installed: %w", err)
	}
	// -h: a link someone put at the path is never followed.
	if err := s.run(ctx, chown, "-h", strconv.Itoa(a.Uid)+":"+strconv.Itoa(a.Gid), nh.Home); err != nil {
		return "", false, false, err
	}
	return "a temporary home on the server's own disk at " + nh.Home + ": the network home couldn't be mounted", isNew, false, nil
}

// networkUnmount runs the template's unmount script, with the owner's
// credentials that are set, when the home is a mount point and there is
// one. The credentials are removed whatever happens. The script may print a
// secret of the home, so the account's secret files are read before it runs:
// unread is why one couldn't be.
func (s steps) networkUnmount(ctx context.Context, a gen.AgentAccount, nh *gen.AgentNetworkHome, serverID string) (said stepSaid, unread, err error) {
	defer s.removeCredentials()
	if err := checkNetworkHome(a, nh); err != nil {
		return stepSaid{}, unread, err
	}
	ok, err := s.mounted(nh.Home)
	switch {
	case err != nil:
		return stepSaid{}, unread, err
	case !ok:
		return stepSaid{own: "nothing is mounted at " + nh.Home}, nil, nil
	case strings.TrimSpace(nh.UnmountScript) == "":
		return stepSaid{own: "the template has no unmount script"}, nil, nil
	}
	_, unread = s.owner.maskValuesWithin(ctx, readSecretTimeout, a)
	credDir, err := s.writeCredentials(nh, false)
	if err != nil {
		return stepSaid{}, unread, err
	}
	out, err := s.runScript(ctx, unmountScriptName, "unmount script", nh.UnmountScript,
		networkEnv(a, nh.Home, serverID, filepath.Join(s.stateDir, homeNewName), credDir))
	if err != nil {
		return stepSaid{}, unread, err
	}
	if out == "" {
		return stepSaid{own: "ran the unmount script"}, unread, nil
	}
	return stepSaid{printed: out}, unread, nil
}

// homeState is what the agent knows of its server's network home: the
// account and home its last plan named, the home the server has now,
// which every direct session is told of when it is temporary or
// missing, and whether the last mount's home was new.
type homeState struct {
	// op is held by each run of a network home's script, so a mount and
	// an unmount never run at once.
	op       ctxLock
	mu       sync.Mutex
	account  gen.AgentAccount
	nh       *gen.AgentNetworkHome
	serverID string
	// mode is the server's home: gen.AgentNetworkHomeMode's values, or
	// "" when not known. known is set once this agent mounted the home
	// itself, after which its plans' modes, which may lag, are ignored.
	mode  string
	known bool
	// isNew is whether the last mount's home was new, nil before one
	// says. A network home found new is also kept in the state folder
	// (homePendingName) until a home_seed step runs (§7.9.2.1).
	isNew *bool
}

// set records the network home a plan names, and the server's id, and
// the home the control server says the server has, as after the agent
// restarted.
func (h *homeState) set(p gen.AgentBootstrap, serverID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.account, h.nh = p.Account, p.NetworkHome
	if serverID != "" {
		h.serverID = serverID
	}
	switch {
	case h.nh == nil:
		h.mode, h.known = "", false
	case !h.known && h.nh.Mode != nil:
		h.mode = string(*h.nh.Mode)
	}
}

// get returns the network home, nil when the last plan named none.
func (h *homeState) get() (gen.AgentAccount, *gen.AgentNetworkHome, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.account, h.nh, h.serverID
}

// mountedHome records the last mount: the home mode it gave, and whether
// the home was new.
func (h *homeState) mountedHome(mode string, isNew bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.mode, h.known, h.isNew = mode, true, &isNew
}

// currentMode is the server's home mode, "" when not known.
func (h *homeState) currentMode() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.mode
}

// notice is the line written into each new direct session, "" for none:
// a temporary or missing home's warning.
func (h *homeState) notice() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return homeNoticeOf(h.mode)
}

// homeNoticeOf is the warning of a home mode, "" for none.
func homeNoticeOf(mode string) string {
	switch gen.AgentNetworkHomeMode(mode) {
	case gen.AgentNetworkHomeModeLocal:
		return localHomeNotice
	case gen.AgentNetworkHomeModeUnmounted:
		return unmountedHomeNotice
	}
	return ""
}

// localHomeNotice is the warning of a temporary home, as the control
// server's (vms.LocalHomeMessage).
const localHomeNotice = "your network home couldn't be mounted, so this server has a temporary home on its own disk; " +
	"what you save in it isn't in your network home"

// unmountedHomeNotice is the warning of a network home that isn't
// mounted, as the control server's (vms.UnmountedHomeMessage).
const unmountedHomeNotice = "your network home isn't mounted: the server restarted, and the agent couldn't mount it again; " +
	"don't save files in your home until it is, as they land on the server's own disk; a stop and start tries again"

// errMountUnderWay is a wait for the mount or unmount under way that
// ended with err.
func errMountUnderWay(err error) error {
	return fmt.Errorf("waiting for the network home's mount under way to end: %w", err)
}

// networkMount is an attempt of the network_mount step.
func (b *booter) networkMount(ctx context.Context, p gen.AgentBootstrap) (stepSaid, error) {
	h := b.home()
	if err := h.op.lock(ctx); err != nil {
		return stepSaid{}, errMountUnderWay(err)
	}
	defer h.op.unlock()
	_, _, id := h.get()
	out, isNew, err := b.steps.networkMount(ctx, p.Account, p.NetworkHome, id)
	if err == nil {
		b.lastNew = isNew
	}
	return out, err
}

// umountTimeout bounds unmounting what a failed mount script left, which
// holds up the bootstrap run and a stop's unmount.
const umountTimeout = 30 * time.Second

// unmountFailed unmounts what a failed attempt of the mount script left
// mounted at home, as a script killed by its time limit may, when
// nothing was mounted there before the step began, so neither the next
// attempt nor the temporary home takes a mount the script never
// checked. The script may have printed a secret of that home, so the
// account's secret files are read first: the error is why one couldn't be,
// as when the script unmounted the home itself.
func (b *booter) unmountFailed(ctx context.Context, a gen.AgentAccount, home string, before bool) error {
	if before {
		return nil
	}
	if ok, err := b.steps.mounted(home); err != nil || !ok {
		_, unread := b.steps.owner.knownValues(a)
		return unread
	}
	_, unread := b.steps.owner.maskValuesWithin(ctx, readSecretTimeout, a)
	if unread == nil {
		// A mount that went away as they were read makes them look gone.
		_, unread = b.steps.owner.knownValues(a)
	}
	umount, err := b.steps.sys.LookPath("umount")
	if err == nil {
		// On its own limit: also after the run was ended, and a mount whose
		// server doesn't answer can hold it up.
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), umountTimeout)
		err = b.steps.run(uctx, umount, home)
		cancel()
	}
	if err != nil {
		b.log.Warn("agent: unmounting what a failed mount script left failed", slog.String("home", home), slog.String("error", err.Error()))
		return unread
	}
	b.log.Warn("agent: unmounted what a failed mount script left", slog.String("home", home))
	return unread
}

// localHome makes the temporary home of a network home that couldn't be
// mounted, and reports whether the network home was mounted after all.
func (b *booter) localHome(ctx context.Context, p gen.AgentBootstrap) (string, bool, error) {
	h := b.home()
	if err := h.op.lock(ctx); err != nil {
		return "", false, errMountUnderWay(err)
	}
	defer h.op.unlock()
	out, isNew, mounted, err := b.steps.localHome(ctx, p.Account, p.NetworkHome)
	if err == nil {
		b.lastNew = isNew
	}
	return out, mounted, err
}

// homeMounted records that the network_mount step got the network home,
// or a temporary local one, and returns what its success reports. A
// temporary home is said in the direct sessions open now.
func (b *booter) homeMounted(local bool) *gen.AgentStepMessageHome {
	home := gen.AgentStepMessageHomeNetwork
	if local {
		home = gen.AgentStepMessageHomeLocal
	}
	// The network home a remount found new since the last home_seed step
	// is new still: the mount now finds it mounted, or not new.
	isNew := b.lastNew || (!local && b.steps.homePending())
	b.recordHome(string(home), isNew)
	// The home_seed step after it seeds the home, network or temporary,
	// the mount found new (§7.9.2.1); a mount outside a run never does,
	// but a later run's step does, if the server isn't seeded yet.
	b.noteHomeNew(isNew)
	b.steps.recordBoot()
	return &home
}

// recordHome records the server's home, and says a warning it needs in
// the direct sessions open now.
func (b *booter) recordHome(mode string, isNew bool) {
	b.home().mountedHome(mode, isNew)
	if isNew && mode == string(gen.AgentNetworkHomeModeNetwork) {
		b.steps.setHomePending(true)
	}
	if msg := homeNoticeOf(mode); msg != "" && b.homeNotice != nil {
		b.homeNotice(msg)
	}
}

// remountHome mounts the network home again at the first tunnel open
// after a reboot Tidepool didn't make (§7.9.6), outside a bootstrap run,
// when the plan names one that isn't mounted: one attempt of the mount
// script, the temporary home when the template says so, and a home
// message with the outcome. Nothing is done in a boot that mounted or
// tried the home already, as when the tunnel opens again after a network
// blip, a control server restart or an agent upgrade, nor for a home
// that is mounted, nor over a temporary home, which only a start
// replaces.
func (b *booter) remountHome(ctx context.Context, p gen.AgentBootstrap) {
	if p.Bootstrap || p.NetworkHome == nil {
		return
	}
	mode, said, unread := b.remount(ctx, p)
	if mode == "" {
		return
	}
	// Masked before it is cut, as a step's line is, and without the home's
	// lock, as it may read the owner's files.
	m := b.masker(p.Account, unread).withCredentials()
	if ok, err := b.steps.mounted(p.NetworkHome.Home); m.unread == nil && mode == gen.AgentHomeMessageHomeNetwork && (err != nil || !ok) {
		// An unmount came first, and took its files along.
		_, m.unread = b.steps.owner.knownValues(p.Account)
	}
	detail := m.said(remountName, said)
	b.out.sendRaw(tunnel.MessageHome, fit(tunnel.MaxHomeBody, "", keepEnd(strings.TrimSpace(detail), maxStepOutput), func(d string) any {
		return gen.AgentHomeMessage{Home: mode, Detail: &d}
	}))
}

// remount is the attempt of remountHome: the home the server has now, "" when
// nothing was done, what is said of it, and why not every secret file in it
// was read (unmountFailed).
func (b *booter) remount(ctx context.Context, p gen.AgentBootstrap) (mode gen.AgentHomeMessageHome, out stepSaid, unread error) {
	nh := p.NetworkHome
	h := b.home()
	if h.op.lock(ctx) != nil {
		return "", out, nil
	}
	defer h.op.unlock()
	if b.steps.sameBoot(b.log) || h.currentMode() == string(gen.AgentNetworkHomeModeLocal) {
		return "", stepSaid{}, nil
	}
	if ok, err := b.steps.mounted(nh.Home); err != nil || ok {
		if err != nil {
			b.log.Warn("agent: checking the network home failed", slog.String("error", err.Error()))
		} else {
			b.steps.recordBoot()
		}
		return "", stepSaid{}, nil
	}
	b.log.Warn("agent: the network home isn't mounted; mounting it again", slog.String("home", nh.Home))
	b.dropLeftOut(remountName)
	_, _, id := h.get()
	mctx, cancel := context.WithTimeout(ctx, stepTimeout)
	said, isNew, err := b.steps.networkMount(mctx, p.Account, nh, id)
	cancel()
	if ctx.Err() != nil {
		return "", stepSaid{}, nil
	}
	mode, out = gen.AgentHomeMessageHomeNetwork, said
	if err != nil {
		unread = b.unmountFailed(ctx, p.Account, nh.Home, false)
		msg, output := details(err)
		b.log.Warn("agent: mounting the network home again failed", slog.String("error", msg))
		mode, out = gen.AgentHomeMessageHomeUnmounted, stepSaid{own: msg, printed: output}
		if nh.Unreachable == gen.AgentNetworkHomeUnreachableLocal {
			lout, lnew, mounted, lerr := b.steps.localHome(ctx, p.Account, nh)
			switch {
			case lerr != nil:
				out.own = msg + "; making a temporary home failed too: " + lerr.Error()
			case mounted:
				mode, out, isNew = gen.AgentHomeMessageHomeNetwork, stepSaid{own: lout}, false
			default:
				mode, isNew = gen.AgentHomeMessageHomeLocal, lnew
				out.own = lout + "\n" + msg
			}
		}
	}
	b.recordHome(string(mode), isNew)
	b.steps.recordBoot()
	return mode, out, unread
}

// unmountStream serves an unmount stream (§7.9.6): it answers, reads the
// request, with the account and network home to unmount, runs the
// network home's unmount script within the control server's limit, and
// writes the result, masked as a bootstrap step's line is. The request's
// credentials are never logged, and are removed from the disk once the
// script ran.
func (a *Agent) unmountStream(ctx context.Context, s *tunnel.Stream) {
	if err := s.Accept(); err != nil {
		return
	}
	var out stepSaid
	// unread is why a secret file in the home couldn't be read while the
	// home was there.
	var unread error
	acct, nh, err := unmountRequest(s)
	if err == nil {
		// The limit starts before the wait for a mount under way, as the
		// control server's does.
		uctx, cancel := context.WithTimeout(ctx, unmountTimeout)
		// What writes into the home, and holds it mounted, ends first,
		// and nothing of it starts meanwhile.
		unmounted := a.beginFinalPush(uctx)
		if err = a.homes.op.lock(uctx); err == nil {
			// The certificate's, as an agent without a plan has none kept.
			id := ""
			if ident := a.seedID.Load(); ident != nil {
				id = serverID(*ident)
			}
			a.boot.dropLeftOut(unmountName)
			out, unread, err = a.boot.steps.networkUnmount(uctx, acct, nh, id)
			a.homes.op.unlock()
		} else {
			err = errMountUnderWay(err)
		}
		cancel()
		unmounted(err)
	}
	r := tunnel.UnmountResult{OK: err == nil}
	// The files were read before the script ran, if it did.
	m := a.boot.knownMasker(acct, unread).withCredentials()
	if err != nil {
		msg, output := details(err)
		msg, out = m.own(msg), stepSaid{printed: output}
		r.Error = keepStart(msg, maxReportedError)
		a.log.Warn("agent: unmounting the network home failed", slog.String("error", msg))
	} else {
		a.log.Info("agent: unmounted the network home")
	}
	r.Output = keepEnd(m.said(unmountName, out), maxStepOutput)
	_ = tunnel.WriteUnmountResult(s, r)
}

// homeThere is nil when the server's home is there to be written: when
// it is a network home, one that is mounted, or a temporary one in its
// place.
func (a *Agent) homeThere(ctx context.Context) error {
	_, nh, _ := a.homes.get()
	return a.homeMounted(ctx, nh)
}

// homeMounted is homeThere for the network home nh, nil for another kind.
// It waits for a mount under way. An unmount ends what writes into the
// home before it begins (beginFinalPush), so a writer that asks this
// first needn't hold the mount.
func (a *Agent) homeMounted(ctx context.Context, nh *gen.AgentNetworkHome) error {
	if nh == nil {
		return nil
	}
	if err := a.homes.op.lock(ctx); err != nil {
		return errMountUnderWay(err)
	}
	defer a.homes.op.unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.homes.currentMode() == string(gen.AgentNetworkHomeModeLocal) {
		return nil
	}
	ok, err := a.boot.steps.mounted(nh.Home)
	if err == nil && !ok {
		err = errors.New("the network home isn't mounted")
	}
	return err
}

// unmountRequest reads an unmount stream's request.
func unmountRequest(s *tunnel.Stream) (gen.AgentAccount, *gen.AgentNetworkHome, error) {
	var acct gen.AgentAccount
	var nh *gen.AgentNetworkHome
	req, err := tunnel.ReadUnmountRequest(s)
	if err == nil {
		err = errors.Join(json.Unmarshal(req.Account, &acct), json.Unmarshal(req.NetworkHome, &nh))
	}
	if err != nil {
		return acct, nil, fmt.Errorf("reading the unmount's request: %w", err)
	}
	return acct, nh, nil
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

// isPermanent reports whether err is a permanentError.
func isPermanent(err error) bool {
	var pe permanentError
	return errors.As(err, &pe)
}
