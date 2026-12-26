package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/hosts/directname"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Direct logins to a registered host (PRD §7.35.4): with direct_allowed a
// user may log in past the gateway, with a certificate that names the host,
// the login and the lease the control server gave them. sshd takes those
// names from a file for each login, which the agent writes. The file's line
// for a lease forces the recorder, so a name that has no line lets nobody
// in, and taking a line away ends a certificate before its time does.
//
// sshd reads the files beside the command that prints the host's name for
// the gateway's certificates (hostNames). With the files alone it would take
// neither that name nor the plain login, and keep the gateway out. So their
// setting is one of the lines isNameLine knows: whatever takes the command
// out takes it out too.

const (
	// DirectDir holds a file for each login that a user may use directly.
	DirectDir = "/etc/ssh/tidepool_direct"
	// directFile is what sshd reads there for the login it puts in place
	// of %u.
	directFile = DirectDir + "/%u"
	// directSetting has sshd read them.
	directSetting = "AuthorizedPrincipalsFile"
	directLine    = directSetting + " " + directFile + "\n"
)

// directLogin is a login that a user may use directly, under a lease.
type directLogin struct {
	Lease string `json:"lease"`
	Login string `json:"login"`
	// Agent says that they may forward their SSH agent.
	Agent bool `json:"agent,omitempty"`
	// Recording is the policy their sessions are recorded with.
	Recording string `json:"recording"`
}

// leaseRE is what a lease's id may be: it becomes a word of the forced
// command and of the certificate's name.
var leaseRE = regexp.MustCompile(`^[a-z2-7]{26}$`)

// isDirectLine reports whether a line of the agent's settings is directLine.
func isDirectLine(line string) bool {
	w := sshdWords(line)
	return len(w) == 2 && strings.EqualFold(w[0], directSetting) && w[1] == directFile
}

// hasDirect reports whether the agent's settings have directLine.
func hasDirect(own []byte) bool {
	return slices.ContainsFunc(strings.Split(string(own), "\n"), isDirectLine)
}

// withDirect is the agent's settings with directLine right after the other
// lines of nameDirectives, or without it. Without those it isn't added.
func withDirect(own []byte, on bool) string {
	names := ""
	for line := range strings.Lines(nameLines(own)) {
		if !isDirectLine(line) {
			names += line
		}
	}
	if on && names != "" {
		names += directLine
	}
	return withNames(own, names)
}

// hostDirect has sshd read the files of DirectDir, or no longer. sshd takes
// only the host's own names already then (hostNames). It says what it did.
func (s steps) hostDirect(ctx context.Context, on bool) (string, error) {
	files, err := s.filesWith(func(own []byte) bool { return hasDirect(own) || on && nameLines(own) != "" })
	if err != nil || !on && len(files) == 0 {
		return "", err
	}
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return "", err
	}
	if on {
		if err := s.directReady(ctx, sshd); err != nil {
			// What is there goes: a setting of the host's may skip the
			// recorder.
			_, derr := s.hostDirect(ctx, false)
			return "", errors.Join(err, derr)
		}
	}
	var did []string
	for _, f := range files {
		b, err := f.withSettings(withDirect(f.settings, on))
		if err != nil {
			return "", err
		}
		if string(b) == string(f.old) {
			continue
		}
		conf, _, err := s.readSSHDConfig()
		if err != nil {
			return "", err
		}
		// Taking it out stays, also when sshd isn't seen to read it.
		after, live := func(context.Context) error { return nil }, (func(context.Context) error)(nil)
		if on {
			after = func(ctx context.Context) error { return s.directRead(ctx, sshd) }
			live = func(ctx context.Context) error {
				return s.soon(ctx, func(ctx context.Context) error {
					return s.readAnd(ctx, func(context.Context) error { return nil })
				})
			}
		}
		e := sshdEdit{Path: f.path, Existed: true, Old: f.old, New: b, Mode: f.mode}
		if _, err := s.editOwn(ctx, sshd, conf, e, after, live); err != nil {
			return "", err
		}
		did = append(did, f.path)
	}
	if on {
		if err := s.directRead(ctx, sshd); err != nil {
			return "", err
		}
		if err := s.haveRead(ctx); err != nil {
			return "", err
		}
	}
	if len(did) == 0 {
		return "", nil
	}
	if on {
		return "sshd takes the certificates of direct logins (" + strings.Join(did, ", ") + ")", nil
	}
	return "sshd takes no certificates of direct logins any more (" + strings.Join(did, ", ") + ")", nil
}

// directRead checks that sshd's settings have both the files and the host's
// name.
func (s steps) directRead(ctx context.Context, sshd string) error {
	opts, err := s.runningOptions()
	if err != nil {
		return err
	}
	conf, err := s.sshdSettings(ctx, sshd, opts)
	if err != nil {
		return err
	}
	if conf[strings.ToLower(directSetting)] != directFile || conf[strings.ToLower(nameSetting)] != s.names {
		return fmt.Errorf("sshd doesn't use the agent's %s, as when one before it says none; remove that one", directSetting)
	}
	return nil
}

// directReady returns what keeps direct logins from being let in and
// recorded: sshd doesn't take the host's own names, or a setting of the
// host's runs another command in place of the recorder.
func (s steps) directReady(ctx context.Context, sshd string) error {
	opts, err := s.runningOptions()
	if err != nil {
		return err
	}
	conf, err := s.sshdSettings(ctx, sshd, opts)
	if err != nil {
		return err
	}
	if s.names == "" || conf[strings.ToLower(nameSetting)] != s.names {
		return errors.New("sshd doesn't take only certificates that name this host")
	}
	if v := conf["forcecommand"]; v != "" && !strings.EqualFold(v, "none") {
		return fmt.Errorf("sshd's settings have ForceCommand %s, which would run in place of the recorder", v)
	}
	raw, _, err := s.readSSHDConfig()
	if err != nil {
		return err
	}
	found := sshdConf{names: s.names}
	if err := s.scanSSHD(withoutOwn(raw), &found, false, 0); err != nil {
		return fmt.Errorf("reading sshd's settings: %w", err)
	}
	if found.force != "" {
		return fmt.Errorf("sshd's settings have %s, which would run in place of the recorder", found.force)
	}
	return nil
}

// writeDirect makes DirectDir hold a file for each login of list and no
// other, for the host with the id. The names are made here, of the agent's
// own host: a name of another host's never gets a line. A login or a lease
// that isn't one is left out, since a file is named for the one and the
// other becomes a word of a command. refused are the logins that sshd lets in
// for no shell (rootRefused), which are left out too.
func (s steps) writeDirect(ctx context.Context, host string, list []directLogin) (refused []string, err error) {
	want := map[string]string{}
	var errs []error
	checked := map[string]bool{}
	for _, l := range list {
		name, err := directname.Principal(host, l.Login, l.Lease)
		if err != nil || !loginRE.MatchString(l.Login) || !leaseRE.MatchString(l.Lease) {
			errs = append(errs, fmt.Errorf("the control server named the login %q with the lease %q, which can't be one", l.Login, l.Lease))
			continue
		}
		no, ok := checked[l.Login]
		if !ok {
			if no, err = s.rootRefused(ctx, l.Login); err != nil {
				errs = append(errs, err)
			}
			if checked[l.Login] = no; no {
				refused = append(refused, l.Login)
			}
		}
		if no {
			continue
		}
		opts := "restrict,pty"
		if l.Agent {
			opts += ",agent-forwarding"
		}
		self := s.self
		if self == "" {
			self = DefaultExecutable
		}
		want[l.Login] += fmt.Sprintf("%s,command=\"%s --direct %s\" %s\n", opts, directsession.RecorderCommand(self), l.Lease, name)
	}
	des, err := s.sys.ReadDir(DirectDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return refused, err
	}
	// What goes, goes first.
	for _, de := range des {
		if _, ok := want[de.Name()]; !ok {
			errs = append(errs, s.sys.Remove(DirectDir+"/"+de.Name()))
		}
	}
	if len(want) == 0 {
		if err == nil {
			errs = append(errs, s.sys.Remove(DirectDir))
		}
		return refused, errors.Join(errs...)
	}
	// sshd reads a file only when nobody but root can change it or a folder
	// on the way.
	folder := rootFolder(ctx, s.sys, s.rootUID, DirectDir)
	errs = append(errs, folder)
	for login, text := range want {
		path := DirectDir + "/" + login
		old, rerr := s.sys.ReadFile(path)
		if info, err := s.sys.Lstat(path); err == nil && rerr == nil && info.Mode() == 0o644 && ownedByRoot(info, s.rootUID) && string(old) == text {
			continue
		}
		err := folder
		if err == nil {
			err = s.sys.WriteFile(path, []byte(text), 0o644)
			errs = append(errs, err)
		}
		if err == nil || errors.Is(rerr, fs.ErrNotExist) || rerr == nil && !hasOther(string(old), text) {
			continue
		}
		// The disk may be full. A lease that has ended lets nobody in, even
		// when the login's others have to wait.
		errs = append(errs, s.sys.Remove(path))
	}
	return refused, errors.Join(errs...)
}

// hasOther reports whether old has a line that text doesn't.
func hasOther(old, text string) bool {
	lines := strings.Split(text, "\n")
	return slices.ContainsFunc(strings.Split(old, "\n"), func(l string) bool { return !slices.Contains(lines, l) })
}

// dropStale takes away the lines of DirectDir while sshd isn't set to read
// them: it is about to, and those left from before, as by a rollback, may let
// in a lease that has ended since.
func (s steps) dropStale(ctx context.Context) error {
	files, err := s.filesWith(hasDirect)
	if err != nil || len(files) > 0 {
		return err
	}
	_, err = s.writeDirect(ctx, "", nil)
	return err
}

// rootRefused reports whether the login is an account with root's uid that
// sshd lets in for no shell. With forced-commands-only it takes a line with a
// forced command, and the recorder, which runs a shell, is one: the host's
// admin didn't mean that. Settings that can't be read refuse it as well.
func (s steps) rootRefused(ctx context.Context, login string) (bool, error) {
	if f := passwdLine(ctx, s.sys, login, 0); f == nil || f[2] != "0" {
		return false, nil
	}
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return true, err
	}
	opts, err := s.runningOptions()
	if err != nil {
		return true, err
	}
	conf, err := s.sshdSettings(ctx, sshd, append([]string{"-C", strings.Replace(testConnection, "user=root", "user="+login, 1)}, opts...))
	if err != nil {
		return true, err
	}
	if slices.Contains([]string{"no", "forced-commands-only"}, conf["permitrootlogin"]) {
		return true, nil
	}
	// sshd told how it is for a login from this host. A Match block may have
	// it otherwise for the address a user comes from.
	if slices.ContainsFunc(opts, func(o string) bool {
		o = strings.ToLower(o)
		return strings.Contains(o, "permitrootlogin") && strings.Contains(o, "forced-commands-only")
	}) {
		return true, nil
	}
	raw, _, err := s.readSSHDConfig()
	if err != nil {
		return true, err
	}
	var found sshdConf
	err = s.scanSSHD(raw, &found, false, 0)
	return err != nil || found.rootCommands, err
}

// passwdLine is the entry of a login (field 0) or a uid (field 2) in the
// passwd database, wherever the host keeps it, nil when it has none.
func passwdLine(ctx context.Context, sys System, key string, field int) []string {
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	find := func(text string) []string {
		for line := range strings.Lines(text) {
			if f := strings.Split(strings.TrimSpace(line), ":"); len(f) == 7 && f[field] == key {
				return f
			}
		}
		return nil
	}
	if b, err := sys.ReadFile(passwdFile); err == nil {
		if f := find(string(b)); f != nil {
			return f
		}
	}
	getent, err := sys.LookPath("getent")
	if err != nil {
		return nil
	}
	out := newTail(maxStepOutput)
	if sys.Run(ctx, out, getent, "passwd", key) != nil {
		return nil
	}
	return find(out.String())
}

// hostDirectLogins are the direct logins that the control server wants on a
// registered host: each plan has all of them, and so does a direct stream,
// which comes when they change.
type hostDirectLogins struct {
	mu sync.Mutex
	// revision is that of the set in place, on the tunnel that is open.
	revision int64
	// last and ended are that set's logins and the leases that ended.
	last  []directLogin
	ended []string
	// ready is set once sshd reads the files. said is what the control
	// server was told of that last, "" before.
	ready bool
	said  string
	// sessions records them, nil in tests of the files alone.
	sessions *directSessions
}

// opened forgets what an earlier tunnel brought: another control server,
// as one restored from a backup, may count from below.
func (l *hostDirectLogins) opened() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.revision, l.last, l.ended, l.ready, l.said = 0, nil, nil, false, ""
}

// errDirectOff is that sshd doesn't let direct logins in.
var errDirectOff = errors.New("sshd doesn't take the certificates of direct logins on this host")

// put writes the set, or the newer one there was, and none when sshd isn't
// ready for it. It then ends the open sessions of the leases that have ended.
// It returns the logins that sshd lets in for no shell.
func (l *hostDirectLogins) put(ctx context.Context, s steps, host string, revision int64, list []directLogin, ended []string) (refused []string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if revision < l.revision {
		// Its lines may have been taken away (applyDirect).
		revision, list, ended = l.revision, l.last, l.ended
	}
	put := list
	if !l.ready {
		err, put = errDirectOff, nil
	}
	if l.sessions != nil {
		// Before the lines, so that a login finds its lease.
		err = errors.Join(err, l.sessions.takeLeases(hostLeases{Host: host, Logins: put, Ended: ended}))
	}
	refused, werr := s.writeDirect(ctx, host, put)
	err = errors.Join(err, werr)
	if l.sessions != nil {
		l.sessions.endLeased()
	}
	if err == nil {
		l.revision, l.last, l.ended = revision, list, ended
	}
	return refused, err
}

// set notes whether sshd is ready.
func (l *hostDirectLogins) set(ready bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ready = ready
}

// noDirect is the plan's direct logins turned off, nil for a control server
// without them.
func noDirect(p *gen.AgentHostDirectPlan) *gen.AgentHostDirectPlan {
	if p == nil {
		return nil
	}
	return &gen.AgentHostDirectPlan{Revision: p.Revision, Logins: []gen.AgentHostDirectLogin{}, Ended: p.Ended}
}

// applyDirect has sshd let in the plan's direct logins, or none, and tells
// the control server whether it does. It is true when that should be tried
// again soon. The lines go before sshd's setting does, so that nobody gets
// in by them meanwhile.
func (a *Agent) applyDirect(ctx context.Context, s steps, id Identity, p *gen.AgentHostDirectPlan) bool {
	on := p != nil && p.Enabled
	s.self = a.boot.steps.self
	if !on {
		a.logins.set(false)
		if _, err := s.writeDirect(ctx, "", nil); err != nil {
			a.log.Error("agent: taking away the direct logins failed; trying again with the next plan", slog.String("error", err.Error()))
		}
	}
	did, err := "", error(nil)
	if on {
		err = s.dropStale(ctx)
	}
	if err == nil {
		did, err = s.hostDirect(ctx, on)
	}
	if ctx.Err() != nil {
		return false
	}
	if did != "" {
		a.log.Info("agent: " + did)
	}
	msg, output := "", ""
	if err != nil {
		msg, output = details(err)
	}
	if p != nil && !on {
		// The sessions that are to end do, though nobody is let in.
		if _, perr := a.logins.put(ctx, s, hostID(id), p.Revision, nil, p.Ended); perr != nil && !errors.Is(perr, errDirectOff) {
			a.log.Warn("agent: ending direct sessions failed", slog.String("error", perr.Error()))
		}
	}
	if on {
		a.logins.set(err == nil)
		list := make([]directLogin, len(p.Logins))
		for i, l := range p.Logins {
			list[i] = directLogin{Lease: l.Lease, Login: l.Login, Agent: l.AgentForwarding, Recording: string(l.Recording)}
		}
		if _, werr := a.logins.put(ctx, s, hostID(id), p.Revision, list, p.Ended); werr != nil && err == nil {
			msg = "the files for direct logins: " + werr.Error()
			a.logins.set(false)
			// A host that isn't ready is given no lists, so a lease that ends
			// meanwhile would go on working.
			if _, derr := s.writeDirect(ctx, "", nil); derr != nil {
				msg += "; taking away the others: " + derr.Error()
			}
		}
	}
	if p == nil {
		if msg != "" {
			a.log.Warn("agent: sshd's setting for direct logins couldn't be taken out; trying again with the next plan", slog.String("reason", msg), slog.String("output", output))
		}
		return false
	}
	said := fmt.Sprint(on, " ", msg)
	if said == a.logins.said {
		return false
	}
	if msg != "" {
		a.log.Warn("agent: this host takes no direct logins", slog.String("reason", msg), slog.String("output", output))
	}
	body := gen.AgentHostDirect{Ready: on && msg == ""}
	if msg != "" {
		body.Problem = &msg
	}
	if err := a.do(ctx, http.MethodPost, "/agent/host-direct", &id.Cert, body, nil, maxResponse); err != nil {
		if ctx.Err() == nil {
			a.log.Warn("agent: telling the control server about direct logins failed; trying again soon", slog.String("error", err.Error()))
		}
		return true
	}
	a.logins.said = said
	return false
}

// directTimeout bounds what a direct stream has the agent do.
const directTimeout = 10 * time.Second

// directStream puts in place the direct logins that the control server
// gives.
func (a *Agent) directStream(ctx context.Context, st *tunnel.Stream) {
	if err := st.Accept(); err != nil {
		return
	}
	var refused []string
	d, err := tunnel.ReadDirectSet(st)
	if err == nil {
		var list []directLogin
		for _, l := range d.Logins {
			list = append(list, directLogin{Lease: l.Lease, Login: l.Login, Agent: l.AgentForwarding, Recording: l.Recording})
		}
		dctx, cancel := context.WithTimeout(ctx, directTimeout)
		host := ""
		if id, ierr := loadIdentity(a.dir); ierr == nil {
			host = hostID(id)
		}
		refused, err = a.logins.put(dctx, steps{sys: a.boot.steps.sys, stateDir: a.dir, clock: a.clock, self: a.boot.steps.self, rootUID: a.boot.steps.rootUID}, host, d.Revision, list, d.Ended)
		cancel()
	}
	r := tunnel.DirectResult{OK: err == nil, Refused: refused}
	if err != nil {
		r.Error = keepStart(err.Error(), maxReportedError)
		a.log.Warn("agent: letting in direct logins failed", slog.String("error", err.Error()))
	}
	_ = tunnel.WriteDirectResult(st, r)
}
