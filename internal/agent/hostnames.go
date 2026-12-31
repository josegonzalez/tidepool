package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// Certificates that name the host (PRD §7.35.3). Every host trusts the same
// SSH CA, so one for a login is good for that login on all of them unless
// it names its host. The agent has sshd take only names that do, with a
// command that prints the one for the login. sshd then refuses the plain
// login, which the certificates name too until the control server knows
// that they needn't: so the agent tells it after sshd has read the setting,
// and before the setting goes. A host with principals settings or a CA of
// its own is left alone, as the command would let in logins that those
// leave out, or keep that CA's users out.

// nameProgram and nameUser are what sshd runs to learn a login's name. The
// user is any that is there, since the program only prints its argument.
const (
	nameProgram = "/bin/echo"
	nameUser    = "nobody"
)

const (
	nameSetting     = "AuthorizedPrincipalsCommand"
	nameUserSetting = "AuthorizedPrincipalsCommandUser"
)

// certNameRE is what a plan's certificate_name may be: it becomes a word of
// sshd's settings.
var certNameRE = regexp.MustCompile(`^tidepool:host:[0-9A-Za-z_-]{1,64}:$`)

// nameCommand is the command that prints the name for the login sshd puts
// in place of %u, "" without a name.
func nameCommand(name string) string {
	if !certNameRE.MatchString(name) {
		return ""
	}
	return nameProgram + " " + name + "%u"
}

// nameDirectives are the settings that have sshd run the command.
func nameDirectives(command string) string {
	return nameSetting + " " + command + "\n" + nameUserSetting + " " + nameUser + "\n"
}

// isNameLine reports whether a line of the agent's settings is one of
// nameDirectives', for whichever host, or directLine, which must never stay
// without them.
func isNameLine(line string) bool {
	w := sshdWords(line)
	switch {
	case len(w) == 3 && strings.EqualFold(w[0], nameSetting):
		return w[1] == nameProgram && strings.HasPrefix(w[2], "tidepool:host:")
	case len(w) == 2 && strings.EqualFold(w[0], nameUserSetting):
		return w[1] == nameUser
	}
	return isDirectLine(line)
}

// nameLines are the lines of nameDirectives in the agent's settings, with
// directLine, "" for none.
func nameLines(own []byte) string {
	var out strings.Builder
	for line := range strings.Lines(string(own)) {
		if isNameLine(line) {
			out.WriteString(strings.TrimSpace(line) + "\n")
		}
	}
	return out.String()
}

// nameLine is the first of nameLines with setting, as it is there, and its
// value with one space between words; "" for none.
func nameLine(own []byte, setting string) (line, value string) {
	for line := range strings.Lines(nameLines(own)) {
		if w := sshdWords(line); strings.EqualFold(w[0], setting) {
			return strings.TrimSpace(line), strings.Join(w[1:], " ")
		}
	}
	return "", ""
}

// withNames is the agent's settings with these lines of nameDirectives, in
// place of those they have and of directLine. The exemption from sshd's penalties stays last.
func withNames(own []byte, lines string) string {
	var out strings.Builder
	for line := range strings.Lines(agentLines(own)) {
		if !isNameLine(line) {
			out.WriteString(line)
		}
	}
	return out.String() + lines + exemptLine(own)
}

// tellNames tells the control server that sshd takes the host's name, with
// a login to try it with, and returns whether sshd took it; or without a
// login that it doesn't, and why.
type tellNames func(ctx context.Context, login, problem string) (bool, error)

// namesBlockedError is what keeps the agent from having sshd take only the
// host's name: something of the host's own, which its admin can change.
type namesBlockedError string

func (e namesBlockedError) Error() string { return string(e) }

// errNameRefused is that sshd refused a certificate that names the host.
var errNameRefused = errors.New("sshd refused a certificate that names this host, so the agent took its setting for that out again")

// hostNames has sshd take only certificates that name the host (s.names),
// or, without a name, as from a control server that knows none, no longer.
// It says what it did.
func (s steps) hostNames(ctx context.Context, tell tellNames) (string, error) {
	told := false
	// lost has certificates name the login too, before the host needs them
	// to.
	lost := func(why error) error {
		msg, _ := details(why)
		if _, err := tell(ctx, "", msg); err != nil {
			return fmt.Errorf("%w; telling the control server failed: %w", why, err)
		}
		told = true
		return nil
	}
	did, err := s.applyNames(ctx, tell, lost)
	_, unasked := errors.AsType[*unaskedError](err)
	if err == nil || s.names == "" || told || unasked || errors.Is(err, errNameRefused) || ctx.Err() != nil {
		return did, err
	}
	return did, cmp.Or(lost(err), err)
}

// applyNames is hostNames, which tells the control server of an error that
// lost didn't.
func (s steps) applyNames(ctx context.Context, tell tellNames, lost func(why error) error) (string, error) {
	files, err := s.nameFiles()
	if err != nil {
		return "", err
	}
	if s.names == "" {
		return s.dropNames(ctx, files)
	}
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return "", err
	}
	conf, login, err := s.namesReady(ctx, sshd)
	if _, ok := errors.AsType[namesBlockedError](err); ok {
		if terr := lost(err); terr != nil {
			return "", terr
		}
		did, derr := s.dropNames(ctx, files)
		return did, errors.Join(err, derr)
	}
	if err != nil {
		return "", err
	}
	// ask has the control server try the setting. An unknown answer isn't a
	// refusal: certificates have both names until there is one.
	ask := func(ctx context.Context) error {
		ok := false
		err := s.soon(ctx, func(ctx context.Context) (err error) {
			ok, err = tell(ctx, login, "")
			return err
		})
		if err != nil {
			return &unaskedError{err}
		}
		if !ok {
			return errNameRefused
		}
		return nil
	}
	if conf[strings.ToLower(nameSetting)] == s.names {
		if err := s.haveRead(ctx); err != nil {
			return "", errors.Join(err, lost(err))
		}
		if err := ask(ctx); !errors.Is(err, errNameRefused) {
			return "", err
		}
		// The control server knows, so certificates have both names.
		did, err := s.dropNames(ctx, files)
		return did, errors.Join(errNameRefused, err)
	}
	opts, err := s.runningOptions()
	if err != nil {
		return "", err
	}
	if namesOption(opts) {
		return "", s.outranked(errNamesOption)
	}
	if closed, err := s.closed(); err != nil {
		return "", err
	} else if closed && !s.loaded() && !s.othersNames(ctx, sshd) {
		if hidden := s.hiddenLines(conf, opts); hidden != "" {
			return "", fmt.Errorf("%w; %s", errUnread, hidden)
		}
		return "", errUnread
	}
	if !s.canReload(ctx) {
		err := namesBlockedError(cantReload + s.othersAdvice(conf, opts))
		return "", errors.Join(err, lost(err))
	}
	used := conf[strings.ToLower(nameSetting)]
	try := s.namesTry(used, opts)
	if u := s.namesUnused; u != nil && u.try == try && s.clock.Now().Sub(u.at) < namesRetry {
		// Another try would write the files and put them back.
		return "", s.outranked(errNamesUnused)
	}
	// Someone may have taken out a setting the control server counts on.
	if _, err := tell(ctx, "", "the agent is setting it up"); err != nil {
		return "", fmt.Errorf("telling the control server: %w", err)
	}
	did, err := s.setNames(ctx, sshd, used, ask)
	if errors.Is(err, errNamesUnused) {
		// Someone may have changed the files meanwhile.
		if s.namesUnused != nil && s.namesTry(used, opts) == try {
			*s.namesUnused = namesUnused{try: try, at: s.clock.Now()}
		}
		err = s.outranked(err)
	}
	return did, err
}

// cantReload is why the agent sets no names where canReload is false.
const cantReload = "the agent can't have sshd reload safely: it isn't sure which sshd runs, or users may bind its port"

// errNamesOption is that no change of sshd's files has it take only the
// host's name.
var errNamesOption = errors.New("sshd was started with an option for " + nameSetting + ", which wins over the agent's setting in its files; start it without that option")

// namesOption reports whether sshd was started with a command of its own for
// the names. sshd passes over spaces and one = before the setting.
func namesOption(opts []string) bool {
	for i, o := range opts {
		w := sshdWords(strings.TrimPrefix(strings.TrimLeft(o, " \t"), "="))
		if i > 0 && opts[i-1] == "-o" && len(w) > 0 && strings.EqualFold(w[0], nameSetting) {
			return true
		}
	}
	return false
}

// errNamesUnused is that another setting wins over the agent's.
var errNamesUnused = errors.New("sshd doesn't use the agent's " + nameSetting + ", as when one before it says none; remove that one")

// namesUnused is a try that sshd didn't use the agent's setting with, and when.
type namesUnused struct {
	try string
	at  time.Time
}

// namesTry is what decides whether sshd uses the agent's setting, as far as
// the agent sees it: the command sshd would use now, what its files hold and
// the options it was started with.
func (s steps) namesTry(used string, opts []string) string {
	return fmt.Sprintf("%q %q %s %s", used, opts, s.names, s.settingsSum())
}

// othersError is what an admin has to change when the command that sshd
// would use, as conf has it, is the agent's for another host, nil otherwise.
func (s steps) othersError(conf map[string]string, opts []string) error {
	command := conf[strings.ToLower(nameSetting)]
	if s.names == "" || command == s.names || !isNameLine(nameSetting+" "+command) {
		return nil
	}
	if namesOption(opts) {
		return s.outranked(errNamesOption)
	}
	lines := s.othersLines()
	if lines == "" {
		return nil
	}
	return errors.New("sshd's settings let in only certificates for another host; " + lines)
}

// outranked is err, which asks to remove what wins over the agent's files,
// with another host's lines there, which sshd would use after that.
func (s steps) outranked(err error) error {
	if lines := s.othersLines(); lines != "" {
		return fmt.Errorf("%w. Before that, %s: they would keep the gateway out", err, lines)
	}
	return err
}

// othersLines asks to take out the agent's lines for other hosts, "" for
// none. directLine isn't in it: each plan takes that out while sshd doesn't
// use this host's name (hostDirect).
func (s steps) othersLines() string {
	files, err := s.nameFiles()
	if err != nil {
		return ""
	}
	var lines []string
	user := ""
	for _, f := range files {
		line, command := nameLine(f.settings, nameSetting)
		if line == "" || command == s.names {
			continue
		}
		if u, _ := nameLine(f.settings, nameUserSetting); u != "" {
			user = `, with "` + u + `" unless another command needs it`
		}
		l := `"` + line + `" in `
		if i := slices.IndexFunc(lines, func(o string) bool { return strings.HasPrefix(o, l) }); i >= 0 {
			lines[i] += " and " + f.path
		} else {
			lines = append(lines, l+f.path)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	// Without a name of its own in sshd's settings, a host takes the login's.
	return "take out " + strings.Join(lines, ", and ") + user + ", or if certificate_names is host, put this host's there"
}

// hiddenLines is what to do before a none is removed that keeps sshd from
// using another host's lines, "" for nothing. sshd says none, too, when it
// has no command.
func (s steps) hiddenLines(conf map[string]string, opts []string) string {
	lines := s.othersLines()
	switch {
	case lines == "" || s.names == "" || !strings.EqualFold(conf[strings.ToLower(nameSetting)], "none"):
		return ""
	case namesOption(opts):
		return s.outranked(errNamesOption).Error()
	}
	return "before you remove any " + nameSetting + " none, " + lines + ": they would keep the gateway out"
}

// othersAdvice ends an error on a host whose sshd the agent can't reload
// with othersError and what comes after it, or hiddenLines.
func (s steps) othersAdvice(conf map[string]string, opts []string) string {
	err := s.othersError(conf, opts)
	if err == nil {
		if hidden := s.hiddenLines(conf, opts); hidden != "" {
			return "; " + hidden
		}
		return ""
	}
	return "; " + err.Error() + ". After that, " + byHandFirst + "reload sshd by hand. Before that, a reload or restart keeps the gateway out"
}

// unaskedError is that nobody could say whether sshd takes the host's name.
type unaskedError struct{ err error }

func (e *unaskedError) Error() string {
	return "the control server couldn't check that sshd takes certificates that name this host: " + e.err.Error()
}

func (e *unaskedError) Unwrap() error { return e.err }

// haveRead has the running sshd read its settings unless it has.
func (s steps) haveRead(ctx context.Context) error {
	if s.loaded() {
		return nil
	}
	if closed, err := s.closed(); err != nil || closed || !s.canReload(ctx) {
		// Closing a host has its sshd reload with checks of its own.
		return errUnread
	}
	_, err := s.reloadHost(ctx)
	if err == nil {
		err = s.soon(ctx, func(context.Context) error { return s.readAnd(ctx, func(context.Context) error { return nil }) })
	}
	return err
}

// namesReady returns sshd's settings and an account that may log in, to try
// certificates with, or what keeps the agent from having sshd take only the
// host's name (namesBlockedError).
func (s steps) namesReady(ctx context.Context, sshd string) (map[string]string, string, error) {
	raw, _, err := s.readSSHDConfig()
	if err != nil {
		return nil, "", err
	}
	found := sshdConf{names: s.names}
	if err := s.scanSSHD(withoutOwn(raw), &found, false, 0); err != nil {
		return nil, "", fmt.Errorf("reading sshd's settings: %w", err)
	}
	add := "; to have it take only certificates made for this host, add the names that start with " +
		strings.TrimSuffix(strings.TrimPrefix(s.names, nameProgram+" "), "%u") + " to those it allows, and set the host's certificate names to host"
	switch {
	case found.principals != "":
		return nil, "", namesBlockedError("sshd's settings have " + found.principals + ", which says which certificates log in, so the agent leaves it alone" + add)
	case found.matchCA != "":
		return nil, "", namesBlockedError("a Match block of sshd's settings names the CA keys in " + found.matchCA + ", whose certificates may not have the name of this host")
	}
	if fi, err := s.sys.Stat(nameProgram); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return nil, "", namesBlockedError("the host has no " + nameProgram + ", which sshd would run")
	}
	if e, err := s.passwdEntry(nameUser); err != nil {
		return nil, "", err
	} else if e == nil {
		return nil, "", namesBlockedError("the host has no user " + nameUser + ", as whom sshd would run " + nameProgram)
	}
	opts, err := s.runningOptions()
	if err != nil {
		return nil, "", namesBlockedError(err.Error())
	}
	conf, err := s.sshdSettings(ctx, sshd, opts)
	if err != nil {
		return nil, "", err
	}
	for _, k := range []string{"authorizedprincipalsfile", strings.ToLower(nameSetting)} {
		// As from an option it was started with.
		if v := conf[k]; v != "" && !strings.EqualFold(v, "none") && !isNameLine(k+" "+v) {
			return nil, "", namesBlockedError("sshd has " + k + " " + v + ", which says which certificates log in, so the agent leaves it alone" + add)
		}
	}
	// Any account of the host's will do, also one the agent made.
	t := s
	t.logins = hostLogins{}
	for _, l := range s.logins.own {
		if e, err := s.passwdEntry(l); err != nil {
			return nil, "", err
		} else if e != nil {
			t.logins.own = append(t.logins.own, l)
		}
	}
	// sshd reads the name of one with another character in it otherwise
	// than the certificate has it.
	login, err := t.usableLogin(ctx, conf, loginRE.MatchString)
	if err == nil && login == "" {
		err = namesBlockedError("the host has no account yet that may log in from 127.0.0.1 and has a name of lower-case letters, digits, _ and -, to try its certificates with")
	}
	return conf, login, err
}

// setNames puts the setting in place and keeps it unless ask says that sshd
// refuses the host's certificates. used is the command that sshd would use
// now: when that is none though the drop-in has one, its place isn't the
// first. The block of sshd_config moves to the top.
func (s steps) setNames(ctx context.Context, sshd, used string, ask func(context.Context) error) (string, error) {
	conf, own, err := s.readSSHDConfig()
	if err != nil {
		return "", err
	}
	var found sshdConf
	if err := s.scanSSHD(withoutOwn(conf), &found, false, 0); err != nil {
		return "", fmt.Errorf("reading sshd's settings: %w", err)
	}
	// The first one that sshd reads counts.
	dropIn := found.dropIn && (!own || nameLines(ownSettings(SSHDConfig, conf)) == "")
	e, err := s.settingsEdit(conf, own, dropIn, func(old []byte) string { return withNames(old, nameDirectives(s.names)) })
	if err != nil {
		return "", err
	}
	has, _ := nameLine(ownSettings(e.Path, e.Old), nameSetting)
	if string(e.Old) == string(e.New) || e.Path == SSHDDropIn && has != "" && strings.EqualFold(used, "none") {
		return "", errNamesUnused
	}
	var unasked error
	did, err := s.editOwn(ctx, sshd, conf, e, func(ctx context.Context) error {
		opts, err := s.runningOptions()
		if err != nil {
			return err
		}
		now, err := s.sshdSettings(ctx, sshd, opts)
		if err == nil && now[strings.ToLower(nameSetting)] != s.names {
			err = errNamesUnused
		}
		return err
	}, func(ctx context.Context) error {
		if err := s.soon(ctx, func(ctx context.Context) error {
			return s.readAnd(ctx, func(context.Context) error { return nil })
		}); err != nil {
			return err
		}
		err := ask(ctx)
		if _, ok := errors.AsType[*unaskedError](err); ok {
			// The control server may have counted on it before its answer was
			// lost, so the setting stays, and is tried again.
			unasked, err = err, nil
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return "sshd takes only certificates that name this host (" + e.Path + "); " + did, unasked
}

// nameFiles are the files with nameDirectives of the agent's, whether sshd
// reads them or not.
func (s steps) nameFiles() ([]ownFile, error) {
	return s.filesWith(func(own []byte) bool { return nameLines(own) != "" })
}

// othersNames reports whether the command that sshd would use is the
// agent's for another host than the plan's, as when the machine was enrolled
// as a new one and the files are from before. keepsClosed has a closed host's
// sshd not read that, so waiting until it has would never end.
func (s steps) othersNames(ctx context.Context, sshd string) bool {
	opts, err := s.runningOptions()
	if err != nil {
		return false
	}
	conf, err := s.sshdSettings(ctx, sshd, opts)
	command := conf[strings.ToLower(nameSetting)]
	return err == nil && command != s.names && isNameLine(nameSetting+" "+command)
}

// othersUnread is what othersError or hiddenLines says of sshd's settings as
// they are now, "" for nothing.
func (s steps) othersUnread(ctx context.Context) string {
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return ""
	}
	opts, err := s.runningOptions()
	if err != nil {
		return ""
	}
	conf, err := s.sshdSettings(ctx, sshd, opts)
	if err != nil {
		return ""
	}
	if err = s.othersError(conf, opts); err == nil {
		return s.hiddenLines(conf, opts)
	}
	return err.Error()
}

// dropNames takes the setting out again. The control server has
// certificates name the login too before.
func (s steps) dropNames(ctx context.Context, files []ownFile) (string, error) {
	if len(files) == 0 {
		return "", nil
	}
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return "", err
	}
	if closed, err := s.closed(); err != nil {
		return "", err
	} else if closed && !s.loaded() && s.names != "" && !s.othersNames(ctx, sshd) {
		return "", errUnread
	}
	var paths []string
	for _, f := range files {
		b, err := withoutNames(f.path, f.old)
		if err != nil {
			return "", err
		}
		e := sshdEdit{Path: f.path, Existed: true, Old: f.old, New: b, Mode: f.mode}
		conf, _, err := s.readSSHDConfig()
		if err != nil {
			return "", err
		}
		if _, err := s.editOwn(ctx, sshd, conf, e, func(context.Context) error { return nil }, nil); err != nil {
			return "", err
		}
		paths = append(paths, f.path)
	}
	return "sshd takes certificates that name only the login again (" + strings.Join(paths, ", ") + ")", nil
}

// namesRetry is how long after sshd refused a certificate that names the
// host the agent leaves the setting out, since each try has sshd reload
// twice.
const namesRetry = time.Hour

// tellNames says to the control server what hostNames has to.
func (a *Agent) tellNames(ctx context.Context, id Identity, login, problem string) (bool, error) {
	body := gen.AgentHostNames{Problem: &problem}
	if login != "" {
		body = gen.AgentHostNames{Login: &login}
	}
	var out gen.AgentHostNamesAnswer
	err := a.do(ctx, http.MethodPost, "/agent/host-names", &id.Cert, body, &out, maxResponse)
	return out.Accepted, err
}

// untrustedNames is applyNames for a host whose sshd may not follow the SSH
// CA's keys, for why: the agent's setting may be gone with those, or keep
// the users of another CA out that sshd follows now, which is when it is
// taken out. For another reason it stays, since certificates name both.
func (a *Agent) untrustedNames(ctx context.Context, s steps, id Identity, why error) bool {
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	_, other := errors.AsType[otherCAError](why)
	if s.names != "" {
		msg, _ := details(why)
		if errors.Is(why, errUnseen) {
			// It asks for a reload by hand, which isn't enough then.
			msg = strings.TrimPrefix(s.othersUnread(ctx)+"; ", "; ") + msg
		}
		if _, err := a.tellNames(ctx, id, "", "sshd doesn't follow the SSH CA's keys: "+msg); err != nil {
			if ctx.Err() == nil {
				a.log.Warn("agent: telling the control server that certificates for this host have to name the login failed; trying again soon",
					slog.String("error", err.Error()))
			}
			return true
		}
		if !other {
			return false
		}
	}
	files, err := s.nameFiles()
	did := ""
	if err == nil {
		did, err = s.dropNames(ctx, files)
	}
	if did != "" {
		a.log.Info("agent: " + did)
	}
	if err != nil {
		msg, output := details(err)
		a.log.Error("agent: taking the setting for certificates that name this host out failed; trying again with the next plan",
			slog.String("error", msg), slog.String("output", output))
	}
	return false
}

// applyNames is hostNames for a plan, and logs what came of it. It is true
// when the control server should be asked again soon.
func (a *Agent) applyNames(ctx context.Context, s steps, id Identity) bool {
	if s.names != "" && !a.namesRefused.IsZero() && a.clock.Now().Sub(a.namesRefused) < namesRetry {
		return false
	}
	a.namesRefused = time.Time{}
	s.namesUnused = &a.namesUnused
	did, err := s.hostNames(ctx, func(ctx context.Context, login, problem string) (bool, error) {
		return a.tellNames(ctx, id, login, problem)
	})
	if ctx.Err() != nil {
		return false
	}
	if did != "" {
		a.log.Info("agent: " + did)
	}
	said := ""
	if err != nil {
		msg, output := details(err)
		if said = msg; said != a.namesSaid {
			a.log.Warn("agent: certificates for this host name the login too, which other hosts take", slog.String("reason", msg), slog.String("output", output))
		}
	}
	a.namesSaid = said
	if errors.Is(err, errNameRefused) {
		a.namesRefused = a.clock.Now()
	}
	_, unasked := errors.AsType[*unaskedError](err)
	return unasked
}

// leaveRetry is how long after leaveNames failed the upgrade is tried again.
const leaveRetry = time.Minute

// leaveNames makes the host ready for an agent of another release, before
// this one is replaced by it: one that knows nothing of certificates that
// name the host would leave sshd taking no others, while its control server
// signs none. The control server's plan says whether it does.
func (a *Agent) leaveNames(ctx context.Context, id Identity) error {
	s := steps{sys: a.boot.steps.sys, stateDir: a.dir, clock: a.clock}
	if files, err := s.nameFiles(); err != nil || len(files) == 0 {
		return err
	}
	var p gen.AgentHostPlan
	rctx, cancel := context.WithTimeout(ctx, stepTimeout)
	err := a.do(rctx, http.MethodGet, "/agent/bootstrap", &id.Cert, nil, &p, maxPlan)
	cancel()
	if err != nil {
		return err
	}
	knows := p.CertificateName != nil && *p.CertificateName != ""
	a.hostSettings.Lock()
	defer a.hostSettings.Unlock()
	// The work on a plan may have kept the lock for as long as this.
	ctx, cancel = context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	s.logins = hostLogins{mode: string(p.LoginMode), own: p.OwnLogins}
	if p.Direct == nil {
		// Without the names' command the files would keep the gateway out,
		// and that release takes the command out alone. A command that stays
		// is the host's own, which keepsClosed has to know.
		if knows {
			s.names = nameCommand(*p.CertificateName)
		}
		if _, err := s.hostDirect(ctx, false); err != nil {
			return err
		}
		if _, err := s.writeDirect(ctx, "", nil); err != nil {
			return err
		}
	}
	if knows {
		return nil
	}
	// hostWork may have done it meanwhile.
	files, err := s.nameFiles()
	if err != nil {
		return err
	}
	did, err := s.dropNames(ctx, files)
	if did != "" {
		a.log.Info("agent: " + did)
	}
	return err
}

// handOverNames has the next agent, whichever release it is, take the
// setting out with its first plan, by noting a change of sshd's settings
// that it finds unfinished and undoes (finishEdit). It does nothing else, as
// a rollback runs it after an agent that crashed, maybe while it changed
// these settings, and sshd is no part of it. A change that agent left
// unfinished is taken into account.
func (a *Agent) handOverNames() error {
	a.hostSettings.Lock()
	defer a.hostSettings.Unlock()
	return steps{sys: a.boot.steps.sys, stateDir: a.dir}.handOverNames()
}

func (s steps) handOverNames() error {
	files, err := s.nameFiles()
	if err != nil {
		return err
	}
	found := len(files) > 0
	var undo []sshdEdit
	b, err := os.ReadFile(filepath.Join(s.stateDir, sshdEditName))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var note sshdEdit
	if err == nil && json.Unmarshal(b, &note) == nil && (note.Path == SSHDDropIn || note.Path == SSHDConfig) && s.holds(note.Path, note.New) {
		had := note.Old
		if note.Old, err = withoutNames(note.Path, note.Old); err != nil {
			return err
		}
		found = found || !bytes.Equal(had, note.Old)
		undo = append(undo, note)
	}
	if !found {
		return nil
	}
	for _, f := range files {
		if len(undo) > 0 && undo[0].Path == f.path {
			continue
		}
		old, err := withoutNames(f.path, f.old)
		if err != nil {
			return err
		}
		undo = append(undo, sshdEdit{Path: f.path, Existed: true, Old: old, New: f.old, Mode: f.mode})
	}
	// There is one note, whose change has sshd read all of its files.
	last := len(undo) - 1
	for _, e := range undo[:last] {
		if err := s.undoEdit(e); err != nil {
			return err
		}
	}
	return s.beginEdit(undo[last])
}

// withoutNames is a file of sshd's settings without the agent's lines of
// nameDirectives.
func withoutNames(path string, content []byte) ([]byte, error) {
	own := ownSettings(path, content)
	if nameLines(own) == "" {
		return content, nil
	}
	return ownFile{path: path, old: content}.withSettings(withNames(own, ""))
}

// filesWith are the files of sshd's settings that the agent has some in for
// which has is true: its block in sshd_config, which stays there when an
// Include of the drop-in is added later, and the drop-in, whether sshd
// reads it or not.
func (s steps) filesWith(has func(own []byte) bool) ([]ownFile, error) {
	var out []ownFile
	for _, path := range []string{SSHDConfig, SSHDDropIn} {
		old, err := s.sys.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if own := ownSettings(path, old); has(own) {
			out = append(out, ownFile{path: path, old: old, settings: own, mode: s.modeOf(path, 0o644)})
		}
	}
	return out, nil
}

// settingsEdit is a change of the agent's settings, given sshd_config and
// whether it is /etc/ssh's own: in the drop-in, or in the block at the top
// of sshd_config.
func (s steps) settingsEdit(conf []byte, own, dropIn bool, with func(old []byte) string) (sshdEdit, error) {
	e := sshdEdit{Path: SSHDConfig, Existed: own}
	if own {
		e.Old = conf
	}
	if dropIn {
		var err error
		e.Path = SSHDDropIn
		e.Old, err = s.sys.ReadFile(SSHDDropIn)
		if e.Existed = err == nil; err != nil && !errors.Is(err, fs.ErrNotExist) {
			return e, err
		}
	}
	settings := with(ownSettings(e.Path, e.Old))
	if e.New = []byte(settings); e.Path == SSHDConfig {
		if start, end := blockIn(conf); start >= 0 && end < 0 {
			return e, fmt.Errorf("%s has Tidepool's settings, but not the line %q after them", SSHDConfig, sshdBlockEnd)
		}
		e.New = slices.Concat([]byte(sshdBlockBegin+"\n"+settings+sshdBlockEnd+"\n"), withoutOwn(conf))
	}
	e.Mode = s.modeOf(e.Path, 0o644)
	return e, nil
}
