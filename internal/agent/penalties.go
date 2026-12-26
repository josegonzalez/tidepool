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
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// From OpenSSH 9.8 on, sshd turns an address away for a while after a few
// logins from it that failed, or connections that never logged in
// (PerSourcePenalties). The gateway's connections all come from the
// agent, on the loopback, so anyone's failures there, those of someone
// with a shell on the machine too, would keep everyone out.

// exemptOption is the sshd setting that spares the addresses in it those
// penalties. Someone on the machine can then try to log in from there as
// often as they like.
const exemptOption = "PerSourcePenaltyExemptList"

// loopbackExempt is what the agent exempts, and agentAddr the address its
// connections to sshd come from (tunnel.LoopbackDialer).
const (
	loopbackExempt = "127.0.0.1/32,::1/128"
	agentAddr      = "127.0.0.1"
)

// exemption is the setting that exempts the loopback besides what own, a
// list of the machine's settings, does: sshd takes only the first list.
func exemption(own string) string {
	list := strings.Split(loopbackExempt, ",")
	for e := range strings.SplitSeq(own, ",") {
		if e != "" && !strings.EqualFold(e, "none") && !slices.Contains(list, e) {
			list = append(list, e)
		}
	}
	return exemptOption + " " + strings.Join(list, ",") + "\n"
}

// exempts reports whether an exemption list has the address in it, as sshd
// reads it: addresses, ranges and patterns, of which one with a ! before
// it leaves out what it matches.
func exempts(list, addr string) bool {
	a, found := netip.MustParseAddr(addr), false
	for e := range strings.SplitSeq(list, ",") {
		e, not := strings.CutPrefix(e, "!")
		match, _ := path.Match(e, addr)
		if p, err := netip.ParsePrefix(e); err == nil {
			match = p.Contains(a)
		}
		if match && not {
			return false
		}
		found = found || match
	}
	return found
}

// exemptList is the exemption list in what sshd -T said, and whether it
// said one: an sshd that doesn't know the option says none.
func exemptList(conf string) (string, bool) {
	for line := range strings.Lines(conf) {
		// The case of the names differs between versions of OpenSSH.
		if k, v, _ := strings.Cut(strings.TrimSpace(line), " "); strings.EqualFold(k, exemptOption) {
			return v, true
		}
	}
	return "", false
}

// sshds are the machine's sshds, each once. More than one version can be
// there, such as a distribution's and one in /usr/local.
func (s steps) sshds() []string {
	var out []string
	var seen []fs.FileInfo
	for _, dir := range binDirs {
		p := filepath.Join(dir, "sshd")
		fi, err := s.sys.Stat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 ||
			slices.ContainsFunc(seen, func(o fs.FileInfo) bool { return os.SameFile(o, fi) }) {
			continue
		}
		out, seen = append(out, p), append(seen, fi)
	}
	return out
}

// knowsPenalties reports whether every installed sshd knows exemptOption:
// one that doesn't refuses to start with it, and the one that runs may not
// be the first. older is one that doesn't, or doesn't say, while another
// does, and lacks one that says it doesn't. sshd says so without the
// machine's settings, which may be broken or hold the option already.
func (s steps) knowsPenalties(ctx context.Context) (all bool, older, lacks string) {
	some := false
	for _, sshd := range s.sshds() {
		var out bytes.Buffer
		err := s.runSSHD(ctx, &out, sshd, "-T", "-f", "/dev/null")
		if err != nil {
			s.warn("agent: sshd doesn't say which options it knows, so the gateway isn't exempt from its penalties for failed logins",
				slog.String("sshd", sshd), slog.String("error", err.Error()), slog.String("output", keepEnd(out.String(), maxStepOutput)))
		}
		if _, ok := exemptList(out.String()); ok && err == nil {
			some = true
			continue
		}
		older = sshd
		if err == nil {
			lacks = sshd
		}
	}
	if !some {
		older = ""
	}
	return some && older == "", older, lacks
}

// warn logs a warning on a server; a registered host's steps have no log.
func (s steps) warn(msg string, args ...any) {
	if s.sup != nil {
		s.sup.log.Warn(msg, args...)
	}
}

// ownExemptions is the exemption list that conf, sshd_config without the
// agent's settings, and the files it includes hold.
func (s steps) ownExemptions(conf []byte) string {
	var found sshdConf
	if err := s.scanSSHD(conf, &found, false, 0); err != nil {
		s.warn("agent: couldn't read which addresses sshd's settings exempt from its penalties", slog.String("error", err.Error()))
	}
	return found.exempt
}

// exemptLine is the agent's own exemption in its settings, "" for none.
func exemptLine(own []byte) string {
	var out strings.Builder
	for line := range strings.Lines(string(own)) {
		if w := sshdWords(line); len(w) > 0 && strings.EqualFold(w[0], exemptOption) {
			out.WriteString(strings.TrimSpace(line) + "\n")
		}
	}
	return out.String()
}

// maxOwnList is how much of the machine's own list is quoted.
const maxOwnList = 300

// notExempt says why the gateway isn't exempt from sshd's penalties by
// the settings sshd reads, and what to add, "" when it is or sshd has
// none. A list of the machine's own that comes first counts instead of the
// agent's. why is what kept the agent from setting its own.
func (s steps) notExempt(ctx context.Context, sshd string, why error) string {
	conf, err := s.showSSHD(ctx, sshd)
	if err != nil {
		s.warn("agent: couldn't check that the gateway is exempt from sshd's penalties for failed logins", slog.String("error", err.Error()))
		return ""
	}
	list, ok := exemptList(conf)
	if !ok || exempts(list, agentAddr) || hasLine([]byte(strings.ToLower(conf)), "persourcepenalties no") {
		return ""
	}
	out := "failed logins on this machine can keep the gateway out for a while, and with it everyone who uses it, by sshd's PerSourcePenalties: "
	switch {
	case list != "" && !strings.EqualFold(list, "none"):
		out += "the machine's own " + exemptOption + " leaves out " + agentAddr + "; add " + loopbackExempt + " to it and reload sshd"
		if len(list) <= maxOwnList {
			out += ": " + strings.TrimSpace(exemption(list))
		}
		return out
	case errors.As(why, new(olderError)):
		// The line would keep that one from starting.
		return out + why.Error()
	case why == nil:
		why = errors.New("sshd's settings set " + exemptOption + " to none")
	}
	return out + why.Error() + "; put this line at the top of " + SSHDConfig + " and reload sshd: " + strings.TrimSpace(exemption(""))
}

// olderError is that the agent doesn't set exemptOption, for the sshd it
// names, which doesn't know it.
type olderError string

func (e olderError) Error() string {
	return "the agent doesn't set " + exemptOption + ", since " + string(e) +
		" doesn't know it and would refuse to start with it; if nothing runs that one, remove it, and the agent sets it"
}

// runningSSHD is the installed sshd that runs, or first when the agent
// sees none.
func (s steps) runningSSHD(first string) string {
	for _, l := range s.sshdListeners(s.listeningSockets()) {
		exe, err := s.sys.Readlink(procPath(l.pid, "exe"))
		if err != nil {
			continue
		}
		theirs, err := s.sys.Stat(exe)
		if err != nil {
			continue
		}
		for _, p := range s.sshds() {
			if ours, err := s.sys.Stat(p); err == nil && os.SameFile(ours, theirs) {
				return p
			}
		}
	}
	return first
}

// hostExempt exempts the gateway from the penalties of a registered host's
// sshd, unless the host has an exemption list of its own, which stays as
// it is: then the agent has none. It says what it did, and what still lets
// failed logins keep the gateway out (notExempt), until the sshd that runs
// has read the settings that end it (readExemption).
func (s steps) hostExempt(ctx context.Context) (did, warning string) {
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return "", ""
	}
	runs := s.runningSSHD(sshd)
	conf, err := s.showSSHD(ctx, runs)
	if err != nil {
		return "", ""
	}
	if _, ok := exemptList(conf); !ok {
		return "", ""
	}
	did, err = s.setExemption(ctx, sshd)
	if warning = s.notExempt(ctx, runs, err); warning == "" {
		read, warning := s.readExemption(ctx)
		return cmp.Or(did, read), warning
	}
	note, err := json.Marshal(sshdToldNote{Boot: s.bootID(), Sockets: s.listeningSockets()})
	if err == nil {
		err = writeFile(s.stateDir, sshdWarnedName, note)
	}
	if err != nil {
		s.warn("agent: couldn't note that the gateway isn't exempt from sshd's penalties", slog.String("error", err.Error()))
	}
	return did, warning
}

// sshdWarnedName is a file in the state directory that is there from when
// hostExempt warned until sshd has read settings that exempt the gateway.
// It holds the sockets that listened at the last warning, so an sshd
// without any of them has started over since (sshdToldNote).
const sshdWarnedName = "sshd-warned"

// readExemption has sshd read the settings that end hostExempt's warning,
// as someone may have changed them without a reload, and keeps a warning
// while it hasn't. When the agent can't have it reload, an sshd that
// started over since the warning counts as having read them, since nothing
// tells whether that was before the change.
func (s steps) readExemption(ctx context.Context) (did, warning string) {
	b, err := os.ReadFile(filepath.Join(s.stateDir, sshdWarnedName))
	if errors.Is(err, fs.ErrNotExist) {
		return "", ""
	}
	var n sshdToldNote
	if err == nil {
		err = json.Unmarshal(b, &n)
	}
	unread := err != nil || slices.ContainsFunc(s.sshdListeners(s.listeningSockets()), func(l sshdListener) bool { return !n.read(l, s.bootID()) })
	if !s.loaded() {
		// Closing a host has its sshd reload with checks of its own.
		if closed, err := s.closed(); err == nil && !closed && s.canReload(ctx) {
			if did, err = s.reloadHost(ctx); unread {
				unread = err != nil
			}
		}
		if unread {
			return "", "failed logins on this machine can keep the gateway out for a while, and with it everyone who uses it, by sshd's PerSourcePenalties: " +
				"sshd's settings exempt the gateway now, but the running sshd hasn't read them; reload sshd"
		}
	}
	if err := os.Remove(filepath.Join(s.stateDir, sshdWarnedName)); err != nil {
		s.warn("agent: couldn't note that sshd exempts the gateway", slog.String("error", err.Error()))
	}
	return did, ""
}

// ownFile is a file of sshd's settings that the agent has some in.
type ownFile struct {
	path     string
	old      []byte
	settings []byte
	mode     fs.FileMode
}

// exemptFiles are the files with an exemption of the agent's: its block in
// sshd_config, which stays there when an Include of the drop-in is added
// later, and the drop-in, whether sshd reads it or not.
func (s steps) exemptFiles() ([]ownFile, error) {
	var out []ownFile
	for _, path := range []string{SSHDConfig, SSHDDropIn} {
		old, err := s.sys.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if own := ownSettings(path, old); exemptLine(own) != "" {
			out = append(out, ownFile{path: path, old: old, settings: own, mode: s.modeOf(path, 0o644)})
		}
	}
	return out, nil
}

// withSettings is the file with other settings of the agent's, in the
// same place.
func (f ownFile) withSettings(settings string) ([]byte, error) {
	if f.path == SSHDDropIn {
		return []byte(settings), nil
	}
	start, end := blockIn(f.old)
	if end < 0 {
		return nil, fmt.Errorf("%s has Tidepool's settings, but not the line %q after them, so the agent can't tell which are its own; remove them and reload sshd",
			f.path, sshdBlockEnd)
	}
	return slices.Concat(f.old[:start], []byte(sshdBlockBegin+"\n"+settings+sshdBlockEnd+"\n"), f.old[end:]), nil
}

// dropUnknown takes the agent's exemption out of a registered host's
// settings when an installed sshd doesn't know it, as after a downgrade:
// that one refuses to start with it. It comes before anything that asks
// sshd about its settings, and has nothing reload: an sshd that knows the
// option and has read it goes on with it.
func (s steps) dropUnknown(ctx context.Context) (string, error) {
	files, err := s.exemptFiles()
	if err != nil || len(files) == 0 {
		return "", err
	}
	_, _, lacks := s.knowsPenalties(ctx)
	if lacks == "" {
		return "", nil
	}
	// An interrupted change is undone first. That sshd refuses what is
	// there then is what this ends.
	if err := s.finishEdit(ctx); err != nil && !errors.As(err, new(*outputError)) {
		return "", fmt.Errorf("finishing an interrupted change of sshd's settings: %w", err)
	}
	if files, err = s.exemptFiles(); err != nil {
		return "", err
	}
	for _, f := range files {
		if to, err := s.sys.Readlink(f.path); err == nil {
			return "", fmt.Errorf("%s is a symbolic link to %s", f.path, to)
		}
		b, err := f.withSettings(agentLines(f.settings))
		if err != nil {
			return "", err
		}
		if err := s.sys.WriteFileIf(f.path, b, f.mode, func() error {
			if !s.holds(f.path, f.old) {
				return fmt.Errorf("%s %w", f.path, errEdited)
			}
			return nil
		}); err != nil {
			return "", err
		}
	}
	return "took " + exemptOption + " out of sshd's settings, since " + lacks + " doesn't know it and would refuse to start with it", nil
}

// setExemption is hostExempt's change of the agent's settings.
func (s steps) setExemption(ctx context.Context, sshd string) (string, error) {
	conf, own, err := s.readSSHDConfig()
	if err != nil {
		return "", err
	}
	rest := withoutOwn(conf)
	var found sshdConf
	if err := s.scanSSHD(rest, &found, false, 0); err != nil {
		return "", fmt.Errorf("reading sshd's settings: %w", err)
	}
	files, err := s.exemptFiles()
	if err != nil {
		return "", err
	}
	var es []sshdEdit
	did := "exempted the gateway from sshd's penalties for failed logins"
	if found.exempt != "" {
		did = "left " + exemptOption + " to the host's own"
		for _, f := range files {
			b, err := f.withSettings(agentLines(f.settings))
			if err != nil {
				return "", err
			}
			es = append(es, sshdEdit{Path: f.path, Existed: true, Old: f.old, New: b, Mode: f.mode})
		}
	} else {
		// The first one that sshd reads counts.
		files = slices.DeleteFunc(files, func(f ownFile) bool { return f.path == SSHDDropIn && !found.dropIn })
		if len(files) > 0 && exemptLine(files[0].settings) == exemption("") {
			return "", nil
		}
		if knows, older, _ := s.knowsPenalties(ctx); !knows {
			return "", olderError(cmp.Or(older, sshd))
		}
		e := sshdEdit{Path: SSHDConfig, Existed: own}
		if own {
			e.Old = conf
		}
		if found.dropIn && (len(files) == 0 || files[0].path == SSHDDropIn) {
			e.Path = SSHDDropIn
			e.Old, err = s.sys.ReadFile(SSHDDropIn)
			if e.Existed = err == nil; err != nil && !errors.Is(err, fs.ErrNotExist) {
				return "", err
			}
		}
		settings := agentLines(ownSettings(e.Path, e.Old)) + exemption("")
		if e.New = []byte(settings); e.Path == SSHDConfig {
			if start, end := blockIn(conf); start >= 0 && end < 0 {
				return "", fmt.Errorf("%s has Tidepool's settings, but not the line %q after them", SSHDConfig, sshdBlockEnd)
			}
			e.New = slices.Concat([]byte(sshdBlockBegin+"\n"+settings+sshdBlockEnd+"\n"), rest)
		}
		e.Mode = s.modeOf(e.Path, 0o644)
		es = append(es, e)
	}
	if len(es) == 0 {
		return "", nil
	}
	if closed, err := s.closed(); err != nil || closed && !s.loaded() {
		// A reload would have a closed host's sshd read what may keep the
		// gateway out, which onlyInForce looks at first.
		return "", cmp.Or(err, errUnread)
	}
	if !s.canReload(ctx) {
		return "", errors.New("the agent doesn't set " + exemptOption + ", since it can't have sshd reload safely: it isn't sure which sshd runs, or users may bind its port")
	}
	for _, e := range es {
		d, err := s.editExemption(ctx, sshd, conf, e)
		if err != nil {
			return "", err
		}
		did += " (" + e.Path + "); " + d
	}
	return did, nil
}

// editExemption makes one change of setExemption's, given sshd_config.
func (s steps) editExemption(ctx context.Context, sshd string, conf []byte, e sshdEdit) (string, error) {
	candidate := e.New
	if e.Path == SSHDConfig {
		if to, err := s.sys.Readlink(SSHDConfig); err == nil {
			return "", fmt.Errorf("%s is a symbolic link to %s", SSHDConfig, to)
		}
	} else {
		candidate = slices.Concat([]byte(sshdBlockBegin+"\n"), e.New, []byte(sshdBlockEnd+"\n"), withoutOwn(conf))
		if err := s.sys.MkdirAll(filepath.Dir(SSHDDropIn), 0o755); err != nil {
			return "", err
		}
	}
	if err := s.checkCandidate(ctx, sshd, candidate, s.modeOf(SSHDConfig, 0o644), s.runSSHD); err != nil {
		return "", err
	}
	return s.editSSHD(ctx, sshd, e, func(context.Context) error { return nil }, nil)
}

// agentLines are the agent's settings but its exemption.
func agentLines(own []byte) string {
	var out strings.Builder
	for line := range strings.Lines(string(own)) {
		if t := strings.TrimSpace(line); t != sshdBlockBegin && t != sshdBlockEnd && exemptLine([]byte(line)) == "" {
			out.WriteString(line)
		}
	}
	return out.String()
}

// canReload reports whether the agent can have a registered host's sshd
// read its settings, without trying: a change that nobody reads would be
// told as a problem of the trust in the SSH CA.
func (s steps) canReload(ctx context.Context) bool {
	systemctl, err := s.sys.LookPath("systemctl")
	if err == nil {
		for _, unit := range []string{"ssh.service", "sshd.service"} {
			if !s.unitActive(ctx, systemctl, unit) {
				continue
			}
			l := s.unitSSHD(ctx, systemctl, unit)
			held, _ := s.socketsOf(1, l.sockets)
			return len(l.sockets) > 0 && (len(held) == len(l.sockets) || s.keepPorts(ctx, s.portsOf(ctx, l.sockets)) == nil)
		}
	}
	if l, sure, runs := s.findSSHD(ctx); sure {
		return s.keepPorts(ctx, s.portsOf(ctx, l.sockets)) == nil
	} else if runs {
		return false
	}
	return err == nil && s.startsForLogins(ctx, systemctl)
}
