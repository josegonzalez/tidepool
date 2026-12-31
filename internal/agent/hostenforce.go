package agent

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Enforcement on a registered host (PRD §7.35.4): with gateway_only its
// sshd lets in nobody without a certificate of the SSH CA, so the gateway
// is the only way in. A mistake here locks the operator out of their own
// machine, so the settings change only when the gateway can log in for
// certain, and go back when sshd doesn't take them. That the gateway is
// the only way in is said of the sshd that runs, not of its files: it was
// started with nothing that opens another way, has read the files as they
// are, and offers nothing but a key or certificate.

// onlyDirectives are the sshd settings that turn off every way in but a
// certificate of the CA hostDirective names. They follow it wherever it
// is put. KbdInteractiveAuthentication has the third name before OpenSSH
// 8.7.
const onlyDirectives = "PasswordAuthentication no\n" +
	"KbdInteractiveAuthentication no\n" +
	"ChallengeResponseAuthentication no\n" +
	"HostbasedAuthentication no\n" +
	"GSSAPIAuthentication no\n" +
	"AuthorizedKeysFile none\n" +
	"AuthorizedKeysCommand none\n"

// closedBy is the value of each setting of onlyDirectives, by sshd's
// lower-case name.
var closedBy = map[string]string{
	"passwordauthentication":          "no",
	"kbdinteractiveauthentication":    "no",
	"challengeresponseauthentication": "no",
	"hostbasedauthentication":         "no",
	"gssapiauthentication":            "no",
	"authorizedkeysfile":              "none",
	"authorizedkeyscommand":           "none",
}

// harmlessInMatch are the settings a Match block may have on a closed
// host: none opens a way in. PermitRootLogin alone bears on who logs in,
// and only on root, who needs a certificate too. Any other setting in one
// counts as if it opened one, also those the agent doesn't know, as older
// names or a newer sshd's.
var harmlessInMatch = []string{"acceptenv", "allowagentforwarding", "allowstreamlocalforwarding", "allowtcpforwarding",
	"authorizedkeyscommanduser", "banner", "channeltimeout", "chrootdirectory", "clientalivecountmax", "clientaliveinterval",
	"disableforwarding", "exposeauthinfo", "forcecommand", "gatewayports", "hostbasedacceptedalgorithms", "hostbasedacceptedkeytypes",
	"hostbasedusesnamefrompacketonly", "ignorerhosts", "ipqos", "loglevel", "maxauthtries", "maxsessions", "permitlisten", "permitopen",
	"permitrootlogin", "permittty", "permittunnel", "permituserrc", "rekeylimit", "setenv", "streamlocalbindmask", "streamlocalbindunlink",
	"unusedconnectiontimeout", "x11displayoffset", "x11forwarding", "x11uselocalhost", "xauthlocation",
	// What these hold is looked at by itself.
	"include", "match"}

// harmlessValues are the values that make another setting harmless there,
// besides those of closedBy.
var harmlessValues = map[string]string{
	"skeyauthentication":     "no",
	"kerberosauthentication": "no",
	"permitemptypasswords":   "no",
	"refuseconnection":       "no",
	"pubkeyauthentication":   "yes",
	"trustedusercakeys":      SSHCAFile,
}

// loginLists are the settings that name who may log in, from where.
var loginLists = []string{"allowusers", "denyusers", "allowgroups", "denygroups"}

// addrSep is between the addresses of sshdSettings. One in another routing
// domain (VRF), or bound to a device, is "127.0.0.1:22 rdomain vrf1", and
// in sshd's files the name may hold anything but a line break: sshd on
// Linux checks only its first 15 bytes.
const addrSep = "\n"

// sshdSettings is what sshd says its settings are, by lower-case name,
// with opts, the options the running one was started with. The entries of
// loginLists, a line each, are put together, and so are the addresses it
// listens on, with addrSep between them.
func (s steps) sshdSettings(ctx context.Context, sshd string, opts []string) (map[string]string, error) {
	text, err := s.showSSHD(ctx, sshd, opts...)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for line := range strings.Lines(text) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
		k, v = strings.ToLower(k), strings.TrimSpace(v)
		switch {
		case out[k] == "":
			out[k] = v
		case k == "listenaddress":
			out[k] += addrSep + v
		case slices.Contains(loginLists, k):
			out[k] += " " + v
		}
	}
	return out, nil
}

// globMatch is sshd's match_pattern: * is any text and ? any character.
func globMatch(pattern, text string) bool {
	for ; pattern != ""; pattern, text = pattern[1:], text[1:] {
		if pattern[0] == '*' {
			pattern = strings.TrimLeft(pattern, "*")
			for i := 0; i <= len(text); i++ {
				if globMatch(pattern, text[i:]) {
					return true
				}
			}
			return false
		}
		if text == "" || pattern[0] != '?' && pattern[0] != text[0] {
			return false
		}
	}
	return text == ""
}

// fromLoopback reports whether the host part of an entry of AllowUsers or
// DenyUsers, a list of names and addresses, is for logins from 127.0.0.1,
// where the gateway's connections come from. sshd looks up the name of an
// address only with UseDNS, and the agent doesn't: a host name then counts
// as whichever keeps the gateway out, as does a network it can't read.
func fromLoopback(hosts string, dns, deny bool) bool {
	found := false
	for h := range strings.SplitSeq(hosts, ",") {
		h, not := strings.CutPrefix(h, "!")
		ok := globMatch(h, "127.0.0.1")
		if p, err := netip.ParsePrefix(h); err == nil {
			ok = p == p.Masked() && p.Contains(netip.AddrFrom4([4]byte{127, 0, 0, 1}))
		}
		if unclear := strings.Contains(h, "/") && !isNetwork(h) || dns && isHostName(h); unclear && deny != not {
			ok = true
		}
		if ok && not {
			return false
		}
		found = found || ok
	}
	return found
}

// isHostName reports whether the host part of an entry can only be for a
// name, not for an address.
func isHostName(h string) bool {
	return !strings.Contains(h, ":") && strings.ContainsFunc(h, unicode.IsLetter)
}

// isNetwork reports whether h is a network as sshd takes it.
func isNetwork(h string) bool {
	p, err := netip.ParsePrefix(h)
	return err == nil && p == p.Masked()
}

// names reports whether an entry of AllowUsers, or with deny of DenyUsers,
// is for the login from 127.0.0.1.
func names(entries []string, login string, dns, deny bool) bool {
	return slices.ContainsFunc(entries, func(e string) bool {
		user, hosts, ok := strings.Cut(e, "@")
		return globMatch(user, login) && (!ok || fromLoopback(hosts, dns, deny))
	})
}

// hostLogins is what the plan says of the logins the gateway may use: the
// profile's login_mode, and the users' own among them, which the agent
// makes. Without a mode every account of the host's is one.
type hostLogins struct {
	mode string
	own  []string
}

// maxBarredLists is the most that barred says of what is in loginLists, so
// that a refusedError has the name of each that is set.
const maxBarredLists = 150

// barred is what in sshd's settings leaves no login the gateway may use
// that works from 127.0.0.1, "" when there is one.
func (s steps) barred(ctx context.Context, conf map[string]string) (string, error) {
	if login, err := s.usableLogin(ctx, conf, func(string) bool { return true }); err != nil || login != "" {
		return "", err
	}
	users, refused := strings.Fields(conf["allowusers"]), strings.Fields(conf["denyusers"])
	set := slices.DeleteFunc(slices.Clone(loginLists), func(k string) bool { return conf[k] == "" })
	var why []string
	for _, k := range set {
		v := conf[k]
		if most := maxBarredLists / len(set); len(v) > most {
			v = keepStart(v, most) + " ..."
		}
		why = append(why, k+" "+v)
	}
	if len(why) == 0 {
		why = []string{"no account for the gateway"}
	}
	out := strings.Join(why, " and ") + ", which leaves no login that works from 127.0.0.1, where the gateway's connections come from"
	if slices.ContainsFunc(append(users, refused...), func(e string) bool {
		_, hosts, _ := strings.Cut(e, "@")
		return slices.ContainsFunc(strings.Split(hosts, ","), isHostName)
	}) {
		out += "; the agent doesn't look up the host names in these lists, also with UseDNS, so write 127.0.0.1 instead"
	}
	if s.logins.mode == modeCreated {
		out += "; the host's profile has login_mode created, so it takes the users' own logins"
	}
	return out, nil
}

// usableLogin is the first login of those that ok takes that the gateway may
// use and that works from 127.0.0.1 with sshd's settings, "" for none.
func (s steps) usableLogin(ctx context.Context, conf map[string]string, ok func(login string) bool) (string, error) {
	logins, err := s.gatewayLogins(ctx, conf)
	if err != nil {
		return "", err
	}
	allowed, denied := strings.Fields(conf["allowgroups"]), strings.Fields(conf["denygroups"])
	users, refused, dns := strings.Fields(conf["allowusers"]), strings.Fields(conf["denyusers"]), strings.EqualFold(conf["usedns"], "yes")
	for _, login := range logins {
		if !ok(login) || len(users) > 0 && !names(users, login, dns, false) || names(refused, login, dns, true) {
			continue
		}
		if len(allowed) == 0 && len(denied) == 0 {
			return login, nil
		}
		groups, err := s.groupsOf(ctx, login)
		if err != nil {
			return "", err
		}
		in := func(list []string) bool {
			return slices.ContainsFunc(groups, func(g string) bool {
				return slices.ContainsFunc(list, func(p string) bool { return globMatch(p, g) })
			})
		}
		if (len(allowed) == 0 || in(allowed)) && !in(denied) {
			return login, nil
		}
	}
	return "", nil
}

// The values of hostLogins.mode the agent tells from others.
const (
	modeCreated = string(gen.AgentHostPlanLoginModeCreated)
	modeMapped  = string(gen.AgentHostPlanLoginModeMapped)
)

// gatewayLogins are the logins the gateway may use on the host that work,
// going by the account alone: the users' own, and, unless the profile
// allows only those, the host's accounts, with those of a directory that
// AllowUsers or AllowGroups names.
func (s steps) gatewayLogins(ctx context.Context, conf map[string]string) ([]string, error) {
	b, err := s.sys.ReadFile(passwdFile)
	if err != nil {
		return nil, err
	}
	var out, there []string
	for line := range strings.Lines(string(b)) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) != 7 {
			continue
		}
		there = append(there, f[0])
		mark, made, err := s.readMark(GuestsDir + "/" + f[0])
		if err != nil {
			return nil, err
		}
		made = made && mark.made && !mark.dropped
		if made && (s.logins.mode == modeMapped || !slices.Contains(s.logins.own, f[0])) || !made && s.logins.mode == modeCreated {
			continue
		}
		if ok, err := s.logsIn(f, conf, made); err != nil {
			return nil, err
		} else if ok {
			out = append(out, f[0])
		}
	}
	if s.logins.mode != modeMapped {
		for _, l := range s.logins.own {
			if !slices.Contains(there, l) {
				out = append(out, l) // the agent makes it
			}
		}
	}
	if s.logins.mode == modeCreated {
		return out, nil
	}
	// A directory's accounts aren't in the file.
	var named []string
	for _, e := range strings.Fields(conf["allowusers"]) {
		user, _, _ := strings.Cut(e, "@")
		named = append(named, user)
	}
	for _, g := range strings.Fields(conf["allowgroups"]) {
		members, err := s.members(ctx, g)
		if err != nil {
			return nil, err
		}
		named = append(named, members...)
	}
	slices.Sort(named)
	for _, l := range slices.Compact(named) {
		if l == "" || strings.ContainsAny(l, "*?") || l[0] == '-' || slices.Contains(there, l) || slices.Contains(out, l) {
			continue
		}
		name, err := s.lookup(ctx, "passwd", l)
		if err != nil {
			return nil, err
		}
		if name != "" {
			out = append(out, l)
		}
	}
	return out, nil
}

// logsIn reports whether the account of a line of /etc/passwd, one the
// agent made or not, can log in to a shell with a certificate. The agent
// opens one of its own again unless the host's admin locked it. A locked
// password alone doesn't keep a certificate out where sshd uses PAM.
func (s steps) logsIn(entry []string, conf map[string]string, made bool) (bool, error) {
	if entry[2] == "0" && slices.Contains([]string{"no", "forced-commands-only"}, conf["permitrootlogin"]) {
		return false, nil
	}
	var was *endedState
	if made {
		mark, _, err := s.readMark(GuestsDir + "/" + entry[0])
		if err != nil {
			return false, err
		}
		was = mark.ended
	}
	st, err := s.stateOf(entry[0], entry, was)
	if err != nil {
		return false, err
	}
	if !made && strings.EqualFold(conf["usepam"], "yes") {
		st.locked = false
	}
	return !s.noLogin(st) && !slices.Contains([]string{"/bin/sync", "/sbin/shutdown", "/sbin/halt", "/usr/bin/false", "/usr/sbin/shutdown", "/usr/sbin/halt"}, st.shell), nil
}

// members are the logins a group lists, where it may be a directory's.
func (s steps) members(ctx context.Context, group string) ([]string, error) {
	getent, err := s.sys.LookPath("getent")
	if err != nil || group == "" || group[0] == '-' || strings.ContainsAny(group, "*?") {
		return nil, nil //nolint:nilerr // Then the host's files are all there is to look in.
	}
	out := newTail(maxStepOutput)
	if err := s.sys.Run(ctx, out, getent, "group", group); err != nil {
		if code, ok := errors.AsType[interface {
			error
			ExitCode() int
		}](err); ok && code.ExitCode() == 2 {
			return nil, nil
		}
		return nil, &outputError{err: fmt.Errorf("getent failed: %w", err), output: out.String()}
	}
	f := strings.Split(strings.TrimSpace(out.String()), ":")
	if len(f) != 4 || f[3] == "" {
		return nil, nil
	}
	return strings.Split(f[3], ","), nil
}

// groupsOf are the groups of a login, there or still to be made.
func (s steps) groupsOf(ctx context.Context, login string) ([]string, error) {
	if slices.Contains(s.logins.own, login) {
		if entry, err := s.passwdEntry(login); err != nil {
			return nil, err
		} else if entry == nil {
			usual, err := s.usualGroups()
			return append(usual, login), err
		}
	}
	id, err := s.sys.LookPath("id")
	if err != nil {
		return nil, fmt.Errorf("the groups of %s can't be read: %w", login, err)
	}
	out := newTail(maxStepOutput)
	if err := s.sys.Run(ctx, out, id, "-Gn", login); err != nil {
		return nil, &outputError{err: fmt.Errorf("reading the groups of %s: %w", login, err), output: out.String()}
	}
	return strings.Fields(out.String()), nil
}

// open is the first setting that lets in someone without a certificate,
// "" for none. sshd leaves out settings it doesn't know, and
// AuthorizedKeysFile when it is none.
func open(conf map[string]string) string {
	for _, k := range slices.Sorted(maps.Keys(closedBy)) {
		if v := conf[k]; v != "" && !strings.EqualFold(v, closedBy[k]) {
			return k + " " + v
		}
	}
	if conf["passwordauthentication"] == "" {
		return "passwordauthentication, which sshd doesn't say"
	}
	return ""
}

// errPrincipals is that the host's own settings say which certificates log in.
var errPrincipals = errors.New("sshd's AuthorizedPrincipalsFile or AuthorizedPrincipalsCommand decides which certificates log in, and Tidepool's may not")

// certsRefused is what in sshd's settings keeps the gateway's
// certificates, which the keys caKeys sign, from logging in; nil for
// nothing. They have the names that the agent's own command prints (names),
// or the login.
func certsRefused(conf map[string]string, caKeys []string, names string) error {
	lists := func(k, algo string) bool {
		return conf[k] == "" || slices.Contains(strings.Split(conf[k], ","), algo)
	}
	none := func(k string) bool { return conf[k] == "" || strings.EqualFold(conf[k], "none") }
	switch {
	case conf["trustedusercakeys"] != SSHCAFile:
		return errors.New("sshd doesn't trust the CA keys in " + SSHCAFile)
	case strings.EqualFold(conf["pubkeyauthentication"], "no"):
		return errors.New("sshd's PubkeyAuthentication is no")
	case !none("authorizedprincipalsfile") || !none("authorizedprincipalscommand") && conf["authorizedprincipalscommand"] != names:
		return errPrincipals
	case !lists("pubkeyacceptedalgorithms", ssh.CertAlgoED25519v01) || !lists("pubkeyacceptedkeytypes", ssh.CertAlgoED25519v01):
		return errors.New("sshd's PubkeyAcceptedAlgorithms has no " + ssh.CertAlgoED25519v01)
	}
	if m := conf["authenticationmethods"]; m != "" && m != "any" && !slices.Contains(strings.Fields(m), "publickey") {
		return errors.New("sshd's AuthenticationMethods asks for more than a certificate")
	}
	for _, k := range caKeys {
		// The keys were checked as their file was written.
		if algo, _, _ := strings.Cut(strings.TrimSpace(k), " "); !lists("casignaturealgorithms", algo) {
			return errors.New("sshd's CASignatureAlgorithms has no " + algo)
		}
	}
	return nil
}

// matchOpens is the first setting in a Match block that opens another way
// in, changes which certificates log in, or keeps the gateway's logins
// out, for those it matches; "" for none.
func (s steps) matchOpens() (string, error) {
	conf, _, err := s.readSSHDConfig()
	if err != nil {
		return "", err
	}
	var found sshdConf
	if err := s.scanSSHD(conf, &found, false, 0); err != nil {
		return "", fmt.Errorf("reading sshd's settings: %w", err)
	}
	return found.matchOpens, nil
}

// opensInMatch reports whether a setting in a Match block, by lower-case
// name, may open another way in or keep the gateway out for the logins it
// matches. sshd reads every value of a list, so a closed one is alone.
func opensInMatch(name string, args []string) bool {
	if slices.Contains(harmlessInMatch, name) {
		return false
	}
	want, ok := closedBy[name]
	if !ok {
		want, ok = harmlessValues[name]
	}
	return !ok || len(args) != 1 || !strings.EqualFold(args[0], want)
}

// ownSettings is what the agent has in a file of sshd's settings: all of
// its drop-in, and in sshd_config its block, up to the end of the file
// when the block's last line is gone.
func ownSettings(path string, content []byte) []byte {
	if path == SSHDDropIn {
		return content
	}
	start, end := blockIn(content)
	switch {
	case start < 0:
		return nil
	case end < 0:
		return content[start:]
	}
	return content[start:end]
}

// hasLine reports whether one of the lines is text.
func hasLine(content []byte, text string) bool {
	for line := range bytes.Lines(content) {
		if string(bytes.TrimSpace(line)) == text {
			return true
		}
	}
	return false
}

// closes reports whether the settings have one of hostOnly's, as they are
// now or as another release had them.
func closes(own []byte) bool {
	for line := range bytes.Lines(own) {
		if words := sshdWords(string(line)); len(words) > 0 {
			if _, ok := closedBy[strings.ToLower(words[0])]; ok {
				return true
			}
		}
	}
	return false
}

// closed reports whether the host is closed: the agent has settings of
// hostOnly in a file that sshd reads, or the sshd that runs has read them,
// also when they are gone since (closedName).
func (s steps) closed() (bool, error) {
	in, err := s.closesInFiles()
	return in || err == nil && s.closedNoted(), err
}

// closedName is a file in the state directory that is there from when the
// sshd that runs had read settings of hostOnly until it has read that the
// host is open, as far as the agent knows. Without it, a host whose settings
// a tool replaced would count as open, and be reloaded unchecked.
const closedName = "sshd-closed"

func (s steps) closedNoted() bool {
	_, err := os.Stat(filepath.Join(s.stateDir, closedName))
	return !errors.Is(err, fs.ErrNotExist)
}

// noteClosed keeps, once the gateway is the only way in, that the sshd that
// runs has read settings of hostOnly. A closing that isn't finished doesn't
// count. systemctl may return before an sshd whose sockets systemd holds has
// started over, and the agent can't see when it does. For one of those
// it is enough that an earlier plan told it to read the settings.
func (s steps) noteClosed() error {
	if s.closedNoted() || s.way() != "" || s.socketKept() && s.readBefore != s.settingsStamp() {
		return nil
	}
	return writeFile(s.stateDir, closedName, nil)
}

func (s steps) dropClosed() error {
	if err := os.Remove(filepath.Join(s.stateDir, closedName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// seeOpened drops the note of closedName when somebody opened the host: the
// settings are gone from sshd's files, and the sshd that has every socket on
// sshdPort offers another way in (live). An idle socket of systemd's isn't
// asked, which would start sshd.
func (s steps) seeOpened(ctx context.Context, live func(context.Context) error) error {
	if !s.closedNoted() {
		return nil
	}
	if in, err := s.closesInFiles(); in || err != nil {
		return err
	}
	ls, all := s.gatewaySSHD(), s.listeningSockets()
	maps.DeleteFunc(all, func(_ string, port int) bool { return port != sshdPort })
	if len(ls) == 0 {
		return nil
	}
	if held, _ := s.socketsOf(ls[0].pid, all); len(held) < len(all) {
		return nil
	}
	if _, ok := errors.AsType[*openError](live(ctx)); !ok {
		return nil
	}
	return s.dropClosed()
}

// closesInFiles reports whether the agent has settings of hostOnly in a file
// that sshd reads.
func (s steps) closesInFiles() (bool, error) {
	conf, own, err := s.readSSHDConfig()
	if err != nil {
		return false, err
	}
	if own && closes(ownSettings(SSHDConfig, conf)) {
		return true, nil
	}
	drop, err := s.sys.ReadFile(SSHDDropIn)
	if errors.Is(err, fs.ErrNotExist) || err == nil && !closes(drop) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var found sshdConf
	if err := s.scanSSHD(conf, &found, false, 0); err != nil {
		return false, fmt.Errorf("reading sshd's settings: %w", err)
	}
	return found.dropIn, nil
}

// closeEdit is the change that turns off every way in but a certificate,
// in the drop-in when sshd reads that and in a block at the top of
// sshd_config otherwise. ok is false when that is there already.
func (s steps) closeEdit() (e sshdEdit, ok bool, err error) {
	conf, own, err := s.readSSHDConfig()
	if err != nil {
		return e, false, err
	}
	var found sshdConf
	if err := s.scanSSHD(conf, &found, false, 0); err != nil {
		return e, false, fmt.Errorf("reading sshd's settings: %w", err)
	}
	// The exemption from sshd's penalties stays as it is (hostExempt), and
	// so do the names it takes (hostNames).
	settings := func(old []byte) []byte {
		return []byte(hostDirective + onlyDirectives + nameLines(old) + exemptLine(old))
	}
	if found.dropIn {
		e = sshdEdit{Path: SSHDDropIn}
		e.Old, err = s.sys.ReadFile(SSHDDropIn)
		if e.Existed = err == nil; err != nil && !errors.Is(err, fs.ErrNotExist) {
			return e, false, err
		}
		e.New = settings(e.Old)
	} else {
		if to, err := s.sys.Readlink(SSHDConfig); err == nil {
			return e, false, fmt.Errorf("%s is a symbolic link to %s, so the agent doesn't change it", SSHDConfig, to)
		}
		block := slices.Concat([]byte(sshdBlockBegin+"\n"), settings(ownSettings(SSHDConfig, conf)), []byte(sshdBlockEnd+"\n"))
		e = sshdEdit{Path: SSHDConfig, New: append(block, withoutOwn(conf)...), Existed: own}
		if own {
			e.Old = conf
		}
	}
	e.Mode = s.modeOf(e.Path, 0o644)
	return e, !e.Existed || !bytes.Equal(e.Old, e.New), nil
}

// withoutOwn is withoutBlock, also for a block whose last line is gone:
// then the settings right after its first one go, once, when they are the
// agent's as it writes them, all of hostOnly's or its trust alone, and its
// exemption from sshd's penalties. What follows, or differs, may be the
// operator's.
func withoutOwn(conf []byte) []byte {
	start, end := blockIn(conf)
	if start < 0 || end >= 0 {
		return withoutBlock(conf)
	}
	_, rest, _ := bytes.Cut(conf[start:], []byte("\n"))
	for _, own := range []string{hostDirective + onlyDirectives, hostDirective} {
		if after, ok := bytes.CutPrefix(rest, []byte(own)); ok {
			rest = after
			break
		}
	}
	for {
		line, after, ok := bytes.Cut(rest, []byte("\n"))
		if !ok || !isNameLine(string(line)) {
			break
		}
		rest = after
	}
	rest = bytes.TrimPrefix(rest, []byte(exemption("")))
	return slices.Concat(conf[:start], rest)
}

// openEdits are the changes that take hostOnly's settings out of the
// agent's, wherever they are.
func (s steps) openEdits() ([]sshdEdit, error) {
	var out []sshdEdit
	for _, path := range []string{SSHDDropIn, SSHDConfig} {
		old, err := s.sys.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !closes(ownSettings(path, old)) {
			continue
		}
		f := ownFile{path: path, old: old}
		b, err := f.withSettings(hostDirective + nameLines(ownSettings(path, old)) + exemptLine(ownSettings(path, old)))
		if err != nil {
			return nil, err
		}
		e := sshdEdit{Path: path, Existed: true, Old: old, New: b, Mode: s.modeOf(path, 0o644)}
		out = append(out, e)
	}
	return out, nil
}

// sshdAddr is where the gateway's connections reach the host's sshd
// (sshdPort).
const sshdAddr = "127.0.0.1:22"

// gatewaySSHD are the sshd listeners on sshdPort.
func (s steps) gatewaySSHD() []sshdListener {
	return slices.DeleteFunc(s.sshdListeners(s.listeningSockets()), func(l sshdListener) bool {
		return !slices.Contains(slices.Collect(maps.Values(l.sockets)), sshdPort)
	})
}

// errNoSSHD is that nothing says with which options sshd runs.
var errNoSSHD = fmt.Errorf("the agent sees no sshd of the host's own that listens on port %d", sshdPort)

// runningOptions are the -o, -p, -4 and -6 options of the sshd that listens on
// sshdPort, for sshd -T: they win over its files.
func (s steps) runningOptions() ([]string, error) {
	ls := s.gatewaySSHD()
	if len(ls) == 0 {
		return nil, errNoSSHD
	}
	var out []string
	for i, l := range ls {
		if l.conf != ownConf {
			return nil, fmt.Errorf("the sshd on port %d (pid %d) may have been started with other settings than those in %s", sshdPort, l.pid, SSHDConfig)
		}
		b, err := readProc(s.sys, fmt.Sprint(l.pid), "cmdline")
		if err != nil {
			return nil, err
		}
		opts, ok := sshdOptions(string(b), "op46")
		if !ok || !asGiven(string(b), opts) || i > 0 && !slices.Equal(opts, out) {
			return nil, fmt.Errorf("the agent can't tell which options the sshd on port %d (pid %d) was started with", sshdPort, l.pid)
		}
		out = opts
	}
	return out, nil
}

// sshdOptions are the options in an sshd's command line that keep names,
// each as "-o" and its value, or alone when it has none. In its title,
// "sshd: /usr/sbin/sshd -D [listener] ...", the words of a value aren't
// kept together, so those that follow a -o are taken for its. ok is false
// when a word can't be told.
func sshdOptions(cmdline, keep string) (opts []string, ok bool) {
	words := strings.Split(strings.TrimRight(cmdline, "\x00"), "\x00")
	title, isTitle := strings.CutPrefix(strings.TrimRight(cmdline, "\x00"), "sshd: ")
	if isTitle {
		i := strings.LastIndex(title, " [listener]")
		if i < 0 {
			return nil, false
		}
		words = strings.Fields(title[:i])
	}
	value := false // whether the last word belongs to a -o
	for i := 1; i < len(words); i++ {
		w := words[i]
		if len(w) < 2 || w[0] != '-' {
			if !isTitle || !value {
				return nil, false
			}
			opts[len(opts)-1] += " " + w
			continue
		}
		value = false
		for j, c := range w[1:] {
			if !strings.ContainsRune("CEbcfghkopu", c) {
				if strings.ContainsRune(keep, c) {
					opts = append(opts, "-"+string(c))
				}
				continue
			}
			v := w[j+2:]
			if v == "" {
				if i++; i >= len(words) {
					return nil, false
				}
				v = words[i]
			}
			if strings.ContainsRune(keep, c) {
				opts, value = append(opts, "-"+string(c), v), c == 'o'
			}
			break
		}
	}
	return opts, true
}

// asGiven makes opts, the options of sshdOptions, what sshd was given: its
// title, unlike its arguments, has a line break as \n, a tab as \t, and so
// \r, \b, \a, \v and \f, a backslash as two, and other bytes that aren't
// printable ASCII as three octal digits. It is false when one can't be told, or holds a line break,
// after which sshd -T may show another setting.
func asGiven(cmdline string, opts []string) bool {
	title := strings.HasPrefix(cmdline, "sshd: ")
	for i, o := range opts {
		if title {
			var err error
			if o, err = strconv.Unquote(`"` + strings.ReplaceAll(o, `"`, `\"`) + `"`); err != nil {
				return false
			}
		}
		if strings.Contains(o, "\n") {
			return false
		}
		opts[i] = o
	}
	return true
}

// loaded reports whether every sshd on sshdPort has read its settings as
// they are now, whoever had it do so (sshdToldNote).
func (s steps) loaded() bool {
	n, ok := s.told()
	ls := s.gatewaySSHD()
	return ok && len(ls) > 0 && !slices.ContainsFunc(ls, func(l sshdListener) bool { return !n.read(l, s.bootID()) })
}

// errUnread is that the running sshd has other settings than its files.
var errUnread = errors.New("the running sshd hasn't read its settings as they are now")

// soon tries ok until it answers nil, for at most liveWait: sshd starts
// over when it reads its settings, and systemd doesn't wait for it.
func (s steps) soon(ctx context.Context, ok func(context.Context) error) error {
	clk := s.clock
	if clk == nil {
		clk = clock.New()
	}
	for waited := time.Duration(0); ; waited += livePoll {
		err := ok(ctx)
		if err == nil || waited >= liveWait || ctx.Err() != nil {
			return err
		}
		t := clk.NewTimer(livePoll)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C():
		}
	}
}

// liveWait bounds how long a reloaded sshd has to listen again, tried
// every livePoll. Each try logs a connection in sshd's log, and newer
// versions count them against 127.0.0.1, so they are few.
const (
	liveWait = 4 * time.Second
	livePoll = time.Second
)

// wayName is a file in the state directory that is there while a change
// of the host's ways in isn't known to have worked: "closing" until the
// gateway got in to the closed host, and "opening" until sshd has read
// that it is open.
const wayName = "sshd-way"

const (
	wayClosing = "closing"
	wayOpening = "opening"
)

func (s steps) way() string {
	b, _ := os.ReadFile(filepath.Join(s.stateDir, wayName))
	return string(b)
}

func (s steps) setWay(way string) error {
	if way == "" {
		if err := os.Remove(filepath.Join(s.stateDir, wayName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return err
	}
	return writeFile(s.stateDir, wayName, []byte(way))
}

// takesGateway reports whether an sshd that listens on the address, as
// sshd -T writes it, takes the connections to sshdAddr. Its IPv6 sockets
// never have the IPv4 addresses. One with rdomain after it doesn't count:
// it takes them on lo, but not in a VRF.
func takesGateway(addr string) bool {
	a, err := netip.ParseAddrPort(addr)
	return err == nil && a.Port() == sshdPort && (a.Addr() == netip.IPv4Unspecified() || a.Addr() == netip.AddrFrom4([4]byte{127, 0, 0, 1}))
}

// socketKept reports whether systemd holds the sockets of every sshd on
// sshdPort, as with ssh.socket: such an sshd keeps them when it reads its
// settings, whose addresses don't count then.
func (s steps) socketKept() bool {
	ls := s.gatewaySSHD()
	return len(ls) > 0 && !slices.ContainsFunc(ls, func(l sshdListener) bool {
		held, _ := s.socketsOf(1, l.sockets)
		return l.pid == 1 || len(held) != len(l.sockets)
	})
}

// onlySettings checks sshd's settings as the running sshd has them once it
// read its files: gateway is what keeps the gateway's certificates out,
// and err another way in, or that they can't be read.
func (s steps) onlySettings(ctx context.Context, sshd string, caKeys []string) (gateway, err error) {
	opts, err := s.runningOptions()
	if err != nil {
		return nil, err
	}
	conf, err := s.sshdSettings(ctx, sshd, opts)
	if err != nil {
		return nil, err
	}
	if out := gatewayUnheard(conf["listenaddress"]); out != nil && !s.socketKept() {
		gateway = out
	} else if gateway = certsRefused(conf, caKeys, s.names); errors.Is(gateway, errPrincipals) {
		gateway = cmp.Or(s.othersError(conf, opts), gateway)
	} else if gateway == nil {
		in, err := s.barred(ctx, conf)
		if err != nil {
			return nil, err
		}
		if in != "" {
			gateway = errors.New("sshd has " + in)
		}
	}
	in, err := s.matchOpens()
	if err != nil {
		return gateway, err
	}
	if in != "" {
		return gateway, fmt.Errorf("a Match block of sshd's settings has %s, which wins for the logins it matches, and may leave them another way in or keep the gateway out; remove it from the block", in)
	}
	if o := open(conf); o != "" {
		if in, err := s.closesInFiles(); err == nil && !in && s.closedNoted() {
			return gateway, errLinesGone
		}
		where := "as from a setting before the agent's"
		if slices.Contains(opts, "-o") {
			where += ", or from the options it was started with"
		}
		return gateway, &openError{fmt.Sprintf("sshd still has %s, %s; remove that one", o, where)}
	}
	return gateway, nil
}

// gatewayUnheard is why an sshd with these addresses of sshdSettings may
// not take the connections to sshdAddr, nil when it does. Of two that
// overlap it gets the one it binds first, and goes on without the other.
// The two that takesGateway don't count against each other.
func gatewayUnheard(at string) error {
	if at == "" {
		return nil
	}
	// sshd binds the last one that sshd -T prints without rdomain first,
	// and before them all those with one that it prints before them.
	var before, plain []string
	for addr := range strings.SplitSeq(at, addrSep) {
		switch {
		case !strings.Contains(addr, " "):
			plain = append(plain, addr)
		case len(plain) == 0:
			before = append(before, addr)
		}
	}
	slices.Reverse(plain)
	order := append(before, plain...)
	list := strings.ReplaceAll(at, addrSep, ", ")
	var first error
	for i, addr := range order {
		if !takesGateway(addr) {
			continue
		}
		j := slices.IndexFunc(order[:i], func(o string) bool { return !takesGateway(o) && mayOverlap(o, addr) })
		if j < 0 {
			return nil
		}
		if first == nil {
			first = &unsureError{fmt.Sprintf("sshd's settings have it listen on %s, and it may open %s first and then not get %s for the gateway's connections, which come in on %s; put ListenAddress %s before every other ListenAddress", list, order[j], addr, sshdAddr, sshdAddr)}
		}
	}
	switch {
	case first != nil:
		return first
	case strings.Contains(at, " rdomain"):
		return &unsureError{fmt.Sprintf("sshd's settings have it listen on %s, and none of these is %s or 0.0.0.0:22 without rdomain; the agent can't tell whether the gateway's connections, which come in on %s, reach an address with rdomain", list, sshdAddr, sshdAddr)}
	}
	return fmt.Errorf("sshd's settings have it listen on %s, which leaves out %s, where the gateway's connections come in", list, sshdAddr)
}

// mayOverlap reports whether sshd may not get addr, one that takesGateway,
// once it has other, which may have rdomain after it. An other that isn't
// the machine's, or is in a VRF, leaves addr free, but the machine may get
// the address later, and sshd -T doesn't tell a VRF from another device.
func mayOverlap(other, addr string) bool {
	other, _, _ = strings.Cut(other, " ")
	o, err := netip.ParseAddrPort(other)
	a := netip.MustParseAddrPort(addr)
	return err == nil && o.Port() == a.Port() && o.Addr().Is4() &&
		(o.Addr() == a.Addr() || o.Addr().IsUnspecified() || a.Addr().IsUnspecified())
}

// unsureError is that the agent can't tell whether sshd's settings have it
// listen for the gateway.
type unsureError struct{ why string }

func (e *unsureError) Error() string { return e.why }

// noLogin is what err, which keeps the gateway out or may do so, means.
func noLogin(err error) string {
	if _, ok := errors.AsType[*unsureError](err); ok {
		return "the agent can't tell whether the gateway can log in"
	}
	return "the gateway can't log in"
}

// openError is that sshd lets in someone without a certificate.
type openError struct{ why string }

func (e *openError) Error() string { return e.why }

// errLinesGone is that a closed host's settings of hostOnly aren't in sshd's
// files any more.
var errLinesGone = &openError{"the agent's lines that close the host are gone from sshd's files, and go back once gateway_only applies and the gateway can log in"}

// hostOnly turns off every way in to the host but a certificate of the
// SSH CA, once ready says the gateway can still use one, and live says it
// of the sshd that runs after that. It says what it did, "" for nothing.
// When sshd doesn't take the settings, or live fails, those before are
// put back. A host that is closed already and lost the settings only gets
// them back: onlyInForce has sshd read them, and an admin recovers it when
// that fails.
func (s steps) hostOnly(ctx context.Context, caKeys []string, ready, live func(context.Context) error) (string, error) {
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return "", fmt.Errorf("finding sshd to check its settings: %w", err)
	}
	in, err := s.closesInFiles()
	was := in || s.closedNoted()
	if err == nil && was && !in && s.way() == wayOpening {
		// The opening comes first (finishOpening).
		return "", nil
	}
	if err != nil || was {
		// Closed already: what is wrong is told (onlyInForce), and only
		// settings that were changed, or that sshd no longer reads, are
		// put in place again.
		if err != nil {
			return "", err
		}
		if _, change, err := s.closeEdit(); err != nil || !change {
			return "", err
		}
	}
	// What must hold before: anything but the ways in to be closed.
	gateway, err := s.onlySettings(ctx, sshd, caKeys)
	if err == nil {
		err = gateway
	}
	if _, ok := errors.AsType[*openError](err); ok {
		err = gateway
	}
	if err != nil {
		return "", err
	}
	e, _, err := s.closeEdit()
	if err != nil {
		return "", err
	}
	// sshd checks them on a copy first.
	orig, _, err := s.readSSHDConfig()
	if err != nil {
		return "", err
	}
	if err := s.checkCandidate(ctx, sshd, append([]byte(hostDirective+onlyDirectives), orig...), s.modeOf(SSHDConfig, 0o644), s.runSSHD); err != nil {
		return "", err
	}
	if err := ready(ctx); err != nil {
		return "", err
	}
	if was && !in {
		if _, err := s.editSSHD(ctx, sshd, e, nil, nil); err != nil {
			return "", err
		}
		return "the lines that close the host were gone and are back (" + e.Path + ")", nil
	}
	if !was {
		if err := s.setWay(wayClosing); err != nil {
			return "", err
		}
	}
	did, err := s.editSSHD(ctx, sshd, e, func(ctx context.Context) error {
		gateway, err := s.onlySettings(ctx, sshd, caKeys)
		if err == nil {
			err = gateway
		}
		return err
	}, func(ctx context.Context) error {
		return s.soon(ctx, func(ctx context.Context) error { return s.readAnd(ctx, live) })
	})
	if err != nil {
		if errors.Is(err, errUnseen) {
			// Whoever reloads sshd has it read them; live is asked then.
			return "", err
		}
		if was && s.way() == wayClosing {
			// The closing of an earlier plan still isn't finished.
			return "", err
		}
		return "", errors.Join(err, s.setWay(""))
	}
	return "only certificates of the SSH CA log in (" + e.Path + "); " + did, s.setWay("")
}

// readAnd checks that the running sshd has read its settings, and live.
func (s steps) readAnd(ctx context.Context, live func(context.Context) error) error {
	if !s.loaded() {
		return errUnread
	}
	return live(ctx)
}

// errOwnClosed is that settings which aren't the agent's close the host.
var errOwnClosed = errors.New("the agent's settings are gone, but sshd still lets in nobody without a certificate, by settings that aren't the agent's; an earlier version of them may have been moved or edited")

// hostOpen takes the settings of hostOnly out again and leaves the host's
// ways in to its operator. It needs nothing of the trust in the SSH CA,
// so it also gets an operator back in when that is broken. It is done once
// sshd has read them, and until then an error.
func (s steps) hostOpen(ctx context.Context) (string, error) {
	s.unchecked = true
	es, err := s.openEdits()
	if err != nil {
		return "", err
	}
	if len(es) == 0 && s.way() != wayOpening && !s.closedNoted() {
		return "", s.setWay("")
	}
	if err := s.finishEdit(ctx); err != nil {
		return "", fmt.Errorf("finishing an interrupted change of sshd's settings: %w", err)
	}
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return "", fmt.Errorf("finding sshd to check its settings: %w", err)
	}
	if err := s.setWay(wayOpening); err != nil {
		return "", err
	}
	// The interrupted change may have been this one.
	if es, err = s.openEdits(); err != nil {
		return "", err
	}
	var did, where []string
	for _, e := range es {
		d, err := s.editSSHD(ctx, sshd, e, func(context.Context) error { return nil }, nil)
		if err != nil {
			return "", err
		}
		did, where = append(did, d), append(where, e.Path)
	}
	read := func(ctx context.Context) error {
		err := s.readAnd(ctx, func(context.Context) error { return nil })
		if err != nil && s.waitsForLogin(ctx) {
			// The sshd of the next login reads them.
			return nil
		}
		return err
	}
	if len(es) == 0 && errors.Is(read(ctx), errUnread) {
		var d string
		d, err = s.reloadHost(ctx)
		did = append(did, d)
	}
	if err == nil {
		err = s.soon(ctx, read)
	}
	if err != nil {
		return "", fmt.Errorf("the host's settings are its operator's again, but sshd may still take certificates only: %w", err)
	}
	if err := s.dropClosed(); err != nil {
		return "", err
	}
	// Without the options of the running sshd, what its files say counts.
	opts, _ := s.runningOptions()
	conf, err := s.sshdSettings(ctx, sshd, opts)
	if err != nil && !errors.Is(err, errManySettings) {
		return "", err
	}
	if err == nil && open(conf) == "" {
		return "", errOwnClosed
	}
	if err := s.setWay(""); err != nil {
		return "", err
	}
	out := "the host's own ways in are its operator's again"
	if len(where) > 0 {
		out += " (" + strings.Join(where, ", ") + ")"
	}
	return strings.Join(append([]string{out}, did...), "; "), nil
}

// ways is how users log in to a host, for reportEnforcement.
type ways struct {
	// only says that the gateway is the only way in, and closed that the
	// agent has the settings for that in place.
	only, closed bool
}

// onlyInForce is how users log in, and what in the settings or the sshd
// that runs undoes hostOnly's settings, or keeps the gateway out. When
// those settings are in place and sshd hasn't read its files as they are,
// it has it do so.
func (s steps) onlyInForce(ctx context.Context, caKeys []string, live func(context.Context) error) (ways, error) {
	closed, err := s.closed()
	if err != nil {
		// Better too often than never: it says what nobody could check.
		return ways{closed: true}, err
	}
	if !closed {
		return ways{}, nil
	}
	w := ways{closed: true}
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return w, fmt.Errorf("finding sshd to check its settings: %w", err)
	}
	stamp, loaded := s.settingsStamp(), s.loaded()
	gateway, err := s.onlySettings(ctx, sshd, caKeys)
	if !loaded && (err == nil || !s.waitsForLogin(ctx)) {
		err = refusal(gateway, err)
	}
	if err != nil {
		return w, err
	}
	switch {
	case loaded:
		if err = live(ctx); unanswered(err) {
			err = s.soon(ctx, live)
		}
	default:
		s.checked = true
		if _, err := s.reloadChecked(ctx, stamp); err != nil {
			return w, err
		}
		err = s.soon(ctx, func(ctx context.Context) error { return s.readAnd(ctx, live) })
	}
	if err == nil {
		err = gateway
	} else if _, ok := errors.AsType[*keyError](err); !ok {
		return w, err
	}
	w.only = true
	if err != nil {
		return w, fmt.Errorf("%s: %w", noLogin(err), err)
	}
	return w, nil
}

// keyError is that the host's sshd doesn't present a pinned host key.
type keyError struct{ err error }

func (e *keyError) Error() string { return e.err.Error() }

// unanswered reports whether err is that sshd said nothing of itself, as
// while it is busy.
func unanswered(err error) bool {
	_, key := errors.AsType[*keyError](err)
	_, way := errors.AsType[*openError](err)
	return err != nil && !key && !way
}

// errWaysSeen ends the handshake of probeSSHD once sshd has said how
// users may log in.
var errWaysSeen = errors.New("the ways in were seen")

// probeSSHD checks that the sshd on the other end of nc presents one of
// keys, in authorized_keys form (keyError), and, with only, that it offers
// no way to log in but a key or certificate (openError). It asks for no
// login, so none fails.
func probeSSHD(nc net.Conn, keys []string, only bool) error {
	var algos []string
	pinned := map[string]bool{}
	for _, k := range keys {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k))
		if err != nil {
			return &keyError{fmt.Errorf("a pinned host key isn't valid: %w", err)}
		}
		pinned[string(pub.Marshal())] = true
		if pub.Type() == ssh.KeyAlgoRSA {
			algos = append(algos, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		} else {
			algos = append(algos, pub.Type())
		}
	}
	if len(keys) == 0 {
		return &keyError{errors.New("no host key is pinned in Tidepool")}
	}
	seen := false
	var methods []string
	conn, _, _, err := ssh.NewClientConn(nc, "", &ssh.ClientConfig{User: "tidepool-check", HostKeyAlgorithms: algos,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if !pinned[string(key.Marshal())] {
				return fmt.Errorf("sshd presents the host key %s, which isn't the one Tidepool pinned", ssh.FingerprintSHA256(key))
			}
			if seen = true; !only {
				return errWaysSeen
			}
			return nil
		},
		AuthCallback: func(c *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			methods = c.AllowedMethods
			return nil, errWaysSeen
		}})
	if err == nil {
		_ = conn.Close()
		return &openError{"sshd lets anyone in"}
	}
	if !seen {
		err = fmt.Errorf("checking the host key sshd presents: %w", err)
		if _, ok := errors.AsType[*ssh.AlgorithmNegotiationError](err); ok || strings.Contains(err.Error(), "isn't the one Tidepool pinned") {
			return &keyError{err}
		}
		return fmt.Errorf("%w; since OpenSSH 9.8 sshd turns connections from 127.0.0.1 away for a while after failed logins from there", err)
	}
	if !errors.Is(err, errWaysSeen) {
		return fmt.Errorf("asking sshd how users may log in: %w", err)
	}
	if i := slices.IndexFunc(methods, func(m string) bool { return m != "publickey" }); i >= 0 {
		return &openError{fmt.Sprintf("the running sshd still offers %s to log in with", methods[i])}
	}
	return nil
}

// probeHost connects to the host's sshd and has probeSSHD check it.
func (a *Agent) probeHost(ctx context.Context, keys []string, only bool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	nc, err := a.dialSSHD(ctx, "tcp", sshdAddr)
	if err != nil {
		return fmt.Errorf("sshd doesn't answer: %w", err)
	}
	defer func() { _ = nc.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() })
	defer stop()
	return probeSSHD(nc, keys, only)
}

// enforce applies what the plan says of the host's other ways in, given
// whether its sshd follows the SSH CA for every login (trusted), and
// reports what is in force. gateway_only is applied only with trust and
// a pinned key that sshd presents, and only when the control server still
// says so right before; without them everything stays as it is, also what
// was applied before, so nothing reopens because a key or the trust was
// lost. Only a host the gateway never got in to since it was closed is
// opened again.
func (a *Agent) enforce(ctx context.Context, s steps, id Identity, p gen.AgentHostPlan, trusted bool) {
	var did string
	var err error
	s.logins = hostLogins{mode: string(p.LoginMode), own: p.OwnLogins}
	live := func(ctx context.Context) error { return a.probeHost(ctx, p.HostKeys, true) }
	if p.Enforcement == gen.AgentHostPlanEnforcementGatewayOnly && trusted {
		// Without the trust it is reported as the trust's problem.
		did, err = s.hostOnly(ctx, p.SshCaKeys, func(ctx context.Context) error {
			if err := a.probeHost(ctx, p.HostKeys, false); err != nil {
				return err
			}
			var now gen.AgentHostPlan
			if err := a.do(ctx, http.MethodGet, "/agent/bootstrap", &id.Cert, nil, &now, maxPlan); err != nil {
				return fmt.Errorf("asking whether gateway_only still applies: %w", err)
			}
			if now.Enforcement != p.Enforcement || now.LoginMode != p.LoginMode || !slices.Equal(now.OwnLogins, p.OwnLogins) || !slices.Equal(now.HostKeys, p.HostKeys) || !slices.Equal(now.SshCaKeys, p.SshCaKeys) {
				return errors.New("the host's settings in Tidepool changed meanwhile; trying again with the next plan")
			}
			return nil
		}, live)
	}
	if p.Enforcement == gen.AgentHostPlanEnforcementDirectAllowed {
		did, err = s.hostOpen(ctx)
	} else if s.way() == wayOpening && ctx.Err() == nil {
		only := p.Enforcement == gen.AgentHostPlanEnforcementGatewayOnly && trusted
		opened, oerr := s.finishOpening(ctx, p.SshCaKeys, only, live)
		did, err = cmp.Or(opened, did), errors.Join(err, oerr)
	}
	var w ways
	if err == nil || p.Enforcement != gen.AgentHostPlanEnforcementDirectAllowed {
		var serr error
		w, serr = s.onlyInForce(ctx, p.SshCaKeys, live)
		if s.way() == wayClosing && ctx.Err() == nil {
			serr = errors.Join(serr, s.firstLook(ctx, &w, serr))
		}
		switch {
		case err == nil, saidBy(serr, err):
			err = serr
		case refused(serr):
			if r, ok := errors.AsType[*refusedError](serr); ok && errors.Is(r.why, errLinesGone) {
				r.why = fmt.Errorf("%w, which fails now: %w", errLinesGone, err)
				err = r
				break
			}
			// What to do comes first, since the control server keeps only so much.
			err = fmt.Errorf("%w; %w", serr, err)
		}
	} else {
		was, cerr := s.closed()
		w.closed = was || cerr != nil
	}
	if s.way() == wayOpening {
		// sshd may not have read yet that the host is open.
		w.closed = true
	} else if w.only {
		err = errors.Join(err, s.noteClosed())
	}
	if ctx.Err() != nil {
		return
	}
	a.reportEnforcement(w, err)
	if err != nil {
		msg, output := details(err)
		a.log.Error("agent: enforcing how users log in to this host failed; trying again with the next plan",
			slog.String("error", msg), slog.String("output", output))
	}
	if did != "" {
		a.log.Info("agent: " + did)
	}
}

// finishOpening ends an opening that an earlier plan began and that sshd
// may not have read, since the agent didn't close the host in this one.
// With only, a host whose settings are still in place and that the gateway
// gets in to stays closed, as its plan says.
func (s steps) finishOpening(ctx context.Context, caKeys []string, only bool, live func(context.Context) error) (string, error) {
	if only {
		if w, err := s.onlyInForce(ctx, caKeys, live); err == nil && w.only {
			return "", s.setWay("")
		}
	}
	did, err := s.hostOpen(ctx)
	if err != nil {
		return "", fmt.Errorf("opening the host again failed: %w", err)
	}
	return did, nil
}

// firstLook ends a closing whose settings sshd read only later, as once
// the host's admin had reloaded it: with err, what onlyInForce says is
// wrong, the host is opened again unless sshd still hasn't read them.
func (s steps) firstLook(ctx context.Context, w *ways, err error) error {
	switch {
	case !w.closed || err == nil:
		return s.setWay("")
	case !s.loaded():
		return nil
	}
	if _, oerr := s.hostOpen(ctx); oerr != nil {
		return fmt.Errorf("opening the host again failed: %w", oerr)
	}
	*w = ways{}
	return nil
}

// reportEnforcement tells the control server how users log in, and what is
// wrong, as reportTrust does.
func (a *Agent) reportEnforcement(w ways, err error) {
	msg, output := "", ""
	if err != nil {
		msg, output = details(err)
	}
	b := fit(tunnel.MaxHostEnforcementBody, msg, output, func(text string) any {
		return gen.AgentHostEnforcementMessage{GatewayOnly: w.only, Closed: w.closed, Error: text}
	})
	if string(b) != a.enforceSaid && a.out.sendRaw(tunnel.MessageHostEnforcement, b) {
		a.enforceSaid = string(b)
	}
}
