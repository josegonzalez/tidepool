package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"
)

// A registered host's sshd and the SSH CA (PRD §7.35.1). The host is the
// operator's, so the agent sets the trust in its sshd only when no other
// CA's users would lose their logins by it, checks that sshd then uses it,
// and otherwise leaves things as they were, also when it is killed
// halfway.

// hostDirective is a registered host's trust in the SSH CA, for
// certificates whose principal is the login. Besides it the agent sets the
// gateway's exemption from sshd's penalties (hostExempt) and what the
// profile's enforcement asks for (onlyDirectives); the rest is the
// operator's.
const hostDirective = "TrustedUserCAKeys " + SSHCAFile + "\n"

// sshdEditName keeps, in the state directory, the change of sshd's
// settings the agent is making, from before the first file changes until
// sshd has reloaded or the old file is back.
const sshdEditName = "sshd-edit.json"

// sshdUnseenName is a file in the state directory that is there while the
// settings trust the SSH CA, but the agent saw no sshd that it could tell
// to read them.
const sshdUnseenName = "sshd-unseen"

// errUnseen is that sshd's settings trust the SSH CA, but an sshd that
// runs may not have read them. A reload by hand doesn't always end that, as
// the agent can't see it, so it says how it recognizes sshd (findSSHD).
var errUnseen = errors.New("sshd's settings trust the SSH CA, but the agent didn't see an sshd running that it could be sure of and have read them; " +
	byHandFirst + "start sshd if it has stopped, or else reload it by hand. The agent may go on saying this until it recognizes sshd: as ssh.service or sshd.service, as the only sshd on the ports its settings name or, if none is on them, by its usual pid file, " +
	"without another file after -f, with a PATH in its environment and in the host's own mount namespace")

// byHandFirst comes before what asks an admin to have sshd read its
// settings, since nothing else may check them then.
const byHandFirst = "check that sshd -t takes its settings and that they still let you and the gateway in, then "

// movedError is errUnseen for an sshd that may have read other settings than
// the agent checked, as someone changed them meanwhile.
type movedError struct{}

func (movedError) Error() string {
	return "sshd's settings changed while the agent had sshd read them, so it may have read others; trying again with the next plan"
}

func (movedError) Is(target error) bool { return target == errUnseen }

// sshdEdit is a change of one file: what it held, if it existed, and
// what the agent puts there.
type sshdEdit struct {
	Path    string      `json:"path"`
	Existed bool        `json:"existed"`
	Old     []byte      `json:"old"`
	Mode    fs.FileMode `json:"mode"`
	New     []byte      `json:"new"`
}

// hostTrust has a registered host's sshd trust the SSH CA: it writes the
// CA's keys, and TrustedUserCAKeys in a drop-in, or at the top of
// sshd_config when that includes none, and has sshd reload.
//
// The keys' file comes first: once it is there it follows the CA's keys
// whatever else fails, and never goes back to older ones,
// so a retired key stops counting. Then sshd says which CA file it uses
// (sshd -T). Another file than the agent's, there or in a Match block,
// is an error: the setting would replace the one and lock its users out,
// and not reach the users of the other. sshd checks the new settings on a candidate before they are put
// in place and the files themselves after, and must then use the
// agent's file; when it doesn't, or can't be told to reload, the old
// file is put back. When it sees no sshd to reload, the setting stays and
// that is an error (errUnseen), until a later plan finds one and has it
// reload. On a closed host that is left to onlyInForce, and a reload that
// keepsClosed refuses is no error here, since onlyInForce says it. A file
// that someone changes meanwhile is left alone (errEdited), and the next
// plan starts over. It says what it did, or "" when nothing changed.
func (s steps) hostTrust(ctx context.Context, caKeys []string) (string, error) {
	data, err := caKeysFile(caKeys)
	if err != nil {
		return "", err
	}
	changed := false
	// The file is written whenever it is there: the setting may be in a
	// file someone edited, which only sshd could tell.
	if _, serr := s.sys.ReadFile(SSHCAFile); !errors.Is(serr, fs.ErrNotExist) || s.trustSet() {
		if changed, err = s.writeIfChanged(SSHCAFile, data, 0o644); err != nil {
			return "", fmt.Errorf("writing the SSH CA's keys: %w", err)
		}
	}
	if err := s.finishEdit(ctx); err != nil {
		return "", fmt.Errorf("finishing an interrupted change of sshd's settings: %w", err)
	}
	// What the files hold now, before the checks, is what the change is
	// made from.
	orig, own, err := s.readSSHDConfig()
	if err != nil {
		return "", err
	}
	conf := sshdEdit{Path: SSHDConfig, Existed: own}
	if own {
		conf.Old = orig
	}
	drop := sshdEdit{Path: SSHDDropIn}
	drop.Old, err = s.sys.ReadFile(SSHDDropIn)
	if drop.Existed = err == nil; err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if orig == nil {
		return "", errors.New("the host has no sshd")
	}
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return "", fmt.Errorf("finding sshd to check its settings: %w", err)
	}
	// Nothing reads the file until the setting is there, and an operator
	// who has a CA of their own can copy the keys from it.
	if _, err := s.writeIfChanged(SSHCAFile, data, 0o644); err != nil {
		return "", fmt.Errorf("writing the SSH CA's keys: %w", err)
	}
	stamp := s.settingsStamp()
	used, err := s.sshdTrusts(ctx, sshd)
	if err != nil {
		return "", err
	}
	if used == SSHCAFile {
		// One that has read them loses nothing by it, and may get back an
		// address that it lost.
		s.checked = s.unseen() && s.loaded()
		if s.checked || s.unseen() && !s.leftToEnforce() {
			did, err := s.reloadChecked(ctx, stamp)
			if err != nil {
				return "", err
			}
			return "sshd trusts the SSH CA; " + did, nil
		}
		if changed {
			// sshd reads the keys at each login.
			return "the SSH CA's keys sshd trusts changed", nil
		}
		return "", nil
	}
	var found sshdConf
	if err := s.scanSSHD(orig, &found, false, 0); err != nil {
		return "", fmt.Errorf("reading sshd's settings: %w", err)
	}
	switch {
	case used != "":
		return "", otherCAError(fmt.Sprintf("sshd already trusts the CA keys in %s, which Tidepool's setting would replace; add the keys in %s to that file, or remove that setting", used, SSHCAFile))
	case found.matchCA != "":
		return "", otherCAError(fmt.Sprintf("a Match block has sshd trust the CA keys in %s, which Tidepool's setting wouldn't change for the logins it matches; add the keys in %s to that file and set TrustedUserCAKeys %s above the first Match block, or remove the block's setting",
			found.matchCA, SSHCAFile, SSHCAFile))
	case found.dropIn:
		conf = drop
	}
	did, err := s.setTrust(ctx, sshd, orig, conf)
	if refused(err) {
		// The setting is in place, and onlyInForce says what is wrong.
		return "", nil
	}
	return did, err
}

// otherCAError is that sshd trusts CA keys of its operator's.
type otherCAError string

func (e otherCAError) Error() string { return string(e) }

// matchCA is another file of CA keys than Tidepool's that a Match block
// of sshd's settings names, "" for none: the agent doesn't keep its keys,
// so a retired one can still count for the logins the block matches.
func (s steps) matchCA() (string, error) {
	conf, _, err := s.readSSHDConfig()
	if err != nil {
		return "", err
	}
	var found sshdConf
	if err := s.scanSSHD(conf, &found, false, 0); err != nil {
		return "", fmt.Errorf("reading sshd's settings: %w", err)
	}
	return found.matchCA, nil
}

// trustSet reports whether the agent's setting is in place, in the
// drop-in or sshd_config.
func (s steps) trustSet() bool {
	for _, path := range []string{SSHDDropIn, SSHDConfig} {
		b, err := s.sys.ReadFile(path)
		if err == nil && hasLine(ownSettings(path, b), strings.TrimSpace(hostDirective)) {
			return true
		}
	}
	return false
}

// errEdited is that a file of sshd's settings isn't what the agent read
// or wrote: someone changed it since, and their version stays.
var errEdited = errors.New("changed while the agent was changing sshd's settings, so it was left as it is; starting over at the next plan")

// setTrust puts the setting in place, given sshd_config's content, orig,
// and the file to change as it was read then, e: the drop-in when
// sshd_config includes it, and sshd_config, at its top, otherwise.
func (s steps) setTrust(ctx context.Context, sshd string, orig []byte, e sshdEdit) (string, error) {
	directives := hostDirective
	if closes(ownSettings(e.Path, e.Old)) {
		// The other ways in stay closed (hostOnly).
		directives += onlyDirectives
	}
	directives += nameLines(ownSettings(e.Path, e.Old))
	if s.ownExemptions(withoutOwn(orig)) == "" {
		// With the trust, so sshd reads both at once.
		if knows, _, _ := s.knowsPenalties(ctx); knows {
			directives += exemption("")
		}
	}
	block := []byte(sshdBlockBegin + "\n" + directives + sshdBlockEnd + "\n")
	checked := append(bytes.Clone(block), withoutBlock(orig)...)
	mode := s.modeOf(SSHDConfig, 0o644)
	e.New, e.Mode = []byte(directives), s.modeOf(e.Path, 0o644)
	if e.Path == SSHDConfig {
		if to, err := s.sys.Readlink(SSHDConfig); err == nil {
			return "", fmt.Errorf("%s is a symbolic link to %s and doesn't include %s/*.conf, so the agent doesn't change it; add that Include at its top, or the line %q",
				SSHDConfig, to, filepath.Dir(SSHDDropIn), strings.TrimSpace(hostDirective))
		}
		e.New = checked
	}
	unused := fmt.Errorf("sshd doesn't use the setting in %s, as when a TrustedUserCAKeys before it says none; remove that one", e.Path)
	if e.Existed && bytes.Equal(e.Old, e.New) {
		return "", unused
	}
	if err := s.checkCandidate(ctx, sshd, checked, mode, s.runSSHD); err != nil {
		return "", err
	}
	if e.Path == SSHDDropIn {
		if err := s.sys.MkdirAll(filepath.Dir(SSHDDropIn), 0o755); err != nil {
			return "", err
		}
	}
	did, err := s.editSSHD(ctx, sshd, e, func(ctx context.Context) error {
		used, err := s.sshdTrusts(ctx, sshd)
		if err == nil && used != SSHCAFile {
			err = unused
		}
		return err
	}, nil)
	if err != nil {
		return "", err
	}
	return "sshd trusts the SSH CA (" + e.Path + "); " + did, nil
}

// editSSHD makes the change e of sshd's settings and has sshd reload, once
// sshd takes them and after says they do what they are for; otherwise it
// puts the old file back. live, when it isn't nil, says the same of the
// sshd that has read them, and it reads the old ones again when they
// don't. It says what it did to sshd. Without after sshd isn't told.
func (s steps) editSSHD(ctx context.Context, sshd string, e sshdEdit, after, live func(context.Context) error) (string, error) {
	if err := s.beginEdit(e); err != nil {
		return "", fmt.Errorf("noting the change of sshd's settings: %w", err)
	}
	if err := s.dropTold(); err != nil {
		return "", errors.Join(err, s.endEdit())
	}
	err := s.sys.WriteFileIf(e.Path, e.New, e.Mode, func() error {
		old, err := s.sys.ReadFile(e.Path)
		if errors.Is(err, fs.ErrNotExist) && !e.Existed {
			return nil
		}
		if err == nil && (!e.Existed || !bytes.Equal(old, e.Old)) || errors.Is(err, fs.ErrNotExist) {
			err = fmt.Errorf("%s %w", e.Path, errEdited)
		}
		return err
	})
	if err != nil {
		// Nothing changed.
		return "", errors.Join(err, s.endEdit())
	}
	// fail puts back the old file. The note of the change stays when
	// that fails, so the next plan puts it back, or, for a file changed
	// since, has sshd reload it.
	fail := func(err error) (string, error) {
		uerr := s.undoEdit(e)
		if uerr == nil {
			uerr = s.endEdit()
		}
		if uerr != nil {
			return "", fmt.Errorf("%w; putting the old settings back failed, so it is tried again: %w", err, uerr)
		}
		return "", err
	}
	stamp := s.settingsStamp()
	out := newTail(maxStepOutput)
	if err := s.runSSHD(ctx, out, sshd, "-t"); err != nil {
		return fail(&outputError{err: fmt.Errorf("sshd refuses the new configuration, so the old one was put back: %w", err), output: out.String()})
	}
	if after == nil {
		return "", s.endEdit()
	}
	if err := after(ctx); err != nil {
		return fail(err)
	}
	did, err := s.reloadChecked(ctx, stamp)
	if err != nil && ctx.Err() != nil {
		// sshd may have read them, so the note stays, for the next plan to
		// have it read the old ones.
		return "", errors.Join(err, s.undoEdit(e))
	}
	if err != nil && !errors.Is(err, errUnseen) {
		return fail(err)
	}
	if err == nil && live != nil {
		if lerr := live(ctx); lerr != nil {
			lerr = fmt.Errorf("once sshd had read the new settings: %w; the old ones were put back", lerr)
			if uerr := s.undoEdit(e); uerr != nil {
				return "", fmt.Errorf("%w, which failed, so it is tried again: %w", lerr, uerr)
			}
			if _, rerr := s.reloadHost(ctx); rerr != nil {
				return "", fmt.Errorf("%w, but sshd didn't read them, so it is tried again: %w", lerr, rerr)
			}
			return "", errors.Join(lerr, s.endEdit())
		}
	}
	if eerr := s.endEdit(); eerr != nil || err != nil {
		return "", cmp.Or(eerr, err)
	}
	return did, nil
}

// reloadHost has a registered host's sshd read its settings and says what
// it did. When it sees no sshd to tell, or one whose port a user could
// take meanwhile (openPortError) or took (lostAddrsError), or one that may have read other settings (movedError), that is errUnseen, and it stays
// noted (unseen) until an sshd was told. So does a refusedError, when a
// closed host's sshd may not read them (keepsClosed).
func (s steps) reloadHost(ctx context.Context) (string, error) {
	return s.reloadChecked(ctx, s.settingsStamp())
}

// reloadChecked is reloadHost for settings that were checked when their
// stamp was this one. An sshd that starts by itself while someone changes
// them may have read others, so then it is a movedError. On a closed host
// it comes after keepsClosed, which every reload of a host's sshd goes
// through.
func (s steps) reloadChecked(ctx context.Context, stamp string) (string, error) {
	did, state := "", sshdUntold
	closed, err := s.keepsClosed(ctx, stamp)
	if err == nil {
		if closed {
			s.approved = stamp
		}
		did, state, err = s.reloadSSHD(ctx)
	}
	if err == nil && state == sshdTold && s.settingsStamp() != stamp {
		err = movedError{}
	}
	if err != nil && !errors.Is(err, errUnseen) {
		return "", err
	}
	if err == nil && state == sshdTold {
		if err := os.Remove(filepath.Join(s.stateDir, sshdUnseenName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		return did, nil
	}
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return "", err
	}
	if err := writeFile(s.stateDir, sshdUnseenName, nil); err != nil {
		return "", err
	}
	switch {
	case err != nil:
		return "", err
	case did == openPort:
		return "", openPortError{}
	}
	return "", errUnseen
}

// unseen reports whether reloadHost saw no sshd the last time.
func (s steps) unseen() bool {
	_, err := os.Stat(filepath.Join(s.stateDir, sshdUnseenName))
	return !errors.Is(err, fs.ErrNotExist)
}

// beginEdit notes e in the state directory before it is made.
func (s steps) beginEdit(e sshdEdit) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return err
	}
	return writeFile(s.stateDir, sshdEditName, b)
}

// endEdit removes the note of a change that is complete or undone.
func (s steps) endEdit() error {
	if err := os.Remove(filepath.Join(s.stateDir, sshdEditName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// undoEdit puts back what e's file held, unless someone changed the file
// since (errEdited), whose version then stays.
func (s steps) undoEdit(e sshdEdit) error {
	if err := s.dropTold(); err != nil {
		return err
	}
	ours := func() error {
		if !s.holds(e.Path, e.New) {
			return fmt.Errorf("%s %w", e.Path, errEdited)
		}
		return nil
	}
	if err := ours(); err != nil {
		return err
	}
	if !e.Existed {
		return s.sys.Remove(e.Path)
	}
	return s.sys.WriteFileIf(e.Path, e.Old, e.Mode, ours)
}

// finishEdit undoes a change that an agent killed halfway, or that
// couldn't put the old file back, left behind, and has sshd reload, since
// it may have read the new file. hostTrust then starts over.
func (s steps) finishEdit(ctx context.Context) error {
	b, err := os.ReadFile(filepath.Join(s.stateDir, sshdEditName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var e sshdEdit
	if err := json.Unmarshal(b, &e); err != nil || (e.Path != SSHDDropIn && e.Path != SSHDConfig) {
		return fmt.Errorf("%s isn't a change the agent noted; check %s and %s, then remove it", filepath.Join(s.stateDir, sshdEditName), SSHDConfig, SSHDDropIn)
	}
	if err := s.undoEdit(e); err != nil && !errors.Is(err, errEdited) {
		return err
	}
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return err
	}
	out := newTail(maxStepOutput)
	if err := s.runSSHD(ctx, out, sshd, "-t"); err != nil {
		return &outputError{err: fmt.Errorf("sshd refuses its configuration, so it wasn't reloaded: %w", err), output: out.String()}
	}
	if _, err := s.reloadHost(ctx); err != nil && !errors.Is(err, errUnseen) {
		return err
	}
	return s.endEdit()
}

// holds reports whether the file at path holds data.
func (s steps) holds(path string, data []byte) bool {
	old, err := s.sys.ReadFile(path)
	return err == nil && bytes.Equal(old, data)
}

// checkKeyName is the host key, in the state directory, that sshd checks
// its settings with on a host without one of its own.
const checkKeyName = "sshd-check-key"

// runSSHD runs sshd to check or show its settings, which it refuses
// without a host key. A host whose keys aren't in /etc/ssh may name them
// in its settings or not have made them yet, and the agent makes none on
// it, so sshd gets a key for this run only. That says nothing of whether
// sshd could start, which reloadSSHD checks.
func (s steps) runSSHD(ctx context.Context, out io.Writer, sshd string, args ...string) error {
	if err := s.privsepDir(); err != nil {
		return err
	}
	if has, err := s.hasHostKeys(); err != nil {
		return err
	} else if !has {
		path := filepath.Join(s.stateDir, checkKeyName)
		if err := s.writeCheckKey(); err != nil {
			return fmt.Errorf("making a key to check sshd's settings with: %w", err)
		}
		defer func() { _ = os.Remove(path) }()
		args = append(args, "-h", path)
	}
	return s.sys.Run(ctx, out, sshd, args...)
}

func (s steps) writeCheckKey() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	blk, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return err
	}
	return writeFile(s.stateDir, checkKeyName, pem.EncodeToMemory(blk))
}

// testConnection describes a connection for sshd -T, which some Match
// criteria, such as LocalPort, need.
const testConnection = "user=root,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22"

// printed is what sshd prints with the options: its settings, for -T, and
// apart from them its warnings and errors. A warning may hold lines that
// look like settings, as from the name of an included file.
func (s steps) printed(ctx context.Context, sshd string, opts ...string) (settings, errs string, err error) {
	var out, e bytes.Buffer
	err = s.runSSHD(ctx, apart{&out, &e}, sshd, opts...)
	return out.String(), e.String(), err
}

// errManySettings is that sshd's settings may have been cut short, which
// can leave the end of a value as a setting of its own.
var errManySettings = errors.New("sshd prints 1 MiB of settings or more, so the agent doesn't change them")

// showSSHD has sshd show its settings, as they are with more options.
func (s steps) showSSHD(ctx context.Context, sshd string, opts ...string) (string, error) {
	out, _, err := s.printed(ctx, sshd, append([]string{"-T"}, opts...)...)
	if err != nil {
		var errs string
		if out, errs, err = s.printed(ctx, sshd, append([]string{"-T", "-C", testConnection}, opts...)...); err != nil {
			return "", &outputError{err: fmt.Errorf("sshd can't show its settings, so the agent doesn't change them: %w", err),
				output: keepEnd(out+errs, maxStepOutput)}
		}
	}
	if len(out) >= apartKeep {
		return "", errManySettings
	}
	return out, nil
}

// sshdTrusts asks sshd which file of CA keys its settings name, "" for
// none.
func (s steps) sshdTrusts(ctx context.Context, sshd string) (string, error) {
	conf, err := s.showSSHD(ctx, sshd)
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(conf) {
		// The case of the names differs between versions of OpenSSH.
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok && strings.EqualFold(k, "TrustedUserCAKeys") {
			if strings.EqualFold(v, "none") {
				v = ""
			}
			return v, nil
		}
	}
	return "", errors.New("sshd doesn't say which CA keys it trusts, so the agent doesn't change its settings")
}

// maxInclude is how deep sshd follows Include.
const maxInclude = 16

// sshdConf is what the agent looks for in sshd's settings besides what
// sshd -T says.
type sshdConf struct {
	// dropIn is set when the agent's drop-in is included, outside any
	// Match block.
	dropIn bool
	// matchCA is another file of CA keys that a Match block names.
	matchCA string
	// caFiles are the files of CA keys besides Tidepool's that any setting
	// names.
	caFiles []string
	// matchOpens is the first setting of a Match block that undoes
	// hostOnly's for the logins it matches, or leaves none that work from
	// 127.0.0.1.
	matchOpens string
	// in is the file being read, sshd_config when "".
	in string
	// files are the included files, but the agent's, there or not.
	files []string
	// dirs are the folders where a file could be added or taken away that
	// they include.
	dirs []string
	// exempt is the first PerSourcePenaltyExemptList besides the agent's.
	exempt string
	// matchPort is set by a Match block for the port a login came to.
	matchPort bool
	// principals is the first setting besides the agent's that says which
	// certificates log in, or in a Match block undoes names, the agent's
	// command for that.
	principals, names string
	// force is the first ForceCommand but none.
	force string
	// rootCommands is set when a setting, wherever it stands, lets root in
	// only for set commands.
	rootCommands bool
}

// scanSSHD reads conf, and the files it includes, into c. inMatch is set
// inside a Match block, where a Match in an included file adds to it.
func (s steps) scanSSHD(conf []byte, c *sshdConf, inMatch bool, depth int) error {
	if depth > maxInclude {
		return errors.New("its Includes are too deep")
	}
	outer := inMatch
	for line := range strings.Lines(string(conf)) {
		words := sshdWords(line)
		if len(words) < 2 {
			continue
		}
		name, args := strings.ToLower(words[0]), words[1:]
		if inMatch && c.matchOpens == "" && opensInMatch(name, args) {
			c.matchOpens = fmt.Sprintf("%s (in %s)", strings.Join(words, " "), cmp.Or(c.in, SSHDConfig))
		}
		switch name {
		case "match":
			c.matchPort = c.matchPort || slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(strings.ToLower(a), "localport") })
			inMatch = outer || len(args) != 1 || !strings.EqualFold(args[0], "all")
		case "trustedusercakeys":
			if args[0] != SSHCAFile && !strings.EqualFold(args[0], "none") && !slices.Contains(c.caFiles, args[0]) {
				c.caFiles = append(c.caFiles, args[0])
			}
			if inMatch && c.matchCA == "" && args[0] != SSHCAFile && !strings.EqualFold(args[0], "none") {
				c.matchCA = args[0]
			}
		case "authorizedprincipalsfile", "authorizedprincipalscommand":
			// A command of none in a Match block has its logins take plain
			// names alone.
			none := strings.EqualFold(args[0], "none") && (!inMatch || name == "authorizedprincipalsfile")
			if c.principals == "" && !none && (c.names == "" || strings.Join(args, " ") != c.names) {
				c.principals = fmt.Sprintf("%s (in %s)", strings.Join(words, " "), cmp.Or(c.in, SSHDConfig))
			}
		case "forcecommand":
			if c.force == "" && !strings.EqualFold(args[0], "none") {
				c.force = fmt.Sprintf("%s (in %s)", strings.Join(words, " "), cmp.Or(c.in, SSHDConfig))
			}
		case "permitrootlogin":
			c.rootCommands = c.rootCommands || strings.EqualFold(args[0], "forced-commands-only")
		case "persourcepenaltyexemptlist":
			if c.exempt == "" {
				c.exempt = args[0]
			}
		case "include":
			for _, pattern := range args {
				if !filepath.IsAbs(pattern) {
					pattern = filepath.Join(filepath.Dir(SSHDConfig), pattern)
				}
				if ok, _ := filepath.Match(filepath.Clean(pattern), SSHDDropIn); ok && !inMatch {
					c.dropIn = true
				}
				files, err := s.glob(pattern)
				if err != nil {
					return err
				}
				dirs, err := s.includeDirs(pattern)
				if err != nil {
					return err
				}
				c.dirs = append(c.dirs, dirs...)
				for _, f := range files {
					if f == SSHDDropIn {
						continue
					}
					c.files = append(c.files, f)
					b, err := s.sys.ReadFile(f)
					if errors.Is(err, fs.ErrNotExist) {
						continue
					}
					if err != nil {
						return err
					}
					// A Match in an included file ends with the file.
					in := c.in
					c.in = f
					if err := s.scanSSHD(b, c, inMatch, depth+1); err != nil {
						return err
					}
					c.in = in
				}
			}
		}
	}
	return nil
}

// includeDirs are the folders whose entries decide which files pattern, an
// absolute one, matches: up to the last one that is there and can't change
// without the ones below. The folder of sshd_config, where the agent
// writes the settings it has sshd check, isn't one for a single file that
// is there: that file's own change time tells when it was replaced.
func (s steps) includeDirs(pattern string) ([]string, error) {
	var out []string
	if filepath.Dir(pattern) == filepath.Dir(SSHDConfig) && !strings.ContainsAny(pattern, `*?[\`) {
		if _, err := s.sys.Stat(pattern); err == nil {
			return nil, nil
		}
	}
	for dir := filepath.Dir(filepath.Clean(pattern)); ; dir = filepath.Dir(dir) {
		found, err := s.glob(dir)
		if err != nil {
			return nil, err
		}
		found = slices.DeleteFunc(found, func(d string) bool {
			_, err := s.sys.Stat(d)
			return err != nil
		})
		out = append(out, found...)
		if dir == "/" || len(found) > 0 && !strings.ContainsAny(dir, `*?[\`) {
			return out, nil
		}
	}
}

// sshdWords splits a line of sshd_config into its words as sshd does:
// between spaces, or one = after the first, with quotes around a word
// that has spaces, up to a comment.
func sshdWords(line string) []string {
	var words []string
	for {
		line = strings.TrimLeft(line, " \t\r\n\f")
		if len(words) == 1 {
			line = strings.TrimLeft(strings.TrimPrefix(line, "="), " \t\r\n\f")
		}
		if line == "" || line[0] == '#' {
			return words
		}
		if q := line[0]; q == '"' || q == '\'' {
			word, rest, _ := strings.Cut(line[1:], string(q))
			words, line = append(words, word), rest
			continue
		}
		stops := " \t\r\n\f"
		if len(words) == 0 {
			stops += "="
		}
		n := strings.IndexAny(line, stops)
		if n < 0 {
			n = len(line)
		}
		words, line = append(words, line[:n]), line[n:]
	}
}

// glob is the machine's paths that match pattern, an absolute one, in
// order. Without a wildcard it is the path itself, there or not.
func (s steps) glob(pattern string) ([]string, error) {
	paths := []string{"/"}
	for seg := range strings.SplitSeq(strings.Trim(filepath.Clean(pattern), "/"), "/") {
		var next []string
		for _, dir := range paths {
			if !strings.ContainsAny(seg, `*?[\`) {
				next = append(next, filepath.Join(dir, seg))
				continue
			}
			entries, err := s.sys.ReadDir(dir)
			if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
				return nil, err
			}
			for _, e := range entries {
				if ok, _ := filepath.Match(seg, e.Name()); ok && (e.Name()[0] != '.' || seg[0] == '.') {
					next = append(next, filepath.Join(dir, e.Name()))
				}
			}
		}
		paths = next
	}
	return paths, nil
}
