package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/devcontainer"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/dotfiles"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// The owner's own steps (§7.20): their dotfiles and setup script in a
// new home, the repository the server was created with, and its
// devcontainer. Each runs as the owner, with their groups, home and
// secret variables, as a login of theirs would, and never as root. They
// are the owner's own inputs, so a failure of theirs never fails the
// server: the step succeeds, and its line in the progress log says what
// failed, with the end of the output. Each is tried once, since a
// script may not be safe to run twice. The owner's home may be one root
// can't read, as a root-squashed NFS export or a FUSE mount, so what is
// there is asked as the owner too, never by the agent itself. What the
// commands print leaves the agent with the owner's secrets masked: the
// values of their secret variables, and what their secret files hold.

const (
	// dotfilesTimeout bounds the dotfiles step, and a run the owner asks
	// for: the clone, the install command and the setup script.
	dotfilesTimeout = 10 * time.Minute
	// repoTimeout bounds the clone of the server's repository.
	repoTimeout = 15 * time.Minute
	// devcontainerTimeout bounds building and starting a devcontainer.
	devcontainerTimeout = 30 * time.Minute
	// cleanTimeout bounds removing what a failed clone left.
	cleanTimeout = time.Minute
	// readSecretTimeout bounds reading one secret file, and
	// readSecretsTimeout all that are read at once, which comes on top of
	// a refresh's own limit, and that must end before the control server
	// takes the refresh for lost. What was read by then is kept.
	readSecretTimeout  = 5 * time.Second
	readSecretsTimeout = 20 * time.Second
	// readAgainWait is how long after a read that took too long the next
	// may start: each step's line asks for the values.
	readAgainWait = 30 * time.Second
	// readStays is how long a killed read is waited for: nothing depends
	// on its end.
	readStays = 2 * time.Second
	// maxDotfiles bounds GET /agent/dotfiles's answer: a 64 KiB script,
	// more once escaped.
	maxDotfiles = 1 << 20
	// ownerPath is the PATH the owner's commands get.
	ownerPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	// gitSSH is the ssh git runs: it never asks, and trusts a host's key
	// the first time it sees it, as there is no one to ask.
	gitSSH = "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new"
)

// devcontainerFiles are where a repository's devcontainer.json may be.
var devcontainerFiles = []string{".devcontainer/devcontainer.json", ".devcontainer.json"}

// OwnerCommand is a command the agent runs as a server's owner.
type OwnerCommand struct {
	// Dir is where it runs.
	Dir  string
	Name string
	Args []string
	// Env is its environment, whole.
	Env []string
	// Groups are the account's other groups.
	Groups []uint32
	// Reads is whether the command only reads: it is killed at once when
	// its context ends, and waited for only readStays then.
	Reads bool
	// Stdin is what the command reads; nothing when empty.
	Stdin string
}

// readScript is the sh line that runs a script given on its input: it
// reads all of it first, so the script isn't among the arguments, where
// every account on the server could read it, and a command of the
// script's that reads its input finds it at its end rather than the
// script's own lines.
const readScript = `script=$(cat) && eval "$script"`

// inDir is the sh line that runs a command in a folder of the owner's.
// The agent doesn't start the command there itself: entering a folder on
// a file system the owner serves (FUSE) can take for ever, and a command
// that hasn't started yet can't be killed when its time is up.
const inDir = `cd -- "$1" && shift && exec "$@"`

// OwnerRunner runs a command as the account, writing the end of what it
// prints to out, until it exits or ctx ends. The command reads its
// Stdin, and nothing without one: its input is /dev/null.
type OwnerRunner func(ctx context.Context, a gen.AgentAccount, c OwnerCommand, out io.Writer) error

// execOwner runs commands as execOwnerWait does, with the agent's own
// waits.
func execOwner(dir string) OwnerRunner { return execOwnerWait(dir, forAsked(askedWait), writersWait) }

// execOwnerWait runs commands with the account's uid, gid and groups, their
// output in a file in dir, as runCommand's, so a daemon a script leaves
// running doesn't hold the command up. A command whose ctx ends is asked
// to end, and killed when it hasn't once asked sends (askFirst). One that is
// still there stays after its ctx ended is left (runWithin). An agent that
// isn't root runs only an account of its own uid.
func execOwnerWait(dir string, asked func() <-chan time.Time, stays time.Duration) OwnerRunner {
	return func(ctx context.Context, a gen.AgentAccount, c OwnerCommand, out io.Writer) error {
		if dir != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
		}
		f, err := os.CreateTemp(dir, "command-*.out")
		if err != nil {
			return err
		}
		defer func() { _ = os.Remove(f.Name()) }()
		name, args := c.Name, c.Args
		if c.Dir != "" {
			name, args = "/bin/sh", append([]string{"-c", inDir, "sh", c.Dir, c.Name}, c.Args...)
		}
		cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- the owner's own commands, run as the owner.
		cmd.Dir, cmd.Env = "/", c.Env
		cmd.Stdout, cmd.Stderr = f, f
		if c.Stdin != "" {
			cmd.Stdin = strings.NewReader(c.Stdin)
		}
		cmd.WaitDelay = commandWait
		setProcessGroup(cmd)
		wait := stays
		if c.Reads {
			wait = min(stays, readStays)
		} else {
			askFirst(cmd, asked)
		}
		switch euid := os.Geteuid(); {
		case euid == 0:
			cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(a.Uid), Gid: uint32(a.Gid), Groups: c.Groups} // #nosec G115 -- checked above 0.
		case euid != a.Uid:
			closeFiles(f)
			return fmt.Errorf("the agent runs as uid %d, so it can't run commands as uid %d", euid, a.Uid)
		}
		err = runWithin(ctx, runFiles(cmd, f), wait)
		copyTail(out, f.Name(), outputKeep)
		return err
	}
}

// ownerSteps runs the owner's own steps.
type ownerSteps struct {
	sys System
	// fetch reads a JSON answer from the agent listener.
	fetch func(ctx context.Context, path string, out any, limit int64) error
	run   OwnerRunner
	// secretEnv reads an account's secret variables (§7.19);
	// directsession.ReadSecretEnv's when nil.
	secretEnv func(uid int) []string
	// mu holds one dotfiles run at a time: the step's, or one the owner
	// asked for.
	mu ctxLock
	// secMu holds one fetch of the server's secrets at a time: the
	// bootstrap's secrets step, or a refresh the owner asked for
	// (§7.19.2).
	secMu ctxLock
	// stateDir keeps where the owner's secret files are (secretFilesName).
	stateDir string
	// now names a folder moved aside; the real time when nil.
	now func() time.Time
	// fileMu guards files: what the account's secret files hold, for
	// masking, by the step that keeps them.
	fileMu   sync.Mutex
	files    map[string]*heldFiles
	filesUID int
	// seen are the values kept for masking after others took their
	// place (remember), oldest first, of the account seenUID.
	seen    []string
	seenUID int
	// creds are the network home's credentials this process had
	// (rememberCredentials), oldest first.
	creds []heldCredential
	// remove removes files from the home as the owner (§7.19.2).
	remove homeRemover
	log    *slog.Logger
}

// secretVars are the account's secret variables (§7.19), as NAME=value.
func (o *ownerSteps) secretVars(uid int) []string {
	if o.secretEnv != nil {
		return o.secretEnv(uid)
	}
	return directsession.ReadSecretEnv(directsession.SecretEnvFile(directsession.SecretEnvDir, uid))
}

// minMasked is the shortest secret value masked: a shorter one would
// hide ordinary text more often than a secret.
const minMasked = 4

// maxMaskedFile is the largest secret file whose text is masked.
const maxMaskedFile = 64 << 10

// masked is what stands for a secret's value.
const masked = "***"

// cutMark starts output whose start was cut (tail.String).
const cutMark = "...\n"

// secretFilesName is the file in the state folder that keeps where the
// owner's secret files are, so an agent that started again masks what
// they hold. It never holds a secret.
const secretFilesName = "secret-files.json"

// The steps that write secret files, each of which keeps its own.
const (
	fromSecrets = "secrets"
	fromSeed    = "seed"
)

// of is the paths the step keeps.
func (st *secretFilesState) of(from string) *[]string {
	if from == fromSeed {
		return &st.SeedPaths
	}
	return &st.Paths
}

// maskable reports whether a secret's value is text worth masking.
func maskable(v []byte) bool {
	return len(v) >= minMasked && len(v) <= maxMaskedFile && utf8.Valid(v) && !bytes.ContainsRune(v, 0)
}

// setSeedSecretFiles takes the files of the account's home seed that
// hold a secret (§7.9.2.1), for masking.
func (o *ownerSteps) setSeedSecretFiles(a gen.AgentAccount, files map[string][]byte) {
	if err := o.keepSecretFiles(a, fromSeed, files, nil); err != nil {
		o.warn("recording the home seed's secret files failed", err)
	}
}

// keepSecretFiles replaces the secret files a step keeps for masking
// for the account: what they hold, for this process, and where they
// are, in the state folder, for the next. kept are the paths of files
// an earlier step wrote that are still there, which are read later, as
// the account, for what they hold (heldValues).
func (o *ownerSteps) keepSecretFiles(a gen.AgentAccount, from string, files map[string][]byte, kept []string) error {
	if o == nil {
		return nil
	}
	h := &heldFiles{unread: slices.Clone(kept)}
	paths := slices.Clone(kept)
	for rel, v := range files {
		paths = append(paths, path.Join("/home/"+a.Login, rel))
		h.add(v)
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	o.held(a, from)
	o.files[from] = h
	st := o.secretFilesState(a)
	*st.of(from) = paths
	return o.saveSecretFiles(st)
}

// secretFilesState reads where the account's secret files are from the
// state folder: nothing for another account's, or without one.
func (o *ownerSteps) secretFilesState(a gen.AgentAccount) secretFilesState {
	var st secretFilesState
	if b, err := os.ReadFile(filepath.Join(o.stateDir, secretFilesName)); o.stateDir == "" || err != nil || // #nosec G304 -- the agent's own file.
		json.Unmarshal(b, &st) != nil || st.UID != a.Uid {
		return secretFilesState{UID: a.Uid}
	}
	return st
}

// heldFiles is what is known of the secret files one step keeps.
type heldFiles struct {
	// values is what those written or read since the agent started hold,
	// when it is text worth masking.
	values []string
	// unread are the paths of those still to read. One that is gone, or
	// holds nothing worth masking now, stays among them: its home may only
	// not be mounted yet, or the file come back.
	unread []string
	// looked are those of unread that turned out gone, or without
	// anything worth masking, when the home was last read while it was a
	// mount point: they hold nothing back once it isn't mounted.
	looked []string
	// late is why the last read was cut short, and again when the next
	// may start.
	late  error
	again time.Time
}

// held is what is kept of the step's files for the account, at first the
// paths in the state folder, with fileMu held.
func (o *ownerSteps) held(a gen.AgentAccount, from string) *heldFiles {
	if o.files == nil || o.filesUID != a.Uid {
		o.files, o.filesUID = map[string]*heldFiles{}, a.Uid
	}
	h := o.files[from]
	if h == nil {
		st := o.secretFilesState(a)
		h = &heldFiles{unread: slices.Clone(*st.of(from))}
		o.files[from] = h
	}
	return h
}

// heldValues is what the account's secret files hold: what the secrets
// step and the home seed wrote, and what those they wrote before the agent
// started hold now, read as the account. The error says which file is
// there and couldn't be read, so its values aren't among them: the next
// call reads it again, one that took too long after readAgainWait. They are
// read for at most limit, and until ctx ends.
func (o *ownerSteps) heldValues(ctx context.Context, limit time.Duration, a gen.AgentAccount) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	out := []string{}
	var unread error
	for _, from := range []string{fromSecrets, fromSeed} {
		values, err := o.heldOf(ctx, a, from, limit < readSecretsTimeout)
		out = append(out, values...)
		if unread == nil {
			unread = err
		}
	}
	return out, unread
}

// heldKnown is heldValues without reading a file, for a network home that
// isn't mounted: the error names one that wasn't looked at while it was.
func (o *ownerSteps) heldKnown(a gen.AgentAccount) ([]string, error) {
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	var out []string
	var unread error
	for _, from := range []string{fromSecrets, fromSeed} {
		h := o.held(a, from)
		out = append(out, h.values...)
		for _, p := range h.unread {
			if unread == nil && !slices.Contains(h.looked, p) {
				unread = fmt.Errorf("the agent hasn't read the secret file %s, so it can't mask what it holds", p)
			}
		}
	}
	return out, unread
}

// heldOf is heldValues of the files one step keeps. short is whether ctx gives
// less time than others have to read them: when only it ran out, the next call
// may read them at once.
func (o *ownerSteps) heldOf(ctx context.Context, a gen.AgentAccount, from string, short bool) ([]string, error) {
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	for {
		h := o.held(a, from)
		if len(h.unread) == 0 {
			return h.values, nil
		}
		if h.late != nil && o.time().Before(h.again) {
			return h.values, h.late
		}
		paths := slices.Clone(h.unread)
		// Without the lock: the owner's files are read by a process of
		// theirs, which they can hold up.
		o.fileMu.Unlock()
		mounted := o.homeMounted(a)
		read, none, late, err := o.readSecretFiles(ctx, a, paths)
		mounted = mounted && o.homeMounted(a)
		o.fileMu.Lock()
		if o.held(a, from) != h {
			// The step wrote its files anew meanwhile.
			continue
		}
		for p, v := range read {
			h.unread = slices.DeleteFunc(h.unread, func(u string) bool { return u == p })
			h.add([]byte(v))
		}
		if mounted {
			h.looked = none
		}
		h.late = nil
		if late && (!short || ctx.Err() == nil || errors.Is(err, errStays)) {
			h.late, h.again = err, o.time().Add(readAgainWait)
		}
		return h.values, err
	}
}

// homeMounted reports whether the account's home is a mount point, as a
// network home that is there.
func (o *ownerSteps) homeMounted(a gen.AgentAccount) bool {
	if o.sys == nil {
		return false
	}
	info, err := o.sys.ReadFile(mountInfo)
	return err == nil && mountPoints(string(info))["/home/"+a.Login]
}

// add takes what a file holds, if it is worth masking.
func (h *heldFiles) add(v []byte) {
	if maskable(v) && !slices.Contains(h.values, string(v)) {
		h.values = append(h.values, string(v))
	}
}

// time is the time now.
func (o *ownerSteps) time() time.Time {
	if o.now != nil {
		return o.now()
	}
	return time.Now()
}

// printFile prints the file at "$1", and exits with goneStatus when there
// is none that can hold text worth masking. It fails when it can't tell.
const printFile = `if test -f "$1"; then
  n=$(wc -c < "$1") || exit 1
  test "$n" -le 65536 || exit 3
  exec cat -- "$1"
fi
test ! -e "$1" || exit 3
test ! -L "$1" || exit 3
case $(ls -d -- "$1" 2>&1) in
*"No such file"* | *"Not a directory"*) exit 3 ;;
esac
exit 1`

// goneStatus is printFile's exit status for a file that isn't there.
const goneStatus = 3

// readSecretFiles reads the files as the account, each within
// readSecretTimeout, and returns the text worth masking they hold, by
// path. One that is gone or holds none is in none. The error is of the first that is
// there and couldn't be read, and late is whether one took too long, after
// which no more are read.
func (o *ownerSteps) readSecretFiles(ctx context.Context, a gen.AgentAccount, paths []string) (read map[string]string, none []string, late bool, err error) {
	if o.run == nil {
		return nil, nil, false, nil
	}
	read = map[string]string{}
	for _, p := range paths {
		fctx, cancel := context.WithTimeout(ctx, readSecretTimeout)
		var out bytes.Buffer
		rerr := o.run(fctx, a, OwnerCommand{Dir: "/", Name: "/bin/sh", Args: []string{"-c", printFile, "sh", p},
			Env: []string{"PATH=" + ownerPath, "LC_ALL=C"}, Groups: o.groups(a.Login), Reads: true}, &out)
		late = rerr != nil && (fctx.Err() != nil || errors.Is(rerr, errStays))
		cancel()
		why := fmt.Errorf("the agent couldn't read the secret file %s to mask what it holds: %w", p, rerr)
		var exit interface{ ExitCode() int }
		switch {
		case rerr == nil:
			if maskable(out.Bytes()) {
				read[p] = out.String()
			} else {
				none = append(none, p)
			}
			continue
		case errors.As(rerr, &exit) && exit.ExitCode() == goneStatus:
			none = append(none, p)
			continue
		case errors.Is(rerr, errStays):
		case late:
			why = fmt.Errorf("the agent couldn't read the secret file %s to mask what it holds: reading it took too long", p)
		case exit != nil:
			why = fmt.Errorf("the server's owner can't read the secret file %s, so the agent can't mask what it holds; "+
				"give yourself read access to it, or delete it", p)
		}
		if err == nil || late {
			err = why
		}
		if late {
			return read, none, true, err
		}
	}
	return read, none, false, err
}

// leftOut stands for what a command printed when not all of the owner's
// secrets are known, so it can't be masked.
func leftOut(unread error) string { return "what it printed is left out: " + unread.Error() }

// secretValues are the account's secrets worth masking, longest first:
// the values of its secret variables and what its secret files hold,
// and those they replaced while this process ran (remember), each as it
// is and without the space around it, as a command that
// prints one often leaves it.
func (o *ownerSteps) secretValues(a gen.AgentAccount) []string {
	if o == nil {
		return nil
	}
	files, _ := o.heldValues(context.Background(), readSecretsTimeout, a)
	return o.valuesWith(a, files)
}

// maskValues are secretValues, with why they aren't all of them when a
// secret file couldn't be read: what a command printed must not leave the
// agent then.
func (o *ownerSteps) maskValues(a gen.AgentAccount) ([]string, error) {
	return o.maskValuesWithin(context.Background(), readSecretsTimeout, a)
}

// maskValuesWithin is maskValues that reads the files for at most limit,
// and until ctx ends.
func (o *ownerSteps) maskValuesWithin(ctx context.Context, limit time.Duration, a gen.AgentAccount) ([]string, error) {
	if o == nil {
		return nil, nil
	}
	files, unread := o.heldValues(ctx, limit, a)
	return o.valuesWith(a, files), unread
}

// knownValues is maskValues without reading a file, for a network home that
// isn't mounted (heldKnown).
func (o *ownerSteps) knownValues(a gen.AgentAccount) ([]string, error) {
	if o == nil {
		return nil, nil
	}
	files, unread := o.heldKnown(a)
	return o.valuesWith(a, files), unread
}

// valuesWith are the account's secrets worth masking, with what its secret
// files hold.
func (o *ownerSteps) valuesWith(a gen.AgentAccount, files []string) []string {
	var values []string
	for _, kv := range o.secretVars(a.Uid) {
		_, v, _ := strings.Cut(kv, "=")
		values = append(values, v)
	}
	return worthMasking(slices.Concat(values, files, o.seenValues(a.Uid)))
}

// worthMasking are the values as they are and without the space around
// them, longest first, less those too short to mask.
func worthMasking(values []string) []string {
	var out []string
	has := map[string]bool{}
	for _, v := range values {
		for _, v := range []string{v, strings.TrimSpace(v)} {
			if len(v) >= minMasked && !has[v] {
				has[v] = true
				out = append(out, v)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b string) int { return len(b) - len(a) })
	return out
}

// maskSecrets replaces each of values in text with "***", values that
// overlap or touch with one. Text that starts with the mark of a cut
// may begin with the end of a value, so its first bytes are masked too.
func maskSecrets(text string, values []string) string { return maskText(text, values, false, "") }

// hiddenAtCut is how many bytes are masked where a cut may have split a
// value, whatever they are. A mask only for what is the end of a value would
// tell whoever can print the mark of a cut that a short guess is right, and
// so the value a character at a time.
const hiddenAtCut = minCredentialPart - 1

// maskText is maskSecrets for text whose start is known to be cut, or
// not. Where a cut may have split a value, at the text's start or after
// its mark, the first hiddenAtCut bytes are masked. An end of a value that
// is longer is masked whole, there and at the start of any text.
//
// A value that is login, "" for none, with or without the line break its
// file ends with, stays in the path of the account's home, which everybody
// who sees the text knows: a mask there would only tell them that a secret
// is the login.
func maskText(text string, values []string, cut bool, login string) string {
	if text == "" || len(values) == 0 {
		return text
	}
	type span struct{ a, b int }
	var spans []span
	for _, v := range values {
		for i := 0; i < len(text); {
			j := strings.Index(text[i:], v)
			if j < 0 {
				break
			}
			if strings.TrimRight(v, " \t\r\n") != login || !inHomePath(text, i+j, i+j+len(login)) {
				spans = append(spans, span{i + j, i + j + len(v)})
			}
			i += j + 1
		}
	}
	at, best := 0, 0
	if !cut && strings.HasPrefix(text, cutMark) {
		at, cut = len(cutMark), true
	}
	if cut {
		best = min(hiddenAtCut, len(text)-at)
		// Not in the middle of a character.
		for n := 1; n < utf8.UTFMax && at+best < len(text) && !utf8.RuneStart(text[at+best]); n++ {
			best++
		}
	}
	for _, v := range values {
		for n := min(len(v)-1, len(text)-at); n > max(best, hiddenAtCut); n-- {
			if strings.HasPrefix(text[at:], v[len(v)-n:]) {
				best = n
				break
			}
		}
	}
	if best > 0 {
		spans = append(spans, span{at, at + best})
	}
	if len(spans) == 0 {
		return text
	}
	slices.SortFunc(spans, func(x, y span) int { return x.a - y.a })
	var b strings.Builder
	pos, end := 0, -1
	for _, sp := range spans {
		if sp.a > end {
			if end >= 0 {
				b.WriteString(masked)
				pos = end
			}
			b.WriteString(text[pos:sp.a])
			pos, end = sp.a, sp.b
		} else {
			end = max(end, sp.b)
		}
	}
	b.WriteString(masked)
	b.WriteString(text[end:])
	return b.String()
}

// inHomePath reports whether the login at text[from:to] is the name of a
// folder in /home.
func inHomePath(text string, from, to int) bool {
	if !strings.HasSuffix(text[:from], "/home/") {
		return false
	}
	return to == len(text) || !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789_-", rune(text[to]))
}

// maskOutput is what a command printed, kept in t, with the secrets
// masked: before anything cuts it further, so no cut splits a value.
func maskOutput(t *tail, values []string) string {
	t.mu.Lock()
	raw, cut := string(t.buf), t.cut || len(t.buf) >= outputKeep
	t.mu.Unlock()
	return maskText(raw, values, cut, "")
}

// ownerResult is what one of the owner's steps did.
type ownerResult struct {
	// done are what ran, and failed what didn't, in order.
	done, failed []string
	output       string
	// unread means the owner's settings couldn't be read, so nothing
	// ran and the home still waits for its dotfiles.
	unread bool
}

func (r ownerResult) ok() bool { return len(r.failed) == 0 }

// detail is the result as one line: what failed first.
func (r ownerResult) detail() string {
	parts := append(append([]string{}, r.failed...), r.done...)
	if len(parts) == 0 {
		return "there was nothing to run"
	}
	return strings.Join(parts, "; ")
}

// text is the result as a step's line in the progress log.
func (r ownerResult) text() string {
	if r.output == "" {
		return r.detail()
	}
	return r.detail() + "\n" + r.output
}

// account checks the account has what running as it needs, and returns
// its home.
func (o *ownerSteps) account(a gen.AgentAccount) (string, error) {
	if o == nil || o.run == nil {
		return "", errors.New("the agent can't run commands as the owner")
	}
	if !loginRE.MatchString(a.Login) || a.Uid <= 0 || a.Gid <= 0 {
		return "", fmt.Errorf("the account %q has no login, uid and gid to run commands as", a.Login)
	}
	return "/home/" + a.Login, nil
}

// groups are the account's other groups, as /etc/group lists them, so
// its commands run with what a login of the account has, such as the
// docker group.
func (o *ownerSteps) groups(login string) []uint32 {
	data, err := o.sys.ReadFile(groupFile)
	if err != nil {
		return []uint32{}
	}
	out := []uint32{}
	for line := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 4 {
			continue
		}
		gid, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			continue
		}
		for m := range strings.SplitSeq(f[3], ",") {
			if m == login {
				out = append(out, uint32(gid)) // #nosec G115 -- parsed as 32 bits.
			}
		}
	}
	return out
}

// env is the environment of the owner's commands: a login's, with the
// account's secret variables, and git set never to ask.
func (o *ownerSteps) env(a gen.AgentAccount, home string) []string {
	env := []string{"PATH=" + ownerPath, "HOME=" + home, "USER=" + a.Login, "LOGNAME=" + a.Login, "SHELL=/bin/sh",
		"LANG=C.UTF-8", "GIT_TERMINAL_PROMPT=0", "GIT_SSH_COMMAND=" + gitSSH}
	// A secret variable never replaces the ones above.
	for _, kv := range o.secretVars(a.Uid) {
		name, _, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(name, "GIT_") && !hasEnv(env, name) {
			env = append(env, kv)
		}
	}
	return env
}

// hasEnv reports whether env sets the variable.
func hasEnv(env []string, name string) bool {
	for _, kv := range env {
		if strings.HasPrefix(kv, name+"=") {
			return true
		}
	}
	return false
}

// ownerRun is one of the owner's steps under way: the account's
// commands, their results gathered in res.
type ownerRun struct {
	o      *ownerSteps
	a      gen.AgentAccount
	home   string
	env    []string
	groups []uint32
	// secrets are the values masked in what leaves the agent, those
	// the run started with and those a refresh set since, and longest
	// the longest's length.
	secrets []string
	longest int
	// unread is why the secrets aren't all known, nil when they are.
	unread error
	// raw is what the last command printed, as it is: it never leaves the
	// agent.
	raw *tail
	// note is told each command before it runs, when set.
	note func(what string)
	res  ownerResult
	out  *tail
}

func (o *ownerSteps) begin(a gen.AgentAccount, home string) *ownerRun {
	r := &ownerRun{o: o, a: a, home: home, env: o.env(a, home), groups: o.groups(a.Login), out: newTail(maxStepOutput)}
	r.learn()
	return r
}

// learn takes the account's secrets as they are now beside those the run
// knows.
func (r *ownerRun) learn() {
	r.secrets, r.unread = r.o.valuesSince(r.a, r.secrets)
	for _, v := range r.secrets {
		r.longest = max(r.longest, len(v))
	}
}

// cmd is a command of the owner's.
func (r *ownerRun) cmd(dir, name string, args ...string) OwnerCommand {
	return OwnerCommand{Dir: dir, Name: name, Args: args, Env: r.env, Groups: r.groups}
}

// quiet runs a command as the owner without noting it, its output
// written to out.
func (r *ownerRun) quiet(ctx context.Context, dir string, out io.Writer, name string, args ...string) error {
	return r.o.run(ctx, r.a, r.cmd(dir, name, args...), out)
}

// sh runs a line of sh as the owner, the paths its "$1" and "$2".
func (r *ownerRun) sh(ctx context.Context, line string, paths ...string) error {
	return r.quiet(ctx, r.home, io.Discard, "/bin/sh", append([]string{"-c", line, "sh"}, paths...)...)
}

// is asks, as the owner, whether test's flag holds of the path: e for a
// path that is there, f for a regular file, x for one the owner may
// execute.
func (r *ownerRun) is(ctx context.Context, flag, path string) bool {
	return r.sh(ctx, `test -`+flag+` "$1"`, path) == nil
}

// do runs a command as the owner and notes what it did as what, or why
// it failed. It reports whether it succeeded.
func (r *ownerRun) do(ctx context.Context, what, dir string, name string, args ...string) bool {
	return r.exec(ctx, what, r.cmd(dir, name, args...))
}

// script runs text as the owner's sh script, in dir, as do does a
// command: sh reads it whole from its input (readScript).
func (r *ownerRun) script(ctx context.Context, what, dir, text string) bool {
	c := r.cmd(dir, "/bin/sh", "-c", readScript)
	c.Stdin = text
	return r.exec(ctx, what, c)
}

// exec is do for a command made already. What the command prints is
// masked whole, before the run's output keeps its end, or left out when
// not all secrets are known.
func (r *ownerRun) exec(ctx context.Context, what string, c OwnerCommand) bool {
	if ctx.Err() != nil {
		r.res.failed = append(r.res.failed, what+" didn't run: the time ran out")
		return false
	}
	if r.note != nil {
		r.note(what)
	}
	// The secrets it starts with and those it ends with, which a refresh
	// may have put in their place, must all be known.
	if r.unread != nil {
		r.learn()
	}
	unread := r.unread
	// Enough is kept that what is masked at a cut isn't missing at the end.
	raw := newTail(maxStepOutput + r.longest + hiddenAtCut + utf8.UTFMax)
	r.raw = raw
	err := r.o.run(ctx, r.a, c, raw)
	r.learn()
	if unread == nil {
		unread = r.unread
	}
	text := maskOutput(raw, r.secrets)
	if unread != nil && text != "" {
		text = maskSecrets(what, r.secrets) + ": " + leftOut(unread) + "\n"
	}
	_, _ = io.WriteString(r.out, text)
	switch {
	case err == nil:
		r.res.done = append(r.res.done, what)
		return true
	case ctx.Err() != nil:
		r.res.failed = append(r.res.failed, what+" ran out of time")
	default:
		r.res.failed = append(r.res.failed, what+" failed: "+err.Error())
	}
	return false
}

// end is the run's result, its secrets masked, or the context's error
// when the run was stopped rather than out of time.
func (r *ownerRun) end(ctx context.Context) (ownerResult, error) {
	if errors.Is(ctx.Err(), context.Canceled) {
		return ownerResult{}, ctx.Err()
	}
	r.learn()
	// Each command's output was masked as it came, untrimmed.
	r.res.output = strings.TrimSpace(r.out.String())
	for _, list := range [][]string{r.res.done, r.res.failed} {
		for i := range list {
			list[i] = maskSecrets(list[i], r.secrets)
		}
	}
	return r.res, nil
}

// git finds git, or notes that what couldn't be done without it.
func (r *ownerRun) git(what string) (string, bool) {
	git, err := r.o.sys.LookPath("git")
	if err != nil {
		r.res.failed = append(r.res.failed, what+" wasn't done: git isn't installed on this server")
		return "", false
	}
	return git, true
}

// cloneTemp is the folder a clone into dir is made in, beside it, until
// it is whole.
func cloneTemp(dir string) string {
	i := strings.LastIndexByte(dir, '/')
	return dir[:i+1] + ".tidepool-clone-" + dir[i+1:]
}

// clone clones the repository into dir, noted as what: into a folder
// beside it, which takes dir's place once the clone is whole, so a
// clone that failed or was killed at its limit leaves nothing that
// reads as done. What an earlier clone left half made goes first.
// Nothing may be at dir.
func (r *ownerRun) clone(ctx context.Context, what, git, url, branch, dir string) bool {
	tmp := cloneTemp(dir)
	clean := func() {
		// Also once the time ran out, on a short limit of its own.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanTimeout)
		defer cancel()
		_ = r.sh(cctx, `rm -rf -- "$1"`, tmp)
	}
	clean()
	args := []string{"clone"}
	if branch != "" {
		args = append(args, "--branch", branch)
	}
	n := len(r.res.done)
	if !r.do(ctx, what, r.home, git, append(args, "--", url, tmp)...) {
		clean()
		return false
	}
	if err := r.sh(ctx, `test ! -e "$2" && mv -- "$1" "$2"`, tmp, dir); err != nil {
		clean()
		r.res.done = r.res.done[:n]
		r.res.failed = append(r.res.failed, what+" failed: the clone couldn't be moved into place: "+err.Error())
		return false
	}
	return true
}

// origin is the URL the clone in dir was cloned from.
func (r *ownerRun) origin(ctx context.Context, git, dir string) (string, error) {
	var out strings.Builder
	if err := r.quiet(ctx, dir, &out, git, "config", "--get", "remote.origin.url"); err != nil {
		return "", err
	}
	return strings.TrimSpace(out.String()), nil
}

// aside moves the folder at dir, which is in the home, to a name
// beside it that says when, and returns the name. Nothing of the
// owner's is ever removed: a clone they no longer want is theirs to
// delete.
func (r *ownerRun) aside(ctx context.Context, dir string) (string, error) {
	now := time.Now
	if r.o.now != nil {
		now = r.o.now
	}
	old := dir + ".old-" + now().UTC().Format("20060102T150405Z")
	if err := r.sh(ctx, `test ! -e "$2" && mv -- "$1" "$2"`, dir, old); err != nil {
		return "", err
	}
	return old, nil
}

// runDotfiles runs the account's dotfiles (§7.20.1): it reads the
// owner's settings, clones their dotfiles repository into ~/.dotfiles,
// or updates the clone that is there, runs its install command, or the
// first install script it has, and then the owner's setup script. An
// error is the agent's own failure; the owner's are in the result, and
// so are settings that can't be read. note, when set, is told each
// command before it runs.
func (o *ownerSteps) runDotfiles(ctx context.Context, a gen.AgentAccount, note func(what string)) (ownerResult, error) {
	home, err := o.account(a)
	if err != nil {
		return ownerResult{}, err
	}
	var set gen.AgentDotfiles
	if err := o.fetch(ctx, "/agent/dotfiles", &set, maxDotfiles); err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return ownerResult{}, ctx.Err()
		}
		return ownerResult{unread: true, failed: []string{"the dotfiles settings couldn't be read, so the dotfiles didn't run: " +
			keepStart(strings.ReplaceAll(err.Error(), "\n", " "), maxReportedError/2)}}, nil
	}
	r := o.begin(a, home)
	r.note = note
	if set.Repo != "" {
		r.dotfilesRepo(ctx, home, set)
	}
	if set.Script != "" {
		r.script(ctx, "the setup script", home, set.Script)
	}
	return r.end(ctx)
}

// dotfilesRepo clones or updates the dotfiles repository and installs
// it. A clone of another repository, as after the owner changed their
// settings, or one whose origin git can't say, is moved aside, never
// removed, and the repository set now cloned in its place. A clone of
// the same repository is updated where it is, whatever the owner
// changed in it: an update that can't be a fast-forward fails, and
// says so.
func (r *ownerRun) dotfilesRepo(ctx context.Context, home string, set gen.AgentDotfiles) {
	if p := dotfiles.RepoProblem(set.Repo); p != "" {
		r.res.failed = append(r.res.failed, "the dotfiles repository "+p)
		return
	}
	git, ok := r.git("cloning the dotfiles")
	if !ok {
		return
	}
	dir := home + "/" + dotfiles.Dir
	switch {
	case r.is(ctx, "e", dir+"/.git"):
		origin, err := r.origin(ctx, git, dir)
		if err == nil && dotfiles.SameRepo(origin, set.Repo) {
			if !r.do(ctx, "updating ~/"+dotfiles.Dir, dir, git, "pull", "--ff-only") {
				return
			}
			break
		}
		why := "a clone of another repository"
		if err != nil {
			why = "a clone whose origin couldn't be read"
		}
		old, err := r.aside(ctx, dir)
		if err != nil {
			r.res.failed = append(r.res.failed, "~/"+dotfiles.Dir+" is "+why+" and couldn't be moved aside, so the dotfiles weren't cloned: "+err.Error())
			return
		}
		r.res.done = append(r.res.done, "~/"+dotfiles.Dir+" was "+why+" and is kept as ~/"+strings.TrimPrefix(old, home+"/"))
		if !r.clone(ctx, "cloning the dotfiles into ~/"+dotfiles.Dir+" from the repository set now", git, set.Repo, "", dir) {
			return
		}
	case r.is(ctx, "e", dir):
		r.res.failed = append(r.res.failed, "~/"+dotfiles.Dir+" is there and isn't a clone, so the dotfiles weren't cloned")
		return
	default:
		if !r.clone(ctx, "cloning the dotfiles into ~/"+dotfiles.Dir, git, set.Repo, "", dir) {
			return
		}
	}
	if set.Command != "" {
		r.script(ctx, "the install command", dir, set.Command)
		return
	}
	for _, name := range dotfiles.InstallScripts {
		if !r.is(ctx, "f", dir+"/"+name) {
			continue
		}
		// One that can be executed runs with the interpreter it names.
		if r.is(ctx, "x", dir+"/"+name) {
			r.do(ctx, name, dir, dir+"/"+name)
		} else {
			r.do(ctx, name, dir, "/bin/sh", "./"+name)
		}
		return
	}
}

// dotfiles is the dotfiles step: the owner's dotfiles, run in their new
// home. In sync and network modes it waits on the restore's or mount's
// word that the home is new, as home_seed does. It is the last of a new
// home's steps, so it ends the home's wait for them.
func (b *booter) dotfiles(ctx context.Context, p gen.AgentBootstrap) (string, error) {
	if d := p.Dotfiles; d != nil && d.OnlyIfNew != nil && *d.OnlyIfNew {
		if isNew := b.homeNew.Load(); isNew == nil || !*isNew {
			b.seedDone()
			return "the home isn't new, so the dotfiles don't run", nil
		}
	}
	o := b.steps.owner
	if o != nil {
		// One run at a time: the step waits for one the owner asked for.
		if err := o.mu.lock(ctx); errors.Is(err, context.Canceled) {
			return "", err
		} else if err != nil {
			b.dotUnread.Store(true)
			return "another run of the dotfiles is under way and hasn't ended in time, so the dotfiles didn't run", nil
		}
		defer o.mu.unlock()
	}
	res, err := o.runDotfiles(ctx, p.Account, nil)
	if err != nil {
		return "", err
	}
	// Settings that couldn't be read leave the home waiting: the next
	// run tries again, and the step's report says so (step).
	b.dotUnread.Store(res.unread)
	if !res.unread {
		b.seedDone()
	}
	return res.text(), nil
}

// repo is the repo step: the repository the server was created with,
// cloned into the plan's folder. A folder that is there is left as it
// is, so a data volume or a home that outlived its server keeps its
// work.
func (o *ownerSteps) repo(ctx context.Context, a gen.AgentAccount, plan *gen.AgentRepoPlan) (string, error) {
	home, err := o.account(a)
	if err != nil {
		return "", err
	}
	if plan == nil || !strings.HasPrefix(plan.Dir, "/") {
		return "", errors.New("the plan names no repository to clone")
	}
	r := o.begin(a, home)
	if r.is(ctx, "e", plan.Dir) {
		return plan.Dir + " is already there, so the repository wasn't cloned again", nil
	}
	if p := dotfiles.RepoProblem(plan.Url); p != "" {
		return "the repository " + p + ", so it wasn't cloned", nil
	}
	if git, ok := r.git("cloning the repository"); ok {
		branch := ""
		if plan.Branch != nil && *plan.Branch != "" {
			if p := dotfiles.BranchProblem(*plan.Branch); p != "" {
				return "the branch " + p + ", so the repository wasn't cloned", nil
			}
			branch = *plan.Branch
		}
		r.clone(ctx, "cloning the repository into "+plan.Dir, git, plan.Url, branch, plan.Dir)
	}
	res, err := r.end(ctx)
	return res.text(), err
}

// devcontainer is the devcontainer step (§7.20.3): when the cloned
// repository has a devcontainer.json, the devcontainer CLI builds and
// starts its container, as the owner. The CLI and Docker come with the
// image or the template's setup script; without them the server starts
// without the container. The record is what sessions enter: the
// container `devcontainer up` started, with its remote user, workspace
// and remoteEnv, or why there is none; nil when the repository has no
// devcontainer.
func (o *ownerSteps) devcontainer(ctx context.Context, a gen.AgentAccount, plan *gen.AgentRepoPlan) (string, *devcontainer.Record, error) {
	home, err := o.account(a)
	if err != nil {
		return "", nil, err
	}
	if plan == nil || !strings.HasPrefix(plan.Dir, "/") {
		return "", nil, errors.New("the plan names no repository to build a devcontainer for")
	}
	r := o.begin(a, home)
	found := false
	for _, f := range devcontainerFiles {
		found = found || r.is(ctx, "f", plan.Dir+"/"+f)
	}
	if !found {
		return "the repository has no devcontainer.json, so no devcontainer was built", nil, nil
	}
	failed := func(why string) *devcontainer.Record { return failedRecord(a.Uid, plan.Dir, why) }
	cli, err := o.sys.LookPath("devcontainer")
	if err != nil {
		return "the devcontainer CLI isn't installed on this server, so the devcontainer wasn't built", failed("the devcontainer CLI isn't installed"), nil
	}
	// The CLI uses the docker the login shell enters the container with.
	docker := findDocker(o.sys)
	if docker == "" {
		return "Docker isn't installed on this server, so the devcontainer wasn't built", failed("Docker isn't installed"), nil
	}
	if !r.do(ctx, "building and starting the devcontainer", plan.Dir, cli, "up", "--docker-path", docker, "--workspace-folder", plan.Dir) {
		res, err := r.end(ctx)
		return res.text(), failed("its build failed"), err
	}
	rec, note := r.record(ctx, cli, docker, plan.Dir, r.raw.String())
	res, err := r.end(ctx)
	if note != "" {
		res.done = append(res.done, maskSecrets(note, r.secrets))
	}
	return res.text(), rec, err
}

// foundDevcontainer is the record of the running container id the owner
// started in dir themselves, as found reads it, within followTimeout.
func (o *ownerSteps) foundDevcontainer(ctx context.Context, a gen.AgentAccount, docker, dir, id string) (*devcontainer.Record, error) {
	home, err := o.account(a)
	if err != nil {
		return nil, err
	}
	cli, err := o.sys.LookPath("devcontainer")
	if err != nil {
		return failedRecord(a.Uid, dir, "the devcontainer CLI isn't installed"), nil
	}
	ctx, cancel := context.WithTimeout(ctx, followTimeout)
	defer cancel()
	return o.begin(a, home).found(ctx, cli, docker, dir, id), nil
}

// maxConfiguration bounds what `devcontainer read-configuration` and
// docker inspect print that the record is read from.
const maxConfiguration = 4 << 20

// failedRecord is the record of a devcontainer in dir that sessions
// can't use, and why. It keeps the folder, so the agent finds a
// container the owner starts there later (followDevcontainer).
func failedRecord(uid int, dir, why string) *devcontainer.Record {
	return &devcontainer.Record{UID: uid, LocalFolder: dir, Error: why}
}

// record is the devcontainer record of what `devcontainer up` printed
// (out), with the remoteEnv of the merged configuration, resolved
// against the container's own variables, and a note of what of it was
// left out.
func (r *ownerRun) record(ctx context.Context, cli, docker, dir, out string) (*devcontainer.Record, string) {
	up, ok := devcontainer.ParseUp(out)
	if !ok || up.Outcome != "success" {
		return failedRecord(r.a.Uid, dir, "devcontainer up didn't say which container it started"),
			"sessions start on the server itself: devcontainer up didn't say which container it started"
	}
	rec := &devcontainer.Record{UID: r.a.Uid, Container: up.ContainerID, RemoteUser: up.RemoteUser, Workspace: up.RemoteWorkspaceFolder,
		LocalFolder: dir}
	if why := r.unusable(ctx, docker, rec); why != "" {
		return failedRecord(r.a.Uid, dir, why), "sessions start on the server itself: " + why
	}
	conf, err := r.configuration(ctx, cli, dir, rec.Container)
	if err != nil {
		return rec, "sessions start in the devcontainer, without its remoteEnv, which couldn't be read"
	}
	if skipped := r.remoteEnv(ctx, docker, rec, conf.RemoteEnv); len(skipped) > 0 {
		return rec, "sessions start in the devcontainer, without the remoteEnv variables " + strings.Join(skipped, ", ") +
			", whose values couldn't be worked out, hold a line break or can't be passed on"
	}
	return rec, "sessions start in the devcontainer"
}

// found is the record of the running container id the owner started in
// dir themselves, by its configuration as it is now: what `devcontainer
// up` told them, its remote user and workspace.
func (r *ownerRun) found(ctx context.Context, cli, docker, dir, id string) *devcontainer.Record {
	conf, err := r.configuration(ctx, cli, dir, id)
	if err != nil {
		return failedRecord(r.a.Uid, dir, "its configuration couldn't be read")
	}
	rec := &devcontainer.Record{UID: r.a.Uid, Container: id, RemoteUser: conf.RemoteUser, Workspace: conf.Workspace, LocalFolder: dir}
	if rec.RemoteUser == "" {
		// As the CLI does: the user the container runs as.
		out := newTail(maxConfiguration)
		if r.quiet(ctx, dir, out, docker, append(devcontainer.DockerArgs(""), "inspect", "--type", "container", "--format",
			"{{.Config.User}}", id)...) == nil {
			rec.RemoteUser, _, _ = strings.Cut(strings.TrimSpace(out.String()), ":")
		}
		if rec.RemoteUser == "" {
			rec.RemoteUser = "root"
		}
	}
	if why := r.unusable(ctx, docker, rec); why != "" {
		return failedRecord(r.a.Uid, dir, why)
	}
	r.remoteEnv(ctx, docker, rec, conf.RemoteEnv)
	return rec
}

// unusable is why sessions can't run in the record's container, "" when
// they can: they run as the remote user, so it must be one in the
// container. docker talks to Tidepool's daemon with an empty
// configuration, as the login shell's does.
func (r *ownerRun) unusable(ctx context.Context, docker string, rec *devcontainer.Record) string {
	if err := rec.Validate(); err != nil {
		return strings.TrimPrefix(err.Error(), "devcontainer: ")
	}
	if r.quiet(ctx, rec.LocalFolder, io.Discard, docker, append(devcontainer.DockerArgs(""), "exec", "-u", rec.RemoteUser, "--",
		rec.Container, "true")...) != nil {
		return "its remote user " + rec.RemoteUser + " can't run a command in it"
	}
	return ""
}

// configuration is the merged configuration of the container id of the
// repository in dir. The CLI's log lines go to stderr, apart from the
// JSON.
func (r *ownerRun) configuration(ctx context.Context, cli, dir, id string) (devcontainer.Configuration, error) {
	out := newTail(maxConfiguration)
	if err := r.quiet(ctx, dir, out, "/bin/sh", "-c",
		`"$1" read-configuration --workspace-folder "$2" --container-id "$3" --include-merged-configuration 2>/dev/null`,
		"sh", cli, dir, id); err != nil {
		return devcontainer.Configuration{}, err
	}
	return devcontainer.ReadConfiguration([]byte(out.String()))
}

// remoteEnv gives the record the remoteEnv, resolved against the
// container's own variables, and returns the names it left out.
func (r *ownerRun) remoteEnv(ctx context.Context, docker string, rec *devcontainer.Record, remote map[string]string) []string {
	if len(remote) == 0 {
		return nil
	}
	out := newTail(maxConfiguration)
	var cenv, skipped []string
	if r.quiet(ctx, rec.LocalFolder, out, docker, append(devcontainer.DockerArgs(""), "inspect", "--type", "container", "--format",
		"{{json .Config.Env}}", rec.Container)...) == nil {
		_ = json.Unmarshal([]byte(strings.TrimSpace(out.String())), &cenv)
	}
	rec.Env, skipped = devcontainer.Resolve(remote, cenv)
	return skipped
}

// startDotfiles answers a dotfiles stream: it starts the run of the
// owner's dotfiles the header names, for the account of the agent's
// plan, and says so, or says one is under way. A stream that only asks
// says whether one is. The run isn't the stream's: it goes on when the
// stream or its tunnel ends, on a limit of its own, and reports what it
// does in dotfiles messages (dotfilesRun). An upgrade waits for it, and
// none starts while an upgrade waits or may replace the process. A stop
// ends it before the final push, and none starts once that began
// (startWriting).
func (a *Agent) startDotfiles(_ context.Context, h tunnel.Header) tunnel.DotfilesAnswer {
	o := a.boot.steps.owner
	if h.Probe {
		if !o.mu.tryLock() {
			return tunnel.DotfilesAnswer{Busy: true}
		}
		o.mu.unlock()
		// A run whose end is being sent, or that no tunnel took yet,
		// isn't over for the control server: the end goes out now, and
		// the next answer names the run and how it ended, as the end
		// may still be on its way.
		if !a.dotMu.TryLock() {
			return tunnel.DotfilesAnswer{Busy: true}
		}
		defer a.dotMu.Unlock()
		if a.flushDotfilesEnd() {
			return tunnel.DotfilesAnswer{Busy: true}
		}
		return a.dotLast
	}
	acct := a.account.Load()
	if acct == nil || acct.Login == "" {
		return tunnel.DotfilesAnswer{Error: "the server has no owner's account yet"}
	}
	if _, err := o.account(*acct); err != nil {
		return tunnel.DotfilesAnswer{Error: keepStart(err.Error(), maxReportedError)}
	}
	life := a.life.Load()
	if life == nil || (*life).Err() != nil {
		return tunnel.DotfilesAnswer{Error: "the agent is stopping"}
	}
	ctx, ended, err := a.startWriting(*life)
	if err != nil {
		return tunnel.DotfilesAnswer{Error: err.Error()}
	}
	// One at a time, the bootstrap's step among them.
	if !o.mu.tryLock() {
		ended()
		return tunnel.DotfilesAnswer{Busy: true}
	}
	a.dots.Go(func() {
		defer ended()
		end, last := a.dotfilesRun(ctx, *acct, h.Run)
		// The run is over for the control server once it has the end, so
		// another may start before anything can send it, which takes
		// dotMu.
		a.dotMu.Lock()
		a.dotEnd, a.dotLast = end, last
		o.mu.unlock()
		a.dotMu.Unlock()
		a.sendDotfilesEnd()
	})
	return tunnel.DotfilesAnswer{Started: true}
}

// dotfilesRun runs the owner's dotfiles again, on their own limit, and
// reports each command before it runs, as a bootstrap step does, each
// message with the run's id. It returns how the run ended, as a message
// with the end of what it printed and as the answer to a probe.
func (a *Agent) dotfilesRun(ctx context.Context, acct gen.AgentAccount, run int64) ([]byte, tunnel.DotfilesAnswer) {
	ctx, cancel := context.WithTimeout(ctx, dotfilesTimeout)
	defer cancel()
	o := a.boot.steps.owner
	secrets, _ := o.maskValues(acct)
	// The output is masked already, and what heads it is masked here,
	// the run's own error among it, before either is cut.
	message := func(status gen.BootstrapStatus, head, tail string) []byte {
		secrets, _ = o.valuesSince(acct, secrets)
		head, tail = keepStart(maskSecrets(head, secrets), maxReportedError), keepEnd(tail, maxStepOutput)
		return fit(tunnel.MaxDotfilesBody, head, tail, func(d string) any {
			return gen.AgentDotfilesMessage{Run: run, Status: status, Detail: &d}
		})
	}
	var res ownerResult
	err := a.homeThere(ctx)
	if err == nil {
		res, err = o.runDotfiles(ctx, acct, func(what string) {
			a.out.sendRaw(tunnel.MessageDotfiles, message(gen.BootstrapStatusStarted, what, ""))
		})
	}
	status, end := gen.BootstrapStatusFailed, []byte(nil)
	switch {
	case err != nil && errors.Is(context.Cause(ctx), errStopping):
		end = message(status, "the dotfiles run was ended: "+errStopping.Error(), "")
	case err != nil:
		end = message(status, "the dotfiles didn't run: "+strings.ReplaceAll(err.Error(), "\n", " "), "")
	case !res.ok():
		end = message(status, res.detail(), res.output)
	default:
		status = gen.BootstrapStatusSucceeded
		end = message(status, res.detail(), res.output)
	}
	return end, tunnel.DotfilesAnswer{Ended: run, Status: string(status)}
}

// sendDotfilesEnd sends the end of a dotfiles run no tunnel took yet: as
// the run ends, or later when the tunnel was down then.
func (a *Agent) sendDotfilesEnd() {
	a.dotMu.Lock()
	defer a.dotMu.Unlock()
	a.flushDotfilesEnd()
}

// flushDotfilesEnd sends the end no tunnel took yet, with dotMu held,
// and reports whether there was one.
func (a *Agent) flushDotfilesEnd() bool {
	if a.dotEnd == nil {
		return false
	}
	if a.out.sendRaw(tunnel.MessageDotfiles, a.dotEnd) {
		a.dotEnd = nil
	}
	return true
}
