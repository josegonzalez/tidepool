package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// How the agent finds the sshd it tells to read its settings again. Its
// pid file isn't enough: sshd may have PidFile none or one of its own,
// and one that is there can be out of date. A SIGHUP ends a process that
// doesn't expect it, and the agent sends it as root, so only a process
// /proc shows to be root's own sshd listener gets one. An sshd the agent
// isn't sure of gets none, and doesn't count as reloaded.

// sshdListener is an sshd that waits for connections.
type sshdListener struct {
	pid, parent int
	// start is when the process started, which tells it from a later one
	// with its pid.
	start string
	// sockets are the sockets it listens on, by inode, with their ports.
	sockets map[string]int
	// conf is what its command line says of the settings it reads.
	conf sshdConfUse
}

// sshdConfUse is whether an sshd reads SSHDConfig.
type sshdConfUse int

const (
	// otherConf is an sshd with other settings.
	otherConf sshdConfUse = iota
	// unknownConf is one whose title was cut before its arguments' end,
	// for want of room: that is what its environment took.
	unknownConf
	ownConf
)

// is reports whether l and o are the same process and it still listens on
// a socket of o's: sshd opens new ones when it reads its settings again.
func (l sshdListener) is(o sshdListener) bool {
	return l.pid == o.pid && l.start == o.start && !l.newSince(o.sockets)
}

// newSince reports whether l listens on none of the sockets.
func (l sshdListener) newSince(sockets map[string]int) bool {
	for inode := range l.sockets {
		if _, ok := sockets[inode]; ok {
			return false
		}
	}
	return true
}

// sshdNamespaces are the namespaces an sshd must share with the agent:
// one in a container on the host, which the host's /proc shows too, has
// others.
var sshdNamespaces = []string{"pid", "mnt", "net", "user"}

// procPath is a file of the process pid in /proc.
func procPath(pid int, name string) string {
	return filepath.Join(procDir, strconv.Itoa(pid), name)
}

// parentOf is a process's parent, from its /proc stat file.
func parentOf(stat []byte) int {
	rest := string(stat)
	if f := strings.Fields(rest[strings.LastIndexByte(rest, ')')+1:]); len(f) > 1 {
		pid, _ := strconv.Atoi(f[1])
		return pid
	}
	return 0
}

// startTime is when a process started, in ticks since the boot, the 22nd
// field of its /proc stat file, and "" when it isn't there. The command's
// name, in parentheses, may hold spaces: the fields after it start with
// the 3rd.
func startTime(stat []byte) string {
	rest := string(stat)
	if i := strings.LastIndexByte(rest, ')'); i >= 0 {
		rest = rest[i+1:]
	}
	fields := strings.Fields(rest)
	if len(fields) < 20 {
		return ""
	}
	return fields[19]
}

// listeners are the TCP sockets that listen in the agent's network
// namespace, by inode, with their addresses.
func (s steps) listeners() map[string]netip.AddrPort {
	out := map[string]netip.AddrPort{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := s.sys.ReadFile(f)
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(b)) {
			// sl local_address rem_address st ... inode, with 0A for
			// a socket that listens.
			w := strings.Fields(line)
			if len(w) < 10 || w[3] != "0A" {
				continue
			}
			if a, ok := parseListener(w[1]); ok {
				out[w[9]] = a
			}
		}
	}
	return out
}

// listeningSockets are the listeners with their ports.
func (s steps) listeningSockets() map[string]int {
	out := map[string]int{}
	for inode, a := range s.listeners() {
		out[inode] = int(a.Port())
	}
	return out
}

// pids are the system's processes, none when the /proc is of another pid
// namespace, whose pids aren't those a signal goes to.
func (s steps) pids() []int {
	if self, err := s.sys.Readlink(procDir + "/self"); err != nil || self != strconv.Itoa(os.Getpid()) {
		return nil
	}
	entries, err := s.sys.ReadDir(procDir)
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, pid)
		}
	}
	return out
}

// sshdListeners are root's own sshd listeners in the agent's namespaces,
// whatever settings they read, given the sockets that listen.
func (s steps) sshdListeners(sockets map[string]int) []sshdListener {
	var all []sshdListener
	for _, pid := range s.pids() {
		if l, ok := s.sshdListener(pid, sockets); ok {
			all = append(all, l)
		}
	}
	// A child that sshd just forked for a connection looks the same until
	// it runs another program or closes the sockets.
	var out []sshdListener
	for _, l := range all {
		if !slices.ContainsFunc(all, func(p sshdListener) bool { return p.pid == l.parent && !l.newSince(p.sockets) }) {
			out = append(out, l)
		}
	}
	return out
}

// sshdListener is the process pid if it is an sshd of root's that
// listens in the agent's namespaces. Its name and title are the process's
// to choose, so they count only besides what the kernel says of it: its
// uids, its program, its namespaces, that it catches SIGHUP, and the
// sockets it listens on. A process sshd runs for a connection has neither
// the handler nor the sockets, except right after sshd forked it
// (sshdListeners).
func (s steps) sshdListener(pid int, sockets map[string]int) (sshdListener, bool) {
	none := sshdListener{}
	if comm, state, ok := procStat(s.sys, pid); !ok || comm != "sshd" || state == "Z" || state == "X" {
		return none, false
	}
	stat, err := s.sys.ReadFile(procPath(pid, "stat"))
	if err != nil {
		return none, false
	}
	l := sshdListener{pid: pid, parent: parentOf(stat), start: startTime(stat)}
	// Its command line comes after its uids: a user can make theirs
	// gigabytes long.
	if l.start == "" || !s.rootsSSHD(pid) || !s.catchesHangup(pid) {
		return none, false
	}
	l.conf = s.sshdConfOf(pid)
	for _, ns := range sshdNamespaces {
		ours, err := s.sys.Readlink(procDir + "/self/ns/" + ns)
		if errors.Is(err, fs.ErrNotExist) {
			// The kernel has none of the kind.
			continue
		}
		if err != nil {
			return none, false
		}
		if theirs, err := s.sys.Readlink(procPath(pid, "ns/"+ns)); err != nil || theirs != ours {
			return none, false
		}
	}
	l.sockets, _ = s.socketsOf(pid, sockets)
	return l, len(l.sockets) > 0
}

// socketsOf are those of the sockets that the process has open, and
// whether its files could be read.
func (s steps) socketsOf(pid int, sockets map[string]int) (map[string]int, bool) {
	fds, err := s.sys.ReadDir(procPath(pid, "fd"))
	if err != nil {
		return nil, false
	}
	out := map[string]int{}
	for _, fd := range fds {
		to, err := s.sys.Readlink(procPath(pid, "fd/"+fd.Name()))
		if err != nil {
			continue
		}
		inode, ok := strings.CutPrefix(strings.TrimSuffix(to, "]"), "socket:[")
		if port, listens := sockets[inode]; ok && listens {
			out[inode] = port
		}
	}
	return out, true
}

// shared reports whether another process than l's own children has a
// socket of l's open, as systemd does for an sshd its socket unit starts.
// Such an sshd keeps the socket when it reads its settings again, so the
// agent couldn't see that it did. Only processes with a uid of root's
// count: a user can't get the socket, and could have a great many files
// open. It also says so when ctx ends first.
func (s steps) shared(ctx context.Context, l sshdListener) bool {
	for _, pid := range s.pids() {
		if ctx.Err() != nil {
			return true
		}
		if p, err := readUIDs(s.sys, pid); pid == l.pid || err != nil || !slices.Contains(p.uids, 0) {
			continue
		}
		held, ok := s.socketsOf(pid, l.sockets)
		if comm, _, _ := procStat(s.sys, pid); !ok && pid == 1 && comm == "systemd" {
			return true
		}
		if len(held) == 0 {
			continue
		}
		if stat, err := s.sys.ReadFile(procPath(pid, "stat")); err == nil && parentOf(stat) != l.pid {
			return true
		}
	}
	return false
}

// rootsOwn reports whether the process has root's uids alone.
func (s steps) rootsOwn(pid int) bool {
	p, err := readUIDs(s.sys, pid)
	return err == nil && slices.Equal(p.uids, []int{0, 0, 0, 0})
}

// rootsSSHD reports whether the process has root's uids alone and runs
// the installed sshd.
func (s steps) rootsSSHD(pid int) bool { return s.rootsOwn(pid) && s.runsSSHD(pid) }

// catchesHangup reports whether the process has a handler for SIGHUP,
// which would end it otherwise.
func (s steps) catchesHangup(pid int) bool {
	b, err := s.sys.ReadFile(procPath(pid, "status"))
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(line, "SigCgt:"); ok {
			caught, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && caught&(1<<(uint(syscall.SIGHUP)-1)) != 0
		}
	}
	return false
}

// runsSSHD reports whether the process runs an sshd in one of binDirs, or
// one that was there before an upgrade replaced it. The first one may be
// a script that runs another.
func (s steps) runsSSHD(pid int) bool {
	exe, err := s.sys.Readlink(procPath(pid, "exe"))
	if err != nil {
		return false
	}
	theirs, err := s.sys.Stat(strings.TrimSuffix(exe, " (deleted)"))
	if err != nil {
		return false
	}
	return slices.ContainsFunc(binDirs, func(dir string) bool {
		ours, err := s.sys.Stat(filepath.Join(dir, "sshd"))
		return err == nil && os.SameFile(theirs, ours)
	})
}

// sshdConfOf is whether an sshd's command line leaves it with SSHDConfig
// and the CA's keys set there. sshd shows it in its title, "sshd:
// /usr/sbin/sshd -D [listener] ...", where the arguments aren't kept
// apart, so each word counts as an option that looks like one: that errs
// toward no.
func (s steps) sshdConfOf(pid int) sshdConfUse {
	b, err := s.sys.ReadFile(procPath(pid, "cmdline"))
	if err != nil {
		return otherConf
	}
	line := strings.ReplaceAll(string(b), "\x00", " ")
	if strings.Contains(strings.ToLower(line), "trustedusercakeys") {
		return otherConf
	}
	words := strings.Fields(line)
	for i, w := range words {
		if !strings.HasPrefix(w, "-") {
			continue
		}
		for j, c := range w {
			if c == 'f' {
				file := w[j+1:]
				if file == "" && i+1 < len(words) {
					file = words[i+1]
				}
				if file != SSHDConfig {
					return otherConf
				}
				break
			}
			// The options whose value may be the rest of the word.
			if strings.ContainsRune("CEbcghkopu", c) {
				break
			}
		}
	}
	if strings.HasPrefix(line, "sshd: ") && !strings.Contains(line, " [listener]") {
		return unknownConf
	}
	return ownConf
}

// sshdAddrs are the addresses sshd's settings have it listen on.
func (s steps) sshdAddrs(ctx context.Context, sshd string) []netip.AddrPort {
	conf, err := s.showSSHD(ctx, sshd)
	if err != nil {
		return nil
	}
	var out []netip.AddrPort
	for line := range strings.Lines(conf) {
		w := strings.Fields(line)
		if len(w) < 2 || !strings.EqualFold(w[0], "ListenAddress") {
			continue
		}
		if a, err := netip.ParseAddrPort(w[1]); err == nil {
			out = append(out, netip.AddrPortFrom(a.Addr().WithZone(""), a.Port()))
		}
	}
	return out
}

// sshdPorts are the ports sshd's settings have it listen on.
func (s steps) sshdPorts(ctx context.Context, sshd string) []int {
	var out []int
	for _, a := range s.sshdAddrs(ctx, sshd) {
		out = append(out, int(a.Port()))
	}
	return out
}

// namedSSHD is the pid of the sshd that one of sshd's usual pid files
// names, or 0. It says that an sshd runs, not that it may be signalled
// (findSSHD). A pid counts only while /proc says it is root's and runs
// the installed sshd, or one from elsewhere that listens, since a
// container's stopped sshd leaves its pid file behind and a restarted
// container reuses its pids.
func (s steps) namedSSHD() int {
	for _, f := range sshdPIDFiles {
		b, err := s.sys.ReadFile(f)
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || pid <= 1 {
			continue
		}
		if comm, state, ok := procStat(s.sys, pid); !ok || comm != "sshd" || state == "Z" || state == "X" || !s.rootsOwn(pid) {
			continue
		}
		if s.runsSSHD(pid) {
			return pid
		}
		if held, _ := s.socketsOf(pid, s.listeningSockets()); len(held) > 0 {
			return pid
		}
	}
	return 0
}

// seeSSHD is the listeners on a port that sshd's settings name (on), the
// one that sshd's usual pid files name (named), and whether an sshd runs
// that may be the machine's: any of these.
func (s steps) seeSSHD(ctx context.Context) (on, named []sshdListener, runs bool) {
	pid := s.namedSSHD()
	runs = pid != 0
	all := s.sshdListeners(s.listeningSockets())
	sshd, err := s.sys.LookPath("sshd")
	if len(all) == 0 || err != nil {
		return nil, nil, runs
	}
	ports := s.sshdPorts(ctx, sshd)
	for _, l := range all {
		if l.pid == pid {
			named = append(named, l)
		}
		if slices.ContainsFunc(slices.Collect(maps.Values(l.sockets)), func(p int) bool { return slices.Contains(ports, p) }) {
			on = append(on, l)
		}
	}
	return on, named, runs || len(on) > 0
}

// findSSHD finds the sshd to tell to read the machine's settings: the one
// listener that reads them on a port they name, or, when there is none,
// the one sshd's usual pid files name, as one started with -p. When
// several listen on those ports, or another process has the sshd's
// sockets too, the agent isn't sure and finds none. runs says whether it
// saw an sshd that may be the machine's.
//
// An ordinary server's sshd whose title was cut counts when a pid file
// names it: whoever set the server up means that one. On a registered
// host it doesn't, since the agent would say that it trusts the SSH CA,
// and it may read other settings.
func (s steps) findSSHD(ctx context.Context) (l sshdListener, sure, runs bool) {
	on, named, runs := s.seeSSHD(ctx)
	other := func(l sshdListener) bool {
		cut := l.conf == unknownConf && s.sup != nil && slices.ContainsFunc(named, func(n sshdListener) bool { return n.pid == l.pid })
		return l.conf != ownConf && !cut
	}
	found := slices.DeleteFunc(on, other)
	if len(found) == 0 {
		found = slices.DeleteFunc(slices.Clone(named), other)
	}
	if len(found) != 1 || s.shared(ctx, found[0]) {
		return sshdListener{}, false, runs
	}
	return found[0], true, runs
}

// sshdToldName is a file in the state directory that says which sshd has
// read the settings, or was told to and didn't listen again in time, so
// it isn't told once more at every try. It goes when the settings change
// (dropTold).
const sshdToldName = "sshd-told"

// sshdToldNote is what sshdToldName holds: every socket that listened
// when it was made, by inode, the boot they are of, and the settings then
// (settingsStamp). An sshd without any of these sockets opened its own
// after that, and so has read the settings, whatever process it is by
// then. So has one with a socket in Read. Told are the sockets of each
// sshd that was told to and may still do it: another one that listened
// all along still has to be told. Lost are the addresses that sshd had
// before it was told, or, once it has read the settings, those it didn't
// get back.
type sshdToldNote struct {
	Boot     string         `json:"boot"`
	Settings string         `json:"settings"`
	Sockets  map[string]int `json:"sockets"`
	Told     map[string]int `json:"told,omitempty"`
	Read     map[string]int `json:"read,omitempty"`
	Lost     []string       `json:"lost,omitempty"`
}

// read reports whether l has read the settings the note is of, in the
// boot it is asked in.
func (n sshdToldNote) read(l sshdListener, boot string) bool {
	return len(l.sockets) > 0 && (n.Boot != boot || l.newSince(n.Sockets) || !l.newSince(n.Read))
}

// lost are the addresses that an sshd which has read some settings
// didn't get back; those of one that was told say nothing of another's.
func (n sshdToldNote) lost() []string {
	if len(n.Told) > 0 {
		return nil
	}
	return n.Lost
}

// told is the note, if there is one of the settings as they are.
func (s steps) told() (sshdToldNote, bool) {
	n, ok := s.anyNote()
	return n, ok && n.Settings == s.settingsStamp()
}

// anyNote is the note, also of other settings.
func (s steps) anyNote() (n sshdToldNote, ok bool) {
	b, err := os.ReadFile(filepath.Join(s.stateDir, sshdToldName))
	return n, err == nil && json.Unmarshal(b, &n) == nil
}

// note is told's, or a new one that says who listens now, so that an sshd
// which starts over later is known to have read the settings. Addresses
// that an sshd lost stay in it.
func (s steps) note() (sshdToldNote, error) {
	if n, ok := s.told(); ok {
		return n, nil
	}
	old, _ := s.anyNote()
	n := sshdToldNote{Boot: s.bootID(), Settings: s.settingsStamp(), Sockets: s.listeningSockets(), Lost: old.lost()}
	return n, s.noteTold(n)
}

// unanswered reports whether an sshd was told to read the settings and
// hasn't started over, so it may still. It won't when it is gone: none of
// its sockets listen any more, as while it starts over, and no sshd runs.
func (s steps) unanswered() bool {
	n, ok := s.told()
	if !ok || len(n.Told) == 0 || n.Boot != s.bootID() {
		return false
	}
	for inode := range s.listeningSockets() {
		if _, ok := n.Told[inode]; ok {
			return true
		}
	}
	return slices.ContainsFunc(s.pids(), s.runsSSHD)
}

// noteTold keeps n, of this boot.
func (s steps) noteTold(n sshdToldNote) error {
	n.Boot = s.bootID()
	return s.writeNote(n)
}

func (s steps) writeNote(n sshdToldNote) error {
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return err
	}
	return writeFile(s.stateDir, sshdToldName, b)
}

// dropTold forgets the sshd that was told, since it was told of other
// settings than those about to be there, or has read them.
func (s steps) dropTold() error {
	if n, ok := s.anyNote(); ok && len(n.lost()) > 0 {
		return s.noteTold(sshdToldNote{Lost: n.Lost})
	}
	if err := os.Remove(filepath.Join(s.stateDir, sshdToldName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// startedAgain finds l, which had the addresses had and was told to start
// over when the sockets before listened, by its new sockets; it has none
// when it doesn't listen yet, or any more. Another sshd that starts
// meanwhile isn't l, however many sockets it has: while l's process is
// there, only that counts. Once it is gone, l may go on in another, which
// has the same arguments, and of those with an address that l had or its
// settings name, it is the one with all of them, or else with the most.
func (s steps) startedAgain(l sshdListener, before map[string]int, had []string, names func() []string) sshdListener {
	// Before the listeners, so that a process that goes on in another in
	// between isn't missed for more than this try.
	stat, err := s.sys.ReadFile(procPath(l.pid, "stat"))
	_, state, ok := procStat(s.sys, l.pid)
	runs := err == nil && startTime(stat) == l.start && ok && state != "Z" && state != "X"
	found := s.sshdListeners(s.listeningSockets())
	if runs {
		for _, o := range found {
			if o.pid == l.pid && o.start == l.start && o.newSince(before) {
				return o
			}
		}
		return sshdListener{}
	}
	found = slices.DeleteFunc(found, func(o sshdListener) bool { return !o.newSince(before) || o.conf == otherConf })
	if len(found) == 0 {
		return sshdListener{}
	}
	want := slices.Concat(had, names())
	slices.Sort(want)
	want = slices.Compact(want)
	var best sshdListener
	most := 0
	for _, o := range found {
		n := len(want) - len(s.lacks(want, o.sockets))
		if n > 0 && s.hasAll(o.sockets, had, names) {
			return o
		}
		if n > most {
			best, most = o, n
		}
	}
	return best
}

// hangUpSSHD has the sshd that findSSHD finds read its settings again,
// with a SIGHUP, unless it has already, and waits until it listens again.
// It says so when sshd did, or had, and otherwise whether an sshd runs
// that may not have read them. It is errOpenPort when a user could take
// sshd's port meanwhile, and a lostAddrsError when one did.
// sshd starts over in the same process, or in another where it makes
// itself a daemon again, as on Alpine, with new sockets either way.
func (s steps) hangUpSSHD(ctx context.Context) (did string, runs bool, err error) {
	if s.sup != nil {
		// sshd has no pid file until it listens again, and the
		// supervisor mustn't start another meanwhile.
		s.sup.mu.Lock()
		defer s.sup.mu.Unlock()
	}
	n, err := s.note()
	if err != nil {
		return "", true, err
	}
	l, sure, runs := s.findSSHD(ctx)
	if err := ctx.Err(); err != nil {
		return "", runs, err
	}
	if !sure {
		return "", runs, nil
	}
	had := n.lost()
	var free []string
	if n.read(l, s.bootID()) {
		if free, err = s.checkRead(ctx, l, n); len(free) == 0 {
			return knownSSHD, true, err
		}
		had = n.Lost
	} else if !l.newSince(n.Told) {
		return "", true, nil
	}
	if err := s.keepPorts(ctx, s.portsOf(ctx, l.sockets)); len(free) > 0 && err != nil {
		return knownSSHD, true, s.keepRead(ctx, l, n, free)
	} else if err != nil {
		return "", true, err
	}
	told := sshdToldNote{Settings: s.settingsStamp(), Told: maps.Clone(l.sockets)}
	maps.Copy(told.Told, n.Told)
	sent := false
	var noted, changed error
	err = s.sys.SignalIf(l.pid, syscall.SIGHUP, func() bool {
		told.Sockets = s.listeningSockets()
		now, ok := s.sshdListener(l.pid, told.Sockets)
		sent = ok && now.is(l) && now.conf == l.conf && ctx.Err() == nil
		if s.approved != "" && sent {
			changed = s.mayRead(s.settingsStamp())
			sent = changed == nil
		}
		if sent {
			had = append(s.addrsOf(now.sockets), had...)
			told.Lost = had
			// Before the signal, for the agent that starts after this one
			// was killed or upgraded meanwhile.
			noted = s.noteTold(told)
		}
		return sent && noted == nil
	})
	if noted != nil {
		return "", true, noted
	}
	if err != nil {
		err = errors.Join(err, s.writeNote(n))
		return "", true, fmt.Errorf("sshd runs (pid %d) but the agent can't signal it to read its settings: %w", l.pid, err)
	}
	if !sent {
		return "", true, cmp.Or(changed, ctx.Err())
	}
	// sshd binds one address after the other.
	var now sshdListener
	names := s.namedAddrs(ctx)
	all := s.await(ctx, func() bool {
		now = s.startedAgain(l, told.Sockets, had, names)
		return len(now.sockets) > 0 && s.hasAll(now.sockets, had, names)
	})
	if err := ctx.Err(); err != nil && !all {
		return "", true, err
	}
	if len(now.sockets) > 0 {
		return reloadedSSHD, true, s.startedOver(ctx, told.Settings, now, had, free)
	}
	// It may have ended.
	_, _, runs = s.findSSHD(ctx)
	return "", runs, nil
}
