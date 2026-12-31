package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// sshd closes its sockets when it starts over to read its settings, and
// goes on without an address it can't have again, or ends when it gets
// none. Where users may bind its port, one who keeps trying gets it. So
// the agent has sshd start over only when it has to (sshdToldNote.read)
// and when users are kept off its ports (keepPorts), and then checks that
// sshd has every address it had (lostAddrs).

// portStartFile holds the first port that needs no privileges, and
// defaultPortStart is what it is on a kernel without the file.
const (
	portStartFile    = "/proc/sys/net/ipv4/ip_unprivileged_port_start"
	defaultPortStart = 1024
)

// firstUserUID is the first uid of a server's users; those below are of
// the system's services. nobody's and those systemd makes up for a
// service are above it, and count as users': such a service can be taken
// over too.
const firstUserUID = 1000

// In the state folder: sshdLimitName holds the limit the agent raised
// (raisedLimit), and sshdFirstName is there from the start of a server's
// first sshd step until one succeeded (firstStep).
const (
	sshdLimitName = "sshd-port-limit"
	sshdFirstName = "sshd-first-step"
)

// openPort is how errOpenPort starts.
const openPort = "couldn't tell sshd to read its settings: users may bind its port, so one of them could take it while sshd starts over"

// errOpenPort is that sshd wasn't told to read its settings, since a user
// could take its port meanwhile: on a server the one whose process it
// names.
type errOpenPort struct{ user string }

func (e errOpenPort) Error() string {
	if e.user == "" {
		return openPort
	}
	return openPort + ", and " + e.user + " runs; the agent does it once no user's processes run, and restarting the server does it too"
}

// openPortError is errUnseen for a registered host whose sshd has a port
// that users may bind.
type openPortError struct{}

func (openPortError) Error() string {
	return "sshd's settings trust the SSH CA, but the agent didn't have sshd read them: users may bind its port, so one of them could take it while sshd starts over, and leave the host without sshd; " + byHandFirst + "reload sshd yourself, and check that it still listens on every address"
}

func (openPortError) Is(target error) bool { return target == errUnseen }

// lostAddrsError is that sshd read its settings, but doesn't have all its
// addresses since. For a registered host it is errUnseen: the agent goes
// on trying. away are those that aren't the machine's any more, such as a
// VPN's, free those that sshd could have again, and taken the others.
type lostAddrsError struct{ taken, away, free []string }

func (e lostAddrsError) Error() string {
	var out []string
	if len(e.taken) > 0 {
		out = append(out, "sshd started over to read its settings, but another process took "+strings.Join(e.taken, " and ")+
			" meanwhile, so a login there may reach that process and not sshd; find it with ss -ltnp and end it, and the agent has sshd listen there again")
	}
	if len(e.away) > 0 {
		out = append(out, "sshd no longer listens on "+strings.Join(e.away, " and ")+
			", as the machine doesn't have that address now; the agent has sshd listen there again once it does, or take it out of sshd's settings")
	}
	if len(e.free) > 0 {
		out = append(out, "sshd no longer listens on "+strings.Join(e.free, " and ")+
			", and nothing else does; the agent has sshd start over to listen there again when no user could take its port meanwhile")
	}
	return strings.Join(out, "; ")
}

func (lostAddrsError) Is(target error) bool { return target == errUnseen }

// portStart is the first port users may bind, 0 when the agent can't
// tell.
func (s steps) portStart() int {
	b, err := s.sys.ReadFile(portStartFile)
	if errors.Is(err, fs.ErrNotExist) {
		return defaultPortStart
	}
	start, aerr := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || aerr != nil {
		return 0
	}
	return start
}

// keepPorts is nil when sshd can start over without a user taking one of
// its ports, and errOpenPort otherwise. On a registered host that is so
// only when users may bind none of them. On Tidepool's own servers the
// agent otherwise keeps users off the ports until sshd has started over
// (lowerLimit). Where it can't, as in a container whose /proc/sys is
// read-only, it goes on during the server's first sshd step, before
// Tidepool let anyone in, and later only while no user's processes run.
// That is the next best thing: a user may log in right after.
func (s steps) keepPorts(ctx context.Context, ports []int) error {
	start := s.portStart()
	if len(ports) > 0 && slices.Max(ports) < start {
		return nil
	}
	if s.sup == nil {
		return errOpenPort{}
	}
	if len(ports) > 0 && s.raiseLimit(ctx, start, slices.Max(ports)+1) || s.firstStep() {
		return nil
	}
	if user := s.userRuns(); user != "" {
		return errOpenPort{user}
	}
	return nil
}

// raisedLimit is what sshdLimitName holds: the first port users might
// bind before the agent raised it, and since, in the boot it is of.
type raisedLimit struct {
	Boot   string `json:"boot"`
	Old    int    `json:"old"`
	Raised int    `json:"raised"`
}

// limit is what the agent raised the limit from and to, if it did.
func (s steps) limit() (raisedLimit, bool) {
	var l raisedLimit
	b, err := os.ReadFile(filepath.Join(s.stateDir, sshdLimitName))
	return l, err == nil && json.Unmarshal(b, &l) == nil && l.Boot == s.bootID()
}

// raiseLimit raises the first port users may bind from start to raised,
// and reports whether it did. It keeps the old one first, so an agent
// that starts after this one was killed can put it back.
func (s steps) raiseLimit(ctx context.Context, start, raised int) bool {
	l, had := s.limit()
	if !had || l.Raised != start {
		had, l = false, raisedLimit{Boot: s.bootID(), Old: start}
	}
	l.Raised = raised
	b, err := json.Marshal(l)
	if err == nil {
		err = os.MkdirAll(s.stateDir, 0o700)
	}
	if err == nil {
		err = writeFile(s.stateDir, sshdLimitName, b)
	}
	if err != nil {
		return false
	}
	if !s.setPortStart(ctx, raised) {
		if !had {
			_ = os.Remove(filepath.Join(s.stateDir, sshdLimitName))
		}
		return false
	}
	return true
}

// lowerLimit puts back the limit that raiseLimit raised, unless someone
// set another since. It stays raised while an sshd that was told hasn't
// started over, which it may still do. The supervisor's lock is held.
func (s steps) lowerLimit(ctx context.Context) {
	l, ok := s.limit()
	if ok && s.unanswered() {
		return
	}
	if ok && s.portStart() == l.Raised && !s.setPortStart(context.WithoutCancel(ctx), l.Old) {
		return
	}
	_ = os.Remove(filepath.Join(s.stateDir, sshdLimitName))
}

// setPortStart sets the first port users may bind, and reports whether it
// did.
func (s steps) setPortStart(ctx context.Context, start int) bool {
	// WriteFile would put a new file in its place.
	err := s.sys.Run(ctx, io.Discard, "/bin/sh", "-c", fmt.Sprintf("echo %d > %s", start, portStartFile))
	return err == nil && s.portStart() == start
}

// userRuns names a process with a user's uid, "" for none, or says that
// the agent can't tell.
func (s steps) userRuns() string {
	pids := s.pids()
	if len(pids) == 0 {
		return "a process the agent can't see"
	}
	for _, pid := range pids {
		p, err := readUIDs(s.sys, pid)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			return fmt.Sprintf("process %d, whose user the agent can't read,", pid)
		}
		if i := slices.IndexFunc(p.uids, func(uid int) bool { return uid >= firstUserUID }); i >= 0 {
			comm, _, _ := procStat(s.sys, pid)
			return fmt.Sprintf("%q (process %d of uid %d)", comm, pid, p.uids[i])
		}
	}
	return ""
}

// noAccounts reports whether Tidepool made no account yet, which the
// steps after the sshd step do: none has principals.
func (s steps) noAccounts() bool {
	entries, err := s.sys.ReadDir(PrincipalsDir)
	return len(entries) == 0 && (err == nil || errors.Is(err, fs.ErrNotExist))
}

// firstStep reports whether no sshd step of the server succeeded yet, so
// Tidepool let nobody in. It takes a note that says so, and none that
// says otherwise: a machine that lost its notes, or has those of another
// server it is a copy of, doesn't count.
func (s steps) firstStep() bool {
	_, err := os.Stat(filepath.Join(s.stateDir, sshdFirstName))
	_, derr := os.Stat(filepath.Join(s.stateDir, sshdConfigured))
	return err == nil && errors.Is(derr, fs.ErrNotExist) && s.noAccounts()
}

// beginStep notes the server's first sshd step before it changes
// anything: nothing of an earlier one is there.
func (s steps) beginStep() error {
	if _, err := os.Stat(filepath.Join(s.stateDir, sshdConfigured)); !errors.Is(err, fs.ErrNotExist) || !s.noAccounts() {
		return nil
	}
	if conf, err := s.sys.ReadFile(SSHDConfig); err == nil && bytes.Contains(conf, []byte(sshdBlockBegin)) {
		return nil
	}
	for _, f := range []string{SSHCAFile, SSHDDropIn} {
		if _, err := s.sys.Stat(f); !errors.Is(err, fs.ErrNotExist) {
			return nil
		}
	}
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return err
	}
	return writeFile(s.stateDir, sshdFirstName, nil)
}

// endFirstStep ends the server's first sshd step, which succeeded: the
// next steps let people in.
func (s steps) endFirstStep() error {
	if err := os.Remove(filepath.Join(s.stateDir, sshdFirstName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// portsOf are the ports of sockets and those that sshd's settings name,
// which it has once it has read them.
func (s steps) portsOf(ctx context.Context, sockets map[string]int) []int {
	ports := slices.Collect(maps.Values(sockets))
	if sshd, err := s.sys.LookPath("sshd"); err == nil {
		ports = append(ports, s.sshdPorts(ctx, sshd)...)
	}
	return ports
}

// settingsStamp says which files sshd's settings are in, also those they
// include, and when each was last changed, moved or put in place, by its
// inode's change time, which nobody can set. The folders of included files
// are in it too, so it also changes for a file that came and went, and so
// are the symbolic links on the way to each, which may have led elsewhere.
func (s steps) settingsStamp() string {
	var out strings.Builder
	var found sshdConf
	conf, _, err := s.readSSHDConfig()
	if err == nil {
		err = s.scanSSHD(conf, &found, false, 0)
	}
	if err != nil {
		_, _ = fmt.Fprintln(&out, err)
	}
	add := func(f string, fi fs.FileInfo, err error) {
		if err != nil {
			return
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			_, _ = fmt.Fprintf(&out, "%s %d %d\n", f, st.Ino, changeTime(st).UnixNano())
		}
	}
	for _, f := range slices.Concat([]string{SSHDConfig, SSHDDropIn}, found.files, found.dirs) {
		for _, l := range s.linksTo(f) {
			fi, err := s.sys.Lstat(l)
			add(l, fi, err)
		}
		fi, err := s.sys.Stat(f)
		add(f, fi, err)
	}
	return out.String()
}

// maxLinks bounds the symbolic links linksTo follows, as Linux does.
const maxLinks = 40

// linksTo are the symbolic links that lead to p, in every part of its path
// and of theirs.
func (s steps) linksTo(p string) []string {
	var out []string
	at, rest := "/", strings.Split(strings.Trim(filepath.Clean(p), "/"), "/")
	for len(rest) > 0 {
		next := filepath.Join(at, rest[0])
		rest = rest[1:]
		to, err := s.sys.Readlink(next)
		if err != nil {
			at = next
			continue
		}
		if out = append(out, next); len(out) == maxLinks {
			break
		}
		if filepath.IsAbs(to) {
			at = "/"
		}
		// Not cleaned: ".." is that of where a link before it leads.
		rest = slices.Concat(strings.FieldsFunc(to, func(r rune) bool { return r == '/' }), rest)
	}
	return out
}

// addrsOf are the addresses that sockets listen on, as sshd -T writes
// them.
func (s steps) addrsOf(sockets map[string]int) []string {
	var out []string
	for inode, a := range s.listeners() {
		if _, ok := sockets[inode]; ok {
			out = append(out, a.String())
		}
	}
	slices.Sort(out)
	return out
}

// parseListener reads an address of /proc/net/tcp or tcp6: its bytes, as
// words in the machine's order, and its port, in hexadecimal.
func parseListener(v string) (netip.AddrPort, bool) {
	ip, port, _ := strings.Cut(v, ":")
	b, err := hex.DecodeString(ip)
	n, perr := strconv.ParseUint(port, 16, 16)
	if err != nil || perr != nil || len(b)%4 != 0 {
		return netip.AddrPort{}, false
	}
	for w := range slices.Chunk(b, 4) {
		binary.NativeEndian.PutUint32(w, binary.BigEndian.Uint32(w))
	}
	a, ok := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(a, uint16(n)), ok
}

// lostAddrs are the addresses of want, which sshd had, that an sshd with
// these sockets doesn't have, unless its settings don't name them any
// more. An sshd that had none its settings name got its own from its
// command line.
func (s steps) lostAddrs(ctx context.Context, sockets map[string]int, want []string) []string {
	return s.lostOf(sockets, want, s.namedAddrs(ctx))
}

// namedAddrs are the addresses that sshd's settings name, read once, when
// they are first asked for: sshd -T takes a while, and a wait
// checks sshd again and again.
func (s steps) namedAddrs(ctx context.Context) func() []string {
	return sync.OnceValue(func() []string {
		sshd, err := s.sys.LookPath("sshd")
		if err != nil {
			return nil
		}
		var out []string
		for _, a := range s.sshdAddrs(ctx, sshd) {
			out = append(out, a.String())
		}
		return out
	})
}

// lostOf is lostAddrs with the addresses that sshd's settings name.
func (s steps) lostOf(sockets map[string]int, want []string, names func() []string) []string {
	lost := s.lacks(want, sockets)
	if len(lost) == 0 {
		return nil
	}
	named := names()
	if len(named) > 0 && len(s.lacks(named, sockets)) == 0 {
		return nil
	}
	isNamed := func(a string) bool { return slices.Contains(named, a) }
	if slices.ContainsFunc(want, isNamed) {
		lost = slices.DeleteFunc(lost, func(a string) bool { return !isNamed(a) })
	}
	return lost
}

// checkRead is for an sshd that has read its settings, by the note n: nil
// when it has every address, and otherwise a lostAddrsError, and whether
// which of them can be had again, by starting over.
func (s steps) checkRead(ctx context.Context, l sshdListener, n sshdToldNote) (free []string, err error) {
	if len(n.Lost) == 0 && len(n.Told) == 0 {
		return nil, nil
	}
	lost := s.lostAddrs(ctx, l.sockets, n.Lost)
	if len(lost) == 0 {
		return nil, s.noteRead(n.Settings, l, nil)
	}
	if err := s.noteRead(n.Settings, l, lost); err != nil {
		return nil, err
	}
	e := s.lostError(lost, l.sockets)
	return e.free, e
}

// keepRead is for an sshd that has read its settings and can't start over
// now to have the addresses in free again (keepPorts). On a registered
// host they aren't expected of it any more: users could always take its
// port, and only an admin has it start over. On a server the agent tries
// again.
func (s steps) keepRead(ctx context.Context, l sshdListener, n sshdToldNote, free []string) error {
	lost := s.lostAddrs(ctx, l.sockets, n.Lost)
	if s.sup == nil {
		lost = slices.DeleteFunc(lost, func(a string) bool { return slices.Contains(free, a) })
	}
	if len(lost) == 0 {
		return s.noteRead(n.Settings, l, nil)
	}
	return s.lostError(lost, l.sockets)
}

// blocks reports whether a listener on a keeps another from b: they have
// the same port, and the same address or one of them is every address. An
// IPv6 socket may have the IPv4 addresses too, which /proc doesn't say.
func blocks(a, b netip.AddrPort) bool {
	x, y := a.Addr().Unmap(), b.Addr().Unmap()
	if a.Port() != b.Port() {
		return false
	}
	if x.Is4() != y.Is4() {
		return x == netip.IPv6Unspecified() || y == netip.IPv6Unspecified()
	}
	return x == y || x.IsUnspecified() || y.IsUnspecified()
}

// blockers reports whether sshd's own sockets keep it from the address,
// as when its settings name 0.0.0.0 and 127.0.0.1, whether one of them has
// the address in it, and whether another process's listener keeps it from
// it. sshd's IPv6 sockets never have the IPv4 addresses, and nor does
// another's when sshd listens on an IPv4 one: the kernel allows only one of
// the two.
func (s steps) blockers(addr string, sockets map[string]int) (own, has, other bool) {
	a, err := netip.ParseAddrPort(addr)
	if err != nil {
		return false, false, false
	}
	otherFamily := false
	for inode, l := range s.listeners() {
		_, ours := sockets[inode]
		same := l.Addr().Unmap().Is4() == a.Addr().Is4()
		switch {
		case !blocks(l, a):
		case ours && same:
			own = true
			has = has || l.Addr() == a.Addr() || l.Addr().IsUnspecified()
		case !ours && same:
			other = true
		case !ours:
			otherFamily = true
		}
	}
	return own, has, other || otherFamily && !own
}

// ownDoing reports whether only sshd's own sockets keep it from the
// address: of two that overlap in its settings it binds one.
func (s steps) ownDoing(addr string, sockets map[string]int) bool {
	own, _, other := s.blockers(addr, sockets)
	return own && !other
}

// lostError is the lostAddrsError for the addresses that an sshd with
// these sockets lost. One that another process had, and that only its own
// sockets keep it from now, is free: it may have it when it starts over.
func (s steps) lostError(lost []string, sockets map[string]int) lostAddrsError {
	var e lostAddrsError
	for _, a := range lost {
		switch err := s.sys.CanListen(a); {
		case err == nil, errors.Is(err, syscall.EADDRINUSE) && s.ownDoing(a, sockets):
			e.free = append(e.free, a)
		case errors.Is(err, syscall.EADDRNOTAVAIL):
			e.away = append(e.away, a)
		default:
			e.taken = append(e.taken, a)
		}
	}
	return e
}

// hasAll reports whether an sshd with these sockets has every address of
// want that the machine has (lostAddrs). It leaves sshd's ports alone,
// which sshd may be about to bind.
func (s steps) hasAll(sockets map[string]int, want []string, names func() []string) bool {
	return !slices.ContainsFunc(s.lostOf(sockets, want, names), func(a string) bool {
		host, _, _ := net.SplitHostPort(a)
		return !s.ownDoing(a, sockets) && !errors.Is(s.sys.CanListen(net.JoinHostPort(host, "0")), syscall.EADDRNOTAVAIL)
	})
}

// noteTaken keeps, in the note n made before the sshd with the pid was
// started, the addresses its settings name and another process has: sshd
// goes on without them and only its log says so.
func (s steps) noteTaken(ctx context.Context, sshd string, pid int, n sshdToldNote) error {
	held, _ := s.socketsOf(pid, s.listeningSockets())
	if len(held) == 0 {
		return nil
	}
	var named []string
	for _, a := range s.sshdAddrs(ctx, sshd) {
		// Only one in use: a machine may be without IPv6.
		if errors.Is(s.sys.CanListen(a.String()), syscall.EADDRINUSE) {
			named = append(named, a.String())
		}
	}
	taken := s.lostError(s.lacks(named, held), held).taken
	if len(taken) == 0 {
		return nil
	}
	lost := append(s.lostAddrs(ctx, held, n.Lost), taken...)
	slices.Sort(lost)
	return s.noteRead(n.Settings, sshdListener{sockets: held}, slices.Compact(lost))
}

// lacks are the addresses of in that an sshd with these sockets doesn't
// have. One within a socket of its own, as 127.0.0.1 is within 0.0.0.0, it
// has, unless another process listens there.
func (s steps) lacks(in []string, sockets map[string]int) []string {
	return slices.DeleteFunc(slices.Clone(in), func(a string) bool {
		_, has, other := s.blockers(a, sockets)
		return slices.Contains(s.addrsOf(sockets), a) || has && !other
	})
}

// startedLost is checkRead for the sshd the agent started, after one that
// ended as it was told to read its settings.
func (s steps) startedLost(ctx context.Context) error {
	n, ok := s.told()
	_, named, _ := s.seeSSHD(ctx)
	if !ok || len(named) != 1 || !n.read(named[0], s.bootID()) {
		return nil
	}
	_, err := s.checkRead(ctx, named[0], n)
	return err
}

// noteRead keeps that l has read the settings as they were at the stamp,
// and which addresses it lost doing so.
func (s steps) noteRead(settings string, l sshdListener, lost []string) error {
	return s.noteTold(sshdToldNote{Settings: settings, Sockets: s.listeningSockets(), Read: l.sockets, Lost: lost})
}

// startedOver notes that l, which had the addresses had, started over and
// read the settings as they were at the stamp, and fails when it lost
// some of them. One that was free before and still is, of those in free,
// is no longer sshd's: it could have had it, as one that someone started
// on another port could, and so isn't expected of it any more.
func (s steps) startedOver(ctx context.Context, settings string, l sshdListener, had, free []string) error {
	lost := s.lostAddrs(ctx, l.sockets, had)
	still := s.lostError(free, l.sockets).free
	lost = slices.DeleteFunc(lost, func(a string) bool { return s.ownDoing(a, l.sockets) || slices.Contains(still, a) })
	if err := s.noteRead(settings, l, lost); err != nil {
		return err
	}
	if len(lost) > 0 {
		return s.lostError(lost, l.sockets)
	}
	return nil
}

// reloadUnits has systemd reload sshd's active units, unless they have
// read their settings, and says what it did, "" when there is none.
func (s steps) reloadUnits(ctx context.Context, systemctl string) (string, reloadState, error) {
	if s.sup != nil {
		s.sup.mu.Lock()
		defer s.sup.mu.Unlock()
	}
	did, state := "", sshdStopped
	for _, unit := range []string{"ssh.service", "sshd.service"} {
		if !s.unitActive(ctx, systemctl, unit) {
			continue
		}
		d, st, err := s.reloadUnit(ctx, systemctl, unit)
		if err != nil || st == sshdUntold {
			return d, st, err
		}
		// Both may name the same unit.
		if st == sshdTold && did != reloadedSSHD {
			did, state = d, st
		}
	}
	return did, state, nil
}

// reloadUnit is reloadUnits for one active unit.
func (s steps) reloadUnit(ctx context.Context, systemctl, unit string) (string, reloadState, error) {
	n, err := s.note()
	if err != nil {
		return "", sshdUntold, err
	}
	l := s.unitSSHD(ctx, systemctl, unit)
	had := append(s.addrsOf(l.sockets), n.lost()...)
	var free []string
	if n.read(l, s.bootID()) {
		if free, err = s.checkRead(ctx, l, n); len(free) == 0 {
			return knownSSHD, sshdTold, err
		}
		had = append(had, n.Lost...)
	}
	// systemd keeps the port of an sshd that its socket unit started,
	// which then has no gap and no new sockets either.
	held, _ := s.socketsOf(1, l.sockets)
	kept := len(l.sockets) > 0 && len(held) == len(l.sockets)
	if !kept {
		if err := s.keepPorts(ctx, s.portsOf(ctx, l.sockets)); len(free) > 0 && err != nil {
			return knownSSHD, sshdTold, s.keepRead(ctx, l, n, free)
		} else if err != nil {
			return err.Error(), sshdUntold, nil
		}
	}
	settings, before := s.settingsStamp(), s.listeningSockets()
	if err := s.mayRead(settings); err != nil {
		return "", sshdUntold, err
	}
	if !kept && len(l.sockets) > 0 {
		// Before the reload, as in hangUpSSHD.
		if err := s.noteTold(sshdToldNote{Settings: settings, Sockets: before, Told: l.sockets, Lost: had}); err != nil {
			return "", sshdUntold, err
		}
	}
	// systemctl also succeeds for a unit that isn't active, which it
	// leaves as it is.
	if s.sys.Run(ctx, io.Discard, systemctl, "try-reload-or-restart", unit) != nil || !s.unitActive(ctx, systemctl, unit) {
		return "", sshdStopped, s.writeNote(n)
	}
	if len(l.sockets) == 0 {
		return reloadedSSHD, sshdTold, nil
	}
	now, names := l, s.namedAddrs(ctx)
	// systemctl may return before sshd listens again, on one address after
	// the other.
	if !kept && !s.await(ctx, func() bool {
		now = s.unitSSHD(ctx, systemctl, unit)
		return len(now.sockets) > 0 && now.newSince(before) && s.hasAll(now.sockets, had, names)
	}) {
		if err := ctx.Err(); err != nil {
			return "", sshdUntold, err
		}
		if len(now.sockets) == 0 || !now.newSince(before) {
			return "couldn't tell sshd to read its settings: " + unit + " didn't listen again after systemd reloaded it", sshdUntold, nil
		}
	}
	return reloadedSSHD, sshdTold, s.startedOver(ctx, settings, now, had, free)
}

// startsForLogins reports whether systemd starts sshd for a login: an
// active socket unit is for sshd, and nothing but systemd listens on the
// ports of sshd's settings.
func (s steps) startsForLogins(ctx context.Context, systemctl string) bool {
	if !slices.ContainsFunc([]string{"ssh.socket", "sshd.socket"}, func(socket string) bool {
		if !s.unitActive(ctx, systemctl, socket) {
			return false
		}
		out := newTail(maxStepOutput)
		if s.sys.Run(ctx, out, systemctl, "show", "--property=Accept,Triggers", socket) != nil {
			return false
		}
		// With Accept=yes it starts the service of its own name for each
		// connection.
		w := strings.FieldsFunc(out.String(), func(r rune) bool { return r == '=' || r == ' ' || r == '\n' })
		return strings.Contains(out.String(), "Accept=yes") || slices.Contains(w, "ssh.service") || slices.Contains(w, "sshd.service")
	}) {
		return false
	}
	all := s.listeningSockets()
	ports := s.portsOf(ctx, nil)
	maps.DeleteFunc(all, func(_ string, port int) bool { return !slices.Contains(ports, port) })
	held, _ := s.socketsOf(1, all)
	return len(held) == len(all)
}

// unitSSHD is the sshd of a systemd unit with the sockets it listens on:
// those of the unit's main process, or, when systemd names none, the ones
// on the ports of sshd's settings. The unit may have namespaces of its
// own, which sshdListener leaves out.
func (s steps) unitSSHD(ctx context.Context, systemctl, unit string) sshdListener {
	all := s.listeningSockets()
	var l sshdListener
	out := newTail(maxStepOutput)
	if s.sys.Run(ctx, out, systemctl, "show", "--property=MainPID", unit) == nil {
		_, v, _ := strings.Cut(strings.TrimSpace(out.String()), "MainPID=")
		if l.pid, _ = strconv.Atoi(v); l.pid > 0 {
			l.sockets, _ = s.socketsOf(l.pid, all)
		}
	}
	if len(l.sockets) == 0 {
		ports := s.portsOf(ctx, nil)
		maps.DeleteFunc(all, func(_ string, port int) bool { return !slices.Contains(ports, port) })
		l.sockets = all
	}
	return l
}

// await checks ok every sshdStartPoll until it is so, and reports whether
// it was within sshdStartWait and before ctx ended.
func (s steps) await(ctx context.Context, ok func() bool) bool {
	clk := s.clock
	if clk == nil {
		clk = clock.New()
	}
	for waited := time.Duration(0); ; waited += sshdStartPoll {
		if ok() {
			return true
		}
		if waited >= sshdStartWait {
			return false
		}
		t := clk.NewTimer(sshdStartPoll)
		select {
		case <-ctx.Done():
			t.Stop()
			return false
		case <-t.C():
		}
	}
}

// unsure is unsureSSHD with the sshds that may be meant, and why the agent
// isn't sure of each.
func (s steps) unsure(ctx context.Context) string {
	on, named, _ := s.seeSSHD(ctx)
	seen := slices.Concat(on, named)
	if len(seen) == 0 {
		seen = slices.DeleteFunc(s.sshdListeners(s.listeningSockets()), func(l sshdListener) bool { return l.conf == otherConf })
	}
	n, _ := s.told()
	var out []string
	for _, l := range seen {
		why := "one of several"
		switch {
		case l.conf == otherConf:
			why = "its options name other settings"
		case l.conf == unknownConf:
			why = "its title is cut before its options' end"
		case !l.newSince(n.Told):
			why = "it was told and didn't listen again"
		case s.shared(ctx, l):
			why = "another process has its socket too"
		case len(seen) == 1:
			why = "it listens on a port that its settings don't name"
		}
		if d := fmt.Sprintf("process %d on %s: %s", l.pid, strings.Join(s.addrsOf(l.sockets), " and "), why); !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	if pid := s.namedSSHD(); len(out) == 0 && pid != 0 {
		out = append(out, fmt.Sprintf("process %d, which a pid file names: it isn't the installed sshd in the agent's namespaces, or doesn't listen", pid))
	}
	return strings.Join(append([]string{unsureSSHD}, out...), "; ")
}
