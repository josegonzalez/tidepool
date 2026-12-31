// Package agenttest is a machine for the agent's bootstrap to set up in
// tests: a temporary folder with the files and commands of a small Linux
// image, for an agent.HostSystem rooted there, and Run, which fakes its
// commands: groupadd and useradd add their lines to /etc/group and
// /etc/passwd and make the home, usermod sets a shell, a password, a
// lock or an expiry date, sshd -T says which CA keys the settings
// trust and with -f /dev/null which options it knows, ssh-keygen -A
// makes a host key, groupdel removes a group, getent reads the files
// alone, id prints the groups, sudo -l knows no rule, sshd -t -f checks
// its file exists, sshd -o PidFile=FILE starts a fake sshd daemon (its pid
// in FILE and its folder in /proc, as SSHD makes it), systemctl
// try-reload-or-restart gives every fake sshd a new socket, and the rest
// succeed, unless a test makes
// one fail.
package agenttest

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// Machine is the fake machine.
type Machine struct {
	// Root is the machine's root folder.
	Root string
	t    testing.TB

	mu       sync.Mutex
	commands []string
	fail     map[string]error
	output   map[string]string
	// lastPID is the pid the last fake process got.
	lastPID int
	// listeners are the fake sshds that listen, by pid.
	listeners map[int]socket
	lastInode int
	// installs maps a package manager to the commands it installs.
	installs map[string][]string
	// OnKill, when set before the machine is used, is called for each
	// signal Kill sends.
	OnKill func(pid int, sig syscall.Signal)
	// Knows are lines sshd -T -f /dev/null prints, for the options the
	// machine's sshd knows besides the usual ones.
	Knows string
	// handlers fake commands as tests say (Handle).
	handlers map[string]func(ctx context.Context, out io.Writer, args []string) error
}

// Commands are the image's commands, under /usr/sbin and /usr/bin.
var Commands = []string{"groupadd", "useradd", "usermod", "sshd", "ssh-keygen", "systemctl", "sudo", "visudo", "groupdel", "getent", "id"}

// HostKey is the machine's sshd host key, and HostKeyPub its public
// half, which ssh-keygen -A writes as PublicHostKey.
const (
	HostKey    = "/etc/ssh/ssh_host_ed25519_key"
	HostKeyPub = HostKey + ".pub"
)

// PublicHostKey is the public host key ssh-keygen -A makes.
const PublicHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFpkuoNTWwQJUiTq/BwNR0ktA7WGEnupgwc+D0jBAP/7"

// New returns a machine with /etc/passwd, /etc/group and /etc/shadow
// holding root, an sshd_config that includes its drop-in folder, a host
// key, /bin/bash, an empty /proc and Commands.
func New(t testing.TB) *Machine {
	t.Helper()
	m := &Machine{t: t, fail: map[string]error{}, output: map[string]string{}}
	m.Root = t.TempDir()
	m.Write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	m.Write("/etc/group", "root:x:0:\n")
	m.Write("/etc/shadow", "root:*:19000:0:99999:7:::\n")
	m.Write("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n")
	m.Write(HostKey, "key\n")
	m.Exec("/bin/bash")
	m.Exec("/bin/echo")
	if err := os.Mkdir(m.Path("/proc"), 0o755); err != nil { // #nosec G301 -- a test machine's folder.
		t.Fatal(err)
	}
	for _, c := range Commands {
		dir := "/usr/sbin"
		if c == "sudo" || c == "systemctl" || c == "getent" || c == "id" {
			dir = "/usr/bin"
		}
		m.Exec(dir + "/" + c)
	}
	return m
}

// Path is p's path on the test's machine.
func (m *Machine) Path(p string) string { return filepath.Join(m.Root, p) }

// Write writes a file on the machine, making its folders.
func (m *Machine) Write(p, content string) {
	m.t.Helper()
	m.write(p, content, 0o644, false)
}

// Exec writes an executable file on the machine.
func (m *Machine) Exec(p string) {
	m.t.Helper()
	m.write(p, "", 0o755, true)
}

// write makes as few system calls as it can, since the tests write some ten
// thousand files. With chmod the file has the mode also when it was there.
func (m *Machine) write(p, content string, mode fs.FileMode, chmod bool) {
	m.t.Helper()
	full := m.Path(p)
	open := func() (*os.File, error) {
		//exectest:never-run Exec's files are empty, and Run fakes what they do.
		return os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode) // #nosec G304 -- a test's file.
	}
	f, err := open()
	if errors.Is(err, fs.ErrNotExist) {
		if err = os.MkdirAll(filepath.Dir(full), 0o755); err == nil { // #nosec G301 -- a test machine's folders.
			f, err = open()
		}
	}
	if err != nil {
		m.t.Fatal(err)
		return
	}
	if content != "" {
		_, err = f.WriteString(content)
	}
	if chmod {
		err = errors.Join(err, f.Chmod(mode))
	}
	if err := errors.Join(err, f.Close()); err != nil {
		m.t.Fatal(err)
	}
}

// kept is what a path under a folder was: a link to somewhere, a folder or
// a file with data.
type kept struct {
	mode fs.FileMode
	link string
	data []byte
}

// keep reads everything under dir, by its path there.
func keep(dir string) (map[string]kept, error) {
	out := map[string]kept{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		k := kept{mode: fi.Mode()}
		switch {
		case d.Type() == fs.ModeSymlink:
			k.link, err = os.Readlink(p)
		case d.Type().IsRegular():
			k.data, err = os.ReadFile(p) // #nosec G304,G122 -- a test's own folder.
		}
		out[strings.TrimPrefix(p, dir)] = k
		return err
	})
	return out, err
}

// putBack makes dir hold was, what keep read there or in another folder.
// What is the same isn't touched, so it keeps its times.
func putBack(dir string, was map[string]kept) error {
	now, err := keep(dir)
	if err != nil {
		return err
	}
	for p, k := range now {
		if w, ok := was[p]; !ok || w.mode.Type() != k.mode.Type() || w.link != k.link {
			if err := os.RemoveAll(dir + p); err != nil {
				return err
			}
			// What was under it goes too.
			maps.DeleteFunc(now, func(o string, _ kept) bool { return o == p || strings.HasPrefix(o, p+"/") })
		}
	}
	for _, p := range slices.Sorted(maps.Keys(was)) {
		w, path := was[p], dir+p
		k, there := now[p]
		switch {
		case there && k.mode == w.mode && bytes.Equal(k.data, w.data):
			continue
		case w.link != "":
			err = os.Symlink(w.link, path)
		case w.mode.IsDir() && !there:
			err = os.Mkdir(path, w.mode.Perm())
		case w.mode.IsRegular() && (!there || !bytes.Equal(k.data, w.data)):
			// A new one, since what is there may be read-only.
			if there {
				err = os.Remove(path)
			}
			if err == nil {
				//exectest:never-run a machine's files, which Run fakes, and an agent's state.
				err = os.WriteFile(path, w.data, w.mode.Perm())
			}
		}
		if err == nil && w.link == "" {
			//exectest:never-run a machine's files, which Run fakes, and an agent's state.
			err = os.Chmod(path, w.mode.Perm())
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Keep returns a function that makes a machine what this one is now, and
// folders what these are, for tests with many cases that start alike: getting
// there costs more. It is for this machine, whose commands that ran stay, or
// for a new one, which gets them too. A new socket is never one from before.
func (m *Machine) Keep(folders ...string) (put func(o *Machine, folders ...string)) {
	m.t.Helper()
	folders = append(folders, m.Root)
	was := make([]map[string]kept, len(folders))
	for i, dir := range folders {
		var err error
		if was[i], err = keep(dir); err != nil {
			m.t.Fatal(err)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	fail, output, handlers := maps.Clone(m.fail), maps.Clone(m.output), maps.Clone(m.handlers)
	listeners, installs, commands := maps.Clone(m.listeners), maps.Clone(m.installs), slices.Clone(m.commands)
	lastPID, lastInode, onKill, knows := m.lastPID, m.lastInode, m.OnKill, m.Knows
	return func(o *Machine, folders ...string) {
		o.t.Helper()
		for i, dir := range append(folders, o.Root) {
			if err := putBack(dir, was[i]); err != nil {
				o.t.Fatal(err)
			}
		}
		o.mu.Lock()
		defer o.mu.Unlock()
		if o != m {
			o.commands = slices.Clone(commands)
		}
		o.fail, o.output, o.handlers = maps.Clone(fail), maps.Clone(output), maps.Clone(handlers)
		o.listeners, o.installs = maps.Clone(listeners), maps.Clone(installs)
		o.lastPID, o.lastInode, o.OnKill, o.Knows = lastPID, max(o.lastInode, lastInode), onKill, knows
	}
}

// RemoveAll removes a file or folder from the machine.
func (m *Machine) RemoveAll(p string) {
	m.t.Helper()
	if err := os.RemoveAll(m.Path(p)); err != nil {
		m.t.Fatal(err)
	}
}

// Read reads a file on the machine, "" when it doesn't exist.
func (m *Machine) Read(p string) string {
	b, _ := os.ReadFile(m.Path(p))
	return string(b)
}

// Fail makes the command named name (its base name) fail with err, and
// print output, until Fail is called again with a nil err.
func (m *Machine) Fail(name string, err error, output string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		delete(m.fail, name)
		return
	}
	m.fail[name], m.output[name] = err, output
}

// Ran is the commands run so far, each its base name and arguments
// joined by spaces.
func (m *Machine) Ran() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.commands)
}

// ErrDefault, from a function given to Handle, has Run fake the command
// as it does without one.
var ErrDefault = errors.New("agenttest: the default")

// Handle makes the command named name (its base name) run fn, with its
// arguments, rather than what Run fakes for it. Fail still wins.
func (m *Machine) Handle(name string, fn func(ctx context.Context, out io.Writer, args []string) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.handlers == nil {
		m.handlers = map[string]func(context.Context, io.Writer, []string) error{}
	}
	m.handlers[name] = fn
}

// ExitStatus is a command's exit status as an error, as exec.ExitError.
type ExitStatus int

func (e ExitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// ExitCode is the status.
func (e ExitStatus) ExitCode() int { return int(e) }

// Run fakes a command, as agent.HostSystem's Command.
func (m *Machine) Run(ctx context.Context, out io.Writer, name string, args ...string) error {
	base := filepath.Base(name)
	m.mu.Lock()
	m.commands = append(m.commands, strings.Join(append([]string{base}, args...), " "))
	err, output, h := m.fail[base], m.output[base], m.handlers[base]
	m.mu.Unlock()
	if output != "" {
		_, _ = io.WriteString(out, output)
	}
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if h != nil {
		if err := h(ctx, out, args); !errors.Is(err, ErrDefault) {
			return err
		}
	}
	// The agent's commands name the account last, after their flags.
	a := func(i int) string {
		if i >= 0 && i < len(args) {
			return args[i]
		}
		return ""
	}
	login := a(len(args) - 1)
	switch base {
	case "groupadd", "addgroup":
		return m.add("/etc/group", fmt.Sprintf("%s:x:%s:\n", login, a(1)))
	case "useradd":
		return m.addUser(fmt.Sprintf("%s:x:%s:%s::%s:%s\n", login, a(4), a(6), a(2), a(8)), login, a(2))
	case "adduser":
		// adduser names the group; the fake gives the uid as the gid.
		return m.addUser(fmt.Sprintf("%s:x:%s:%s::%s:%s\n", login, a(4), a(4), a(2), a(8)), login, a(2))
	case "userdel", "deluser":
		var kept strings.Builder
		for line := range strings.Lines(m.Read("/etc/passwd")) {
			if !strings.HasPrefix(line, login+":") {
				kept.WriteString(line)
			}
		}
		return os.WriteFile(m.Path("/etc/passwd"), []byte(kept.String()), 0o600)
	case "groupdel", "delgroup":
		var kept strings.Builder
		for line := range strings.Lines(m.Read("/etc/group")) {
			if !strings.HasPrefix(line, login+":") {
				kept.WriteString(line)
			}
		}
		return os.WriteFile(m.Path("/etc/group"), []byte(kept.String()), 0o600)
	case "getent":
		for line := range strings.Lines(m.Read("/etc/" + a(0))) {
			if f := strings.Split(line, ":"); len(f) > 2 && (f[0] == login || f[2] == login) {
				_, err := io.WriteString(out, line)
				return err
			}
		}
		return ExitStatus(2)
	case "id":
		return m.groups(out, login)
	case "sudo":
		_, err := fmt.Fprintf(out, "User %s is not allowed to run sudo on machine.\n", login)
		return err
	case "usermod":
		return m.usermod(login, args[:len(args)-1])
	case "ssh-keygen":
		_ = os.WriteFile(m.Path(HostKeyPub), []byte(PublicHostKey+" root@machine\n"), 0o600)
		return os.WriteFile(m.Path(HostKey), []byte("key\n"), 0o600)
	case "sshd":
		if a(0) == "-T" && a(1) == "-f" && a(2) == "/dev/null" {
			// The options it knows, at their defaults.
			_, err := io.WriteString(out, "port 22\n"+m.Knows)
			return err
		}
		if i := slices.Index(args, "-f"); i >= 0 {
			_, err := os.Stat(m.Path(a(i + 1)))
			return err
		}
		if a(0) == "-T" {
			text := "port 22\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22\n" +
				"hostkey /etc/ssh/ssh_host_rsa_key\nhostkey /etc/ssh/ssh_host_ed25519_key\n"
			set := m.sshdSettings(args[1:])
			for _, d := range sshdDefaults {
				// sshd leaves these out when they are none.
				if v := set[d[0]]; v != "" && (d[0] != "authorizedkeysfile" || v != "none") {
					text += d[0] + " " + v + "\n"
				}
			}
			if m.Knows != "" {
				text += exemptList + " " + cmp.Or(m.sshdConfig()[exemptList], "none") + "\n"
			}
			_, err := io.WriteString(out, text)
			return err
		}
		if i := slices.Index(args, "-o"); i >= 0 && strings.HasPrefix(a(i+1), "PidFile=") {
			m.startSSHD(strings.TrimPrefix(a(i+1), "PidFile="))
		}
	case "systemctl":
		if a(0) == "try-reload-or-restart" {
			m.Reread()
		}
	case "apk", "apt-get", "dnf", "microdnf", "yum", "zypper":
		return m.install(base)
	case "env":
		// env NAME=VALUE... COMMAND ARGS...: runs the command.
		for i, arg := range args {
			if !strings.Contains(arg, "=") {
				return m.Run(ctx, out, args[i], args[i+1:]...)
			}
		}
	}
	return nil
}

// groups prints the login's own group and those that list it.
func (m *Machine) groups(out io.Writer, login string) error {
	names := []string{login}
	for line := range strings.Lines(m.Read("/etc/group")) {
		if f := strings.Split(strings.TrimSpace(line), ":"); len(f) == 4 && slices.Contains(strings.Split(f[3], ","), login) {
			names = append(names, f[0])
		}
	}
	_, err := fmt.Fprintln(out, strings.Join(names, " "))
	return err
}

// sshdDefaults are the settings the fake sshd -T shows, with the value
// each has when no file sets it.
var sshdDefaults = [][2]string{{"trustedusercakeys", "none"}, {"passwordauthentication", "yes"}, {"kbdinteractiveauthentication", "yes"},
	{"hostbasedauthentication", "no"}, {"gssapiauthentication", "no"}, {"authorizedkeysfile", ".ssh/authorized_keys .ssh/authorized_keys2"},
	{"authorizedkeyscommand", "none"}, {"pubkeyauthentication", "yes"}, {"authorizedprincipalsfile", "none"},
	{"permitrootlogin", "prohibit-password"}, {"forcecommand", "none"}, {"authorizedprincipalscommand", "none"}, {"authenticationmethods", "any"},
	{"allowusers", ""}, {"denyusers", ""}, {"allowgroups", ""}, {"denygroups", ""},
	{"casignaturealgorithms", "ssh-ed25519,rsa-sha2-512"}, {"pubkeyacceptedalgorithms", "ssh-ed25519-cert-v01@openssh.com,ssh-ed25519"}}

// exemptList is a setting that only an sshd which Knows it shows.
const exemptList = "persourcepenaltyexemptlist"

// sshdSettings are the settings of an sshd started with args, whose -o
// options come first.
func (m *Machine) sshdSettings(args []string) map[string]string {
	out, conf := map[string]string{}, m.sshdConfig()
	for _, d := range sshdDefaults {
		out[d[0]] = conf[d[0]]
		for i, a := range args {
			v, ok := strings.CutPrefix(a, "-o")
			if v == "" && i+1 < len(args) {
				v = args[i+1]
			}
			if k, v, _ := strings.Cut(strings.Replace(v, "=", " ", 1), " "); ok && strings.EqualFold(k, d[0]) {
				out[d[0]] = v
			}
		}
		if out[d[0]] == "" {
			out[d[0]] = d[1]
		}
	}
	return out
}

// Offers are the ways to log in that the fake sshd on port offers, by the
// settings it read when it last started or was told to.
func (m *Machine) Offers(port int) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.listeners {
		if l.port == port {
			return slices.Clone(l.offers)
		}
	}
	return nil
}

// Reread has every fake sshd read its settings and open a new socket, as
// a reload does.
func (m *Machine) Reread() {
	m.mu.Lock()
	ls := maps.Clone(m.listeners)
	m.mu.Unlock()
	for pid, l := range ls {
		m.Listen(pid, l.port)
	}
}

// sshdConfig is the first value of each setting in sshd_config and the files
// it includes, outside Match blocks, as sshd -T says, by lower-case name. The
// files are read once: tests ask for this thousands of times.
func (m *Machine) sshdConfig() map[string]string {
	out := map[string]string{}
	m.readSSHD("/etc/ssh/sshd_config", out)
	return out
}

func (m *Machine) readSSHD(p string, out map[string]string) {
	for line := range strings.Lines(m.Read(p)) {
		w := strings.Fields(sshdQuotes.Replace(line))
		if len(w) < 2 {
			continue
		}
		switch name := strings.ToLower(w[0]); name {
		case "match":
			return
		case "include":
			for _, pattern := range w[1:] {
				if !filepath.IsAbs(pattern) {
					pattern = "/etc/ssh/" + pattern
				}
				files, _ := filepath.Glob(m.Path(pattern))
				for _, f := range files {
					m.readSSHD(strings.TrimPrefix(f, m.Root), out)
				}
			}
		default:
			if _, ok := out[name]; ok {
				continue
			}
			out[name] = strings.Join(w[1:], " ")
			if strings.HasSuffix(name, "command") {
				// sshd keeps the rest of the line as it is.
				out[name] = strings.TrimLeft(strings.TrimSpace(line)[len(name):], " \t=")
			}
		}
	}
}

// sshdQuotes takes away what may be around a setting's value.
var sshdQuotes = strings.NewReplacer("=", " ", `"`, "")

// startSSHD fakes sshd starting as a daemon, its pid written to pidFile.
func (m *Machine) startSSHD(pidFile string) {
	m.Write(pidFile, fmt.Sprintf("%d\n", m.SSHD(22)))
}

// socket is a listening socket, its inode and port, with the ways to log
// in its sshd offers and the options that was started with.
type socket struct {
	inode, port  int
	offers, args []string
}

// SSHD adds root's sshd to the machine's /proc, run with args and
// listening on port, as Linux shows one, and returns its pid. A SIGHUP
// has it listen on a new socket.
func (m *Machine) SSHD(port int, args ...string) int {
	pid := m.Process("sshd", "S")
	dir := fmt.Sprintf("/proc/%d", pid)
	m.Write(dir+"/stat", fmt.Sprintf("%d (sshd) S 1 %d %d 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 %d 1 1\n", pid, pid, pid, 5000+pid))
	m.Write(dir+"/status", "Name:\tsshd\nUid:\t0\t0\t0\t0\nSigIgn:\t0000000000001000\nSigCgt:\t0000000000014005\n")
	m.Write(dir+"/cmdline", "sshd: "+strings.Join(append([]string{"/usr/sbin/sshd"}, args...), " ")+" [listener] 0 of 10-100 startups\x00\x00")
	m.Link("/usr/sbin/sshd", dir+"/exe")
	self := os.Getpid()
	m.Link(fmt.Sprint(self), "/proc/self")
	for _, ns := range []string{"pid", "mnt", "net", "user"} {
		for _, p := range []int{self, pid} {
			m.Link(ns+":[4026531836]", fmt.Sprintf("/proc/%d/ns/%s", p, ns))
		}
	}
	m.Link("/dev/null", dir+"/fd/0")
	m.mu.Lock()
	if m.listeners == nil {
		m.listeners = map[int]socket{}
	}
	m.listeners[pid] = socket{args: args}
	m.mu.Unlock()
	m.Listen(pid, port)
	return pid
}

// Socket is the socket the fake sshd pid listens on, as /proc links to
// it.
func (m *Machine) Socket(pid int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return fmt.Sprintf("socket:[%d]", m.listeners[pid].inode)
}

// Link makes a symbolic link to target on the machine, in place of what
// was there.
func (m *Machine) Link(target, p string) {
	m.t.Helper()
	if err := os.MkdirAll(filepath.Dir(m.Path(p)), 0o755); err != nil { // #nosec G301 -- a test machine's folders.
		m.t.Fatal(err)
	}
	_ = os.Remove(m.Path(p))
	if err := os.Symlink(target, m.Path(p)); err != nil {
		m.t.Fatal(err)
	}
}

// Listen gives the fake sshd pid a new listening socket on port.
func (m *Machine) Listen(pid, port int) {
	m.mu.Lock()
	args := m.listeners[pid].args
	m.mu.Unlock()
	set, offers := m.sshdSettings(args), []string{"publickey"}
	for _, w := range [][2]string{{"password", "passwordauthentication"}, {"keyboard-interactive", "kbdinteractiveauthentication"},
		{"hostbased", "hostbasedauthentication"}, {"gssapi-with-mic", "gssapiauthentication"}} {
		if set[w[1]] == "yes" {
			offers = append(offers, w[0])
		}
	}
	m.mu.Lock()
	m.lastInode++
	if m.listeners == nil {
		m.listeners = map[int]socket{}
	}
	inode := 7000 + m.lastInode
	m.listeners[pid] = socket{inode, port, offers, args}
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	for _, l := range m.listeners {
		tcp += fmt.Sprintf("   0: 00000000:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1 0 100 0 0 10 0\n", l.port, l.inode)
	}
	m.mu.Unlock()
	m.Link(fmt.Sprintf("socket:[%d]", inode), fmt.Sprintf("/proc/%d/fd/3", pid))
	m.Write("/proc/net/tcp", tcp)
}

// Process adds a process named comm in state (S, Z, ...) to the
// machine's /proc and returns its pid.
func (m *Machine) Process(comm, state string) int {
	m.mu.Lock()
	m.lastPID++
	pid := m.lastPID + 100
	m.mu.Unlock()
	m.Write(fmt.Sprintf("/proc/%d/stat", pid), fmt.Sprintf("%d (%s) %s 1 1 1 0 -1\n", pid, comm, state))
	return pid
}

// Exit ends the process pid: its /proc folder goes, and its pid file
// stays, as a daemon that died leaves it.
func (m *Machine) Exit(pid int) {
	m.mu.Lock()
	delete(m.listeners, pid)
	m.mu.Unlock()
	m.RemoveAll(fmt.Sprintf("/proc/%d", pid))
}

// Installs makes the package manager name, under /usr/bin, install the
// commands, each a path such as /usr/sbin/sshd, when it runs.
func (m *Machine) Installs(name string, commands ...string) {
	m.Exec("/usr/bin/" + name)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.installs == nil {
		m.installs = map[string][]string{}
	}
	m.installs[name] = commands
}

// install makes the commands the package manager installs.
func (m *Machine) install(name string) error {
	m.mu.Lock()
	cmds := m.installs[name]
	m.mu.Unlock()
	for _, c := range cmds {
		m.Exec(c)
	}
	return nil
}

// addUser adds an account, locked in /etc/shadow as useradd and adduser
// leave it, and makes its home, mode 0755, when it isn't there.
func (m *Machine) addUser(passwd, login, home string) error {
	if err := m.add("/etc/passwd", passwd); err != nil {
		return err
	}
	if _, err := os.Stat(m.Path(home)); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(m.Path(home), 0o755); err != nil { // #nosec G301 -- a test machine's home.
			return err
		}
	}
	return m.add("/etc/shadow", login+":!:19000:0:99999:7:::\n")
}

// usermod fakes usermod's flags: -s SHELL, -p PASSWORD, -e EXPIRY, -L
// and -U, which, as usermod, refuses to leave an account without a
// password.
func (m *Machine) usermod(login string, flags []string) error {
	for i := 0; i < len(flags); i++ {
		var err error
		switch flags[i] {
		case "-s":
			i++
			err = m.setShell(login, flags[i])
		case "-p":
			i++
			err = m.setPassword(login, flags[i])
		case "-e":
			i++
			err = m.editShadow(login, func(f []string) error { f[7] = flags[i]; return nil })
		case "-L":
			err = m.editShadow(login, func(f []string) error {
				if !strings.HasPrefix(f[1], "!") {
					f[1] = "!" + f[1]
				}
				return nil
			})
		case "-U":
			err = m.editShadow(login, func(f []string) error {
				if f[1] = strings.TrimPrefix(f[1], "!"); f[1] == "" {
					return errors.New("usermod: unlocking the user's password would result in a passwordless account")
				}
				return nil
			})
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// editShadow changes an account's fields in /etc/shadow.
func (m *Machine) editShadow(login string, edit func(f []string) error) error {
	lines := strings.Split(m.Read("/etc/shadow"), "\n")
	for i, l := range lines {
		if f := strings.Split(l, ":"); len(f) == 9 && f[0] == login {
			if err := edit(f); err != nil {
				return err
			}
			lines[i] = strings.Join(f, ":")
		}
	}
	return os.WriteFile(m.Path("/etc/shadow"), []byte(strings.Join(lines, "\n")), 0o600)
}

// setPassword sets an account's password field in /etc/shadow.
func (m *Machine) setPassword(login, password string) error {
	lines := strings.Split(m.Read("/etc/shadow"), "\n")
	for i, l := range lines {
		if f := strings.SplitN(l, ":", 3); len(f) == 3 && f[0] == login {
			lines[i] = login + ":" + password + ":" + f[2]
		}
	}
	return os.WriteFile(m.Path("/etc/shadow"), []byte(strings.Join(lines, "\n")), 0o600)
}

// setShell sets an account's login shell in /etc/passwd.
func (m *Machine) setShell(login, shell string) error {
	lines := strings.Split(m.Read("/etc/passwd"), "\n")
	for i, l := range lines {
		if f := strings.Split(l, ":"); len(f) == 7 && f[0] == login {
			f[6] = shell
			lines[i] = strings.Join(f, ":")
		}
	}
	return os.WriteFile(m.Path("/etc/passwd"), []byte(strings.Join(lines, "\n")), 0o600)
}

// Kill fakes a signal, as agent.HostSystem's Kill: it is recorded as
// "kill <signal> <pid>", and fails as Fail("kill") says.
func (m *Machine) Kill(pid int, sig syscall.Signal) error {
	m.mu.Lock()
	m.commands = append(m.commands, fmt.Sprintf("kill %s %d", sig, pid))
	err := m.fail["kill"]
	l, listens := m.listeners[pid]
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if listens && sig == syscall.SIGHUP {
		m.Listen(pid, l.port)
	}
	if m.OnKill != nil {
		m.OnKill(pid, sig)
	}
	return nil
}

// add appends a line to a file on the machine.
func (m *Machine) add(p, line string) error {
	f, err := os.OpenFile(m.Path(p), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(line)
	return errors.Join(err, f.Close())
}
