package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// System is the machine the agent sets up (§7.4.1): its files and its
// commands. Paths are the machine's, absolute.
type System interface {
	ReadFile(path string) ([]byte, error)
	// ReadFileMax reads at most the first limit bytes of the file at
	// path, and never holds more.
	ReadFileMax(path string, limit int64) ([]byte, error)
	// WriteFile replaces the file at path with data and mode, whole: a
	// reader sees the old file or the new one.
	WriteFile(path string, data []byte, mode fs.FileMode) error
	// WriteFileIf is WriteFile, but calls ready once the new file only
	// has to take the old one's place, and leaves the old one when ready
	// fails.
	WriteFileIf(path string, data []byte, mode fs.FileMode, ready func() error) error
	Remove(path string) error
	// RemoveTree removes the folder at path and all in it. It follows no
	// symbolic link, and goes into no other file system and nothing that
	// is mounted there, a folder of the same file system included. A
	// folder that isn't owner's, by its uid, or isn't the one with the id,
	// stays with all in it.
	RemoveTree(ctx context.Context, path string, owner int, id folderID) error
	// Rename moves the file at from over the one at to, whole.
	Rename(from, to string) error
	MkdirAll(path string, mode fs.FileMode) error
	Chmod(path string, mode fs.FileMode) error
	Stat(path string) (fs.FileInfo, error)
	// Lstat is Stat of a symbolic link itself.
	Lstat(path string) (fs.FileInfo, error)
	ReadDir(path string) ([]fs.DirEntry, error)
	// LookPath finds a command in the system's directories, or reports
	// fs.ErrNotExist.
	LookPath(name string) (string, error)
	// Run runs the command, without a shell, writing what it prints to
	// out, until it exits or ctx ends. With an apart, what it prints to
	// standard error goes elsewhere.
	Run(ctx context.Context, out io.Writer, name string, args ...string) error
	// RunTTY is Run with a terminal of the command's own, which has none
	// of its output.
	RunTTY(ctx context.Context, out io.Writer, name string, args ...string) error
	// Signal sends sig to the process pid.
	Signal(pid int, sig syscall.Signal) error
	// KillIf kills the process pid if ok, called once the process is
	// held, says so: a process that gets the pid after that isn't hit.
	KillIf(pid int, ok func() bool) error
	// SignalIf is KillIf with another signal than SIGKILL.
	SignalIf(pid int, sig syscall.Signal, ok func() bool) error
	// CanListen is nil when a TCP listener could have the address now, and
	// otherwise why not, such as syscall.EADDRINUSE.
	CanListen(addr string) error
	// Symlink makes path a symbolic link to target, replacing what was
	// there, whole.
	Symlink(target, path string) error
	// Readlink reads the symbolic link at path.
	Readlink(path string) (string, error)
	// LockPasswd takes the lock the shadow tools take on the account
	// files, as lckpwdf(3) does, and returns what releases it.
	LockPasswd() (func(), error)
	// LockSubIDs takes the locks useradd and usermod take on
	// /etc/subuid and /etc/subgid, trying until ctx ends or for a few
	// seconds, and returns what releases them.
	LockSubIDs(ctx context.Context) (func(), error)
}

// HostSystem is the machine the agent runs on, under Root, which is "" in
// production and a test's directory in tests. Commands run through
// Command, exec.CommandContext's when nil.
type HostSystem struct {
	Root string
	// OutputDir holds a command's output while it runs, the agent's
	// state directory; the system's temporary directory when "".
	OutputDir string
	// Command runs a command for Run; exec's when nil.
	Command func(ctx context.Context, out io.Writer, name string, args ...string) error
	// CommandTTY is Command for RunTTY; Command when nil.
	CommandTTY func(ctx context.Context, out io.Writer, name string, args ...string) error
	// Kill sends a signal for Signal; syscall.Kill when nil.
	Kill func(pid int, sig syscall.Signal) error
	// Listen tries to listen on an address for CanListen; net.Listen when
	// nil.
	Listen func(addr string) error
	// Log is told of a command that doesn't end once it was killed.
	Log *slog.Logger
	// stays is how long such a one is waited for; writersWait when 0.
	stays time.Duration
	// mountOf tells RemoveTree the mount a folder is in; mountID when nil.
	mountOf func(f *os.File) (uint64, error)
	// heldAs tells RemoveTree whose an open folder is; openOwner when nil.
	heldAs func(f *os.File) (int, error)
}

// path is p under the root.
func (h HostSystem) path(p string) string { return filepath.Join(h.Root, filepath.Clean("/"+p)) }

func (h HostSystem) ReadFile(p string) ([]byte, error) { return os.ReadFile(h.path(p)) }

func (h HostSystem) ReadFileMax(p string, limit int64) ([]byte, error) {
	f, err := os.Open(h.path(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, limit))
}

func (h HostSystem) Remove(p string) error {
	err := os.Remove(h.path(p))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// maxTree is how deep RemoveTree goes, which is deeper than a path can be.
const maxTree = 2100

// RemoveTree holds each folder open while it works in it (os.Root), so
// nothing that is swapped for a link meanwhile leads it out. What can't be
// removed doesn't keep the rest, and the first such is the error.
func (h HostSystem) RemoveTree(ctx context.Context, p string, owner int, id folderID) error {
	full := h.path(p)
	parent, err := os.OpenRoot(filepath.Dir(full))
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	t := tree{mountOf: h.mountOf, heldAs: h.heldAs, owner: owner, id: id}
	if t.mountOf == nil {
		t.mountOf = mountID
	}
	if t.heldAs == nil {
		t.heldAs = openOwner
	}
	in, err := parent.Open(".")
	if err != nil {
		return err
	}
	t.mount, err = t.mountOf(in)
	_ = in.Close()
	if err != nil {
		return err
	}
	fi, err := parent.Lstat(filepath.Base(full))
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s isn't a folder", p)
	}
	t.dev = deviceOf(fi)
	return t.remove(ctx, parent, filepath.Base(full), maxTree)
}

// tree is what RemoveTree stays in: a file system, and a mount of it, which
// a bind mount of another of its folders isn't.
type tree struct {
	dev, mount uint64
	mountOf    func(f *os.File) (uint64, error)
	// owner is whose the folder itself has to be, and id which one; what is
	// in it may be anybody's.
	owner  int
	id     folderID
	heldAs func(f *os.File) (int, error)
}

// openOwner is the uid that owns the open file.
func openOwner(f *os.File) (int, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return ownerOf(fi), nil
}

// folderID tells a folder from most that have its path later. One made once
// it is gone may get its inode.
type folderID struct{ dev, ino uint64 }

// idOf is the id of the folder, the zero one when that isn't known.
func idOf(fi fs.FileInfo) folderID {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return folderID{deviceOf(fi), st.Ino}
	}
	return folderID{}
}

func deviceOf(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return deviceNumber(st.Dev)
	}
	return 0
}

// deviceNumber is a device number, which is a uint64 on Linux and an int32
// on darwin.
func deviceNumber[T int32 | uint64](n T) uint64 {
	return uint64(n) // #nosec G115 -- compared only.
}

// remove removes the folder name of in. It looks at the folder it opened,
// so something mounted a moment ago isn't emptied either.
func (t tree) remove(ctx context.Context, in *os.Root, name string, depth int) error {
	if depth == 0 {
		return errors.New("its folders are nested too deep")
	}
	dir, err := in.OpenRoot(name)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	f, err := dir.Open(".")
	if err != nil {
		return err
	}
	if depth == maxTree {
		if err := t.expected(f, name); err != nil {
			_ = f.Close()
			return err
		}
	}
	des, first, err := t.list(f, name)
	_ = f.Close()
	if err != nil {
		return err
	}
	for _, de := range des {
		if err := ctx.Err(); err != nil {
			return err
		}
		if de.IsDir() {
			err = t.remove(ctx, dir, de.Name(), depth-1)
		} else {
			err = dir.Remove(de.Name())
		}
		if first == nil && !errors.Is(err, fs.ErrNotExist) {
			first = err
		}
	}
	if first != nil {
		return first
	}
	return in.Remove(name)
}

// expected is an error when the folder f, whose name is name, isn't the one
// to remove.
func (t tree) expected(f *os.File, name string) error {
	uid, err := t.heldAs(f)
	if err != nil {
		return err
	}
	if uid != t.owner {
		return fmt.Errorf("%s belongs to the uid %d", name, uid)
	}
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if idOf(fi) != t.id {
		return fmt.Errorf("%s is another folder than before", name)
	}
	return nil
}

// list is what is in the folder f, whose name is name, and why that isn't
// all. err means that f isn't in t.
func (t tree) list(f *os.File, name string) (des []fs.DirEntry, first, err error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if deviceOf(fi) != t.dev {
		return nil, nil, fmt.Errorf("%s is on another file system", name)
	}
	mount, err := t.mountOf(f)
	if err != nil {
		return nil, nil, err
	}
	if mount != t.mount {
		return nil, nil, fmt.Errorf("something is mounted at %s", name)
	}
	des, first = f.ReadDir(-1)
	return des, first, nil
}

func (h HostSystem) Rename(from, to string) error { return os.Rename(h.path(from), h.path(to)) }

func (h HostSystem) MkdirAll(p string, mode fs.FileMode) error { return os.MkdirAll(h.path(p), mode) }

func (h HostSystem) Chmod(p string, mode fs.FileMode) error { return os.Chmod(h.path(p), mode) }

func (h HostSystem) Stat(p string) (fs.FileInfo, error) { return os.Stat(h.path(p)) }

func (h HostSystem) Lstat(p string) (fs.FileInfo, error) { return os.Lstat(h.path(p)) }

func (h HostSystem) ReadDir(p string) ([]fs.DirEntry, error) { return os.ReadDir(h.path(p)) }

// WriteFile writes a temporary file beside path and renames it into
// place, so a crash leaves the old file or the new one.
func (h HostSystem) WriteFile(p string, data []byte, mode fs.FileMode) error {
	return h.WriteFileIf(p, data, mode, func() error { return nil })
}

func (h HostSystem) WriteFileIf(p string, data []byte, mode fs.FileMode, ready func() error) error {
	return withPath(p, h.replace(h.path(p), data, mode, ready))
}

// withPath has err name path rather than the temporary file whose random
// name it holds, so a failure that lasts reads the same each time.
func withPath(path string, err error) error {
	var pe *fs.PathError
	var le *os.LinkError
	switch {
	case errors.As(err, &pe):
		return &fs.PathError{Op: pe.Op, Path: path, Err: pe.Err}
	case errors.As(err, &le):
		return &fs.PathError{Op: le.Op, Path: path, Err: le.Err}
	}
	return err
}

func (h HostSystem) replace(full string, data []byte, mode fs.FileMode, ready func() error) error {
	f, err := os.CreateTemp(filepath.Dir(full), "."+filepath.Base(full)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	// The file keeps its owner and group, as /etc/shadow's shadow group,
	// where the agent may give them.
	if fi, serr := os.Stat(full); err == nil && serr == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			_ = f.Chown(int(st.Uid), int(st.Gid))
		}
		keepLabel(full, f)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = ready()
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, full)
}

// labelAttr holds a file's SELinux label.
const labelAttr = "security.selinux"

// keepLabel gives f the SELinux label of the file at path, where it has
// one and the agent may give it.
func keepLabel(path string, f *os.File) {
	label := make([]byte, 4096)
	if n, err := unix.Getxattr(path, labelAttr, label); err == nil && n > 0 {
		_ = unix.Fsetxattr(int(f.Fd()), labelAttr, label[:n], 0)
	}
}

// binDirs are where LookPath looks, in order.
var binDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// LookPath finds an executable file named name in binDirs; it doesn't
// follow the agent's own PATH, so what runs doesn't depend on how the
// agent was started.
func (h HostSystem) LookPath(name string) (string, error) {
	for _, d := range binDirs {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(h.path(p)); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s: %w", name, fs.ErrNotExist)
}

func (h HostSystem) Run(ctx context.Context, out io.Writer, name string, args ...string) error {
	if h.Command != nil {
		return h.Command(ctx, out, name, args...)
	}
	return h.runCommand(ctx, out, nil, name, args...)
}

// RunTTY implements System.
func (h HostSystem) RunTTY(ctx context.Context, out io.Writer, name string, args ...string) error {
	if h.CommandTTY != nil {
		return h.CommandTTY(ctx, out, name, args...)
	}
	if h.Command != nil {
		return h.Command(ctx, out, name, args...)
	}
	ptm, tty, err := openTTY()
	if err != nil {
		return fmt.Errorf("opening a terminal: %w", err)
	}
	defer func() { _ = ptm.Close() }()
	return h.runCommand(ctx, out, tty, name, args...)
}

// runCommand is runCommand with the machine's output folder and log.
func (h HostSystem) runCommand(ctx context.Context, out io.Writer, tty *os.File, name string, args ...string) error {
	return warnLeft(h.Log, name, runCommand(ctx, out, h.OutputDir, tty, cmp.Or(h.stays, writersWait), name, args...))
}

// Signal sends sig to pid with Kill.
func (h HostSystem) Signal(pid int, sig syscall.Signal) error {
	if h.Kill != nil {
		return h.Kill(pid, sig)
	}
	return syscall.Kill(pid, sig)
}

// KillIf holds the process with a pidfd, which os.FindProcess opens. On a
// kernel without them the signal goes to the pid, right after ok.
func (h HostSystem) KillIf(pid int, ok func() bool) error {
	return h.SignalIf(pid, syscall.SIGKILL, ok)
}

func (h HostSystem) SignalIf(pid int, sig syscall.Signal, ok func() bool) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	defer func() { _ = p.Release() }()
	if !ok() {
		return nil
	}
	if h.Kill != nil {
		return h.Kill(pid, sig)
	}
	return p.Signal(sig)
}

// CanListen listens on the address for a moment, with the options sshd
// uses.
func (h HostSystem) CanListen(addr string) error {
	if h.Listen != nil {
		return h.Listen(addr)
	}
	if h.Root != "" {
		// A test's machine, whose addresses aren't this one's.
		return nil
	}
	// IPv4 and IPv6 apart, as sshd does.
	network := "tcp4"
	if strings.HasPrefix(addr, "[") {
		network = "tcp6"
	}
	l, err := net.Listen(network, addr)
	if err != nil {
		return err
	}
	return l.Close()
}

// Symlink makes the link beside path and renames it into place, so a
// reader sees the old file or the new link. A link already to target is
// left as it is.
func (h HostSystem) Symlink(target, p string) error {
	full := h.path(p)
	if cur, err := os.Readlink(full); err == nil && cur == target {
		return nil
	}
	tmp := filepath.Join(filepath.Dir(full), "."+filepath.Base(full)+".tmp-link")
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, full); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (h HostSystem) Readlink(p string) (string, error) { return os.Readlink(h.path(p)) }

// passwdLock is the file lckpwdf(3) locks, and passwdLockWait how long
// LockPasswd waits for it, as lckpwdf does. subIDLockWait is how long
// LockSubIDs waits for all it takes: other guests' connections wait
// meanwhile.
const (
	passwdLock     = "/etc/.pwd.lock" //nolint:gosec // G101: a lock file's path, not a credential
	passwdLockWait = 15 * time.Second
	subIDLockWait  = 5 * time.Second
)

// passwdHeld is full while something in this process holds passwdLock:
// fcntl's lock doesn't keep the process from itself, and closing any
// descriptor of the file, as another holder does when it is done, drops
// it.
var passwdHeld = make(chan struct{}, 1)

// LockPasswd takes a write lock on /etc/.pwd.lock with fcntl, as
// lckpwdf(3), and so useradd, usermod and passwd, do, trying for up to
// passwdLockWait. What holds it must not take it again.
func (h HostSystem) LockPasswd() (func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), passwdLockWait)
	defer cancel()
	return h.lockPasswd(ctx)
}

// lockPasswd is LockPasswd, trying until ctx ends and at least once.
func (h HostSystem) lockPasswd(ctx context.Context) (_ func(), err error) {
	select {
	case passwdHeld <- struct{}{}:
	default:
		select {
		case passwdHeld <- struct{}{}:
		case <-ctx.Done():
			return nil, fmt.Errorf("locking the account files: %w", ctx.Err())
		}
	}
	defer func() {
		if err != nil {
			<-passwdHeld
		}
	}()
	f, err := os.OpenFile(h.path(passwdLock), os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	lk := unix.Flock_t{Type: unix.F_WRLCK, Whence: 0}
	again := lockRetry(ctx)
	for {
		err = unix.FcntlFlock(f.Fd(), unix.F_SETLK, &lk)
		if err == nil {
			return func() {
				lk.Type = unix.F_UNLCK
				_ = unix.FcntlFlock(f.Fd(), unix.F_SETLK, &lk)
				_ = f.Close()
				<-passwdHeld
			}, nil
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EACCES) || !again() {
			_ = f.Close()
			return nil, fmt.Errorf("locking the account files: %w", err)
		}
	}
}

// lockRetry waits a moment before a lock is tried again, and reports
// false once ctx ended.
func lockRetry(ctx context.Context) func() bool {
	return func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(100 * time.Millisecond):
			return true
		}
	}
}

// LockSubIDs takes the locks in the order useradd takes them: the
// account files' (LockPasswd), then /etc/subuid.lock and
// /etc/subgid.lock.
func (h HostSystem) LockSubIDs(ctx context.Context) (func(), error) {
	ctx, cancel := context.WithTimeout(ctx, subIDLockWait)
	defer cancel()
	passwd, err := h.lockPasswd(ctx)
	if err != nil {
		return nil, err
	}
	unlocks := []func(){passwd}
	unlock := func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}
	for _, file := range subIDFiles {
		u, err := lockFile(h.path(file), lockRetry(ctx))
		if err != nil {
			unlock()
			return nil, err
		}
		unlocks = append(unlocks, u)
	}
	return unlock, nil
}

// lockFile takes the shadow tools' lock on the file at path, as their
// commonio_lock does: <path>.lock, a hard link to a file with the
// holder's pid, and returns what releases it. While another process has
// it, it tries again for as long as again says to. The lock of a process
// that is dead is removed. So is one with the agent's own pid, left by
// an agent that had the same pid before a crash. Callers hold
// LockPasswd's lock, as the shadow tools do, so none removes a lock that
// another just took over from a dead process, and nothing else in this
// process has a lock file with its pid.
func lockFile(path string, again func() bool) (func(), error) {
	lock, own := path+".lock", path+"."+strconv.Itoa(os.Getpid())
	f, err := os.OpenFile(own, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- beside the agent's own path.
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(own) }()
	_, err = f.WriteString(strconv.Itoa(os.Getpid()) + "\x00")
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	for {
		err := os.Link(own, lock)
		if err == nil {
			return func() { _ = os.Remove(lock) }, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		if staleLock(lock) {
			if err := os.Remove(lock); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
			continue
		}
		if !again() {
			return nil, fmt.Errorf("%s is held by another process", lock)
		}
	}
}

// staleLock reports whether the lock file names a process that is dead,
// or this one, which has no lock when it asks. One that names no process
// isn't stale.
func staleLock(lock string) bool {
	b, err := os.ReadFile(lock) // #nosec G304 -- the lock beside the agent's own path.
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimRight(string(b), "\x00\n"))
	if err != nil || pid <= 0 {
		return false
	}
	return pid == os.Getpid() || errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}

// plainEnv is the environment of the commands the agent runs.
var plainEnv = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C.UTF-8"}

// commandWait is how long a killed command is waited for.
const commandWait = 5 * time.Second

// outputKeep is how much of a command's output, from its end, is copied
// to out.
const outputKeep = 64 << 10

// apartKeep is outputKeep for the standard output of an apart.
const apartKeep = 1 << 20

// apart is an out for Run that gets only a command's standard output, for
// one that is taken apart: errs gets its standard error, which may hold
// anything, as a file's name does.
type apart struct {
	io.Writer
	errs io.Writer
}

// askCommand runs a command whose standard output is taken apart, and returns
// the end of that alone: a warning beside it, as of a library that can't be
// loaded, isn't a part of it, and is dropped. said is for the error of one
// that fails, the end of all it printed, its standard error last.
func askCommand(ctx context.Context, sys System, name string, args ...string) (out, said string, err error) {
	o, errs, all := newTail(maxStepOutput), newTail(maxStepOutput), newTail(maxStepOutput)
	err = sys.Run(ctx, apart{o, errs}, name, args...)
	_, _ = io.WriteString(all, o.String()+errs.String())
	return o.String(), all.String(), err
}

// mustAnswer is askCommand for a command that always has an answer. Without
// one it fails: its output may be lost, as on a full disk.
func mustAnswer(ctx context.Context, sys System, name string, args ...string) (out, said string, err error) {
	out, said, err = askCommand(ctx, sys, name, args...)
	if err == nil && strings.TrimSpace(out) == "" {
		err = errors.New("it succeeded without an answer")
	}
	return out, said, err
}

// runCommand runs the command in a process group of its own, which is
// killed whole when ctx ends, with a plain environment, from /. Its
// output goes to a file in dir rather than a pipe, so a child it leaves
// running, as a daemon a setup script starts, neither holds the command
// up nor dies writing to a closed pipe; the end of the file is copied to
// out once the command exits, and the file removed (the child keeps
// writing to it unlinked). Its standard error has a file of its own when
// out is an apart. tty, when it isn't nil, is the command's
// terminal, which it reads from, and which runCommand closes. A command that is still there stays
// after ctx ended is left (runWithin).
func runCommand(ctx context.Context, out io.Writer, dir string, tty *os.File, stays time.Duration, name string, args ...string) error {
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			closeFiles(tty)
			return err
		}
	}
	f, err := os.CreateTemp(dir, "command-*.out")
	if err != nil {
		closeFiles(tty)
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	stderr, keep := f, int64(outputKeep)
	if a, ok := out.(apart); ok {
		if stderr, err = os.CreateTemp(dir, "command-*.err"); err != nil {
			closeFiles(f, tty)
			return err
		}
		keep = apartKeep
		defer func() { copyTail(a.errs, stderr.Name(), outputKeep); _ = os.Remove(stderr.Name()) }()
	}
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- the agent's own commands, with arguments, no shell.
	cmd.Dir = "/"
	cmd.Env = plainEnv
	cmd.Stdout, cmd.Stderr = f, stderr
	cmd.WaitDelay = commandWait
	setProcessGroup(cmd)
	if tty != nil {
		// A session's first process leads its group too.
		cmd.Stdin = tty
		cmd.SysProcAttr.Setpgid, cmd.SysProcAttr.Setsid, cmd.SysProcAttr.Setctty = false, true, true
	}
	err = runWithin(ctx, runFiles(cmd, f, stderr, tty), stays)
	copyTail(out, f.Name(), keep)
	return err
}

// copyTail copies the end of the file at path, at most keep bytes, to
// out. A file that can't be read copies nothing.
func copyTail(out io.Writer, path string, keep int64) {
	f, err := os.Open(path) // #nosec G304 -- the agent's own temporary file.
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err == nil && fi.Size() > keep {
		_, _ = f.Seek(fi.Size()-keep, io.SeekStart)
	}
	_, _ = io.Copy(out, io.LimitReader(f, keep))
}

// tail keeps the last n bytes written to it.
type tail struct {
	mu  sync.Mutex
	n   int
	buf []byte
	cut bool
}

func newTail(n int) *tail { return &tail{n: n} }

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.n; over > 0 {
		t.buf = append(t.buf[:0], t.buf[over:]...)
		t.cut = true
	}
	return len(p), nil
}

// String is what was kept, after a note when earlier output was cut.
func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cut {
		return "...\n" + string(t.buf)
	}
	return string(t.buf)
}
