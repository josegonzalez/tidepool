package agent

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/josegonzalez/tidepool/internal/devcontainer"
)

// The descriptors the helper starts with: the container's mount namespace,
// and the socket it answers on.
const (
	helperNS    = 3
	helperReply = 4
)

// socketHelperTime is how long the helper may take before it is killed.
const socketHelperTime = 5 * time.Second

// The helper's answer starts with one of these, and then has the folder
// the socket's own is in, or why the helper failed.
const (
	replyDone   = '+'
	replyFailed = '-'
)

// dupFile is another descriptor of f.
func dupFile(f *os.File) (*os.File, error) {
	fd, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), f.Name()), nil //nolint:gosec // G115: a descriptor
}

// runSocketHelper runs the helper command makes with ns, and returns what
// it answered.
func runSocketHelper(ns *os.File, j socketJob, command func(args ...string) *exec.Cmd) (*os.File, string, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = unix.Close(fds[0]) }()
	theirs := os.NewFile(uintptr(fds[1]), "reply") //nolint:gosec // G115: a descriptor
	args := []string{ContainerSocketCommand, "--as-uid", strconv.Itoa(j.uid), "--as-gid", strconv.Itoa(j.gid), "--name", j.name}
	if j.remove {
		args = append(args, "--remove")
	}
	cmd := command(args...)
	// Nothing of the agent's environment: it holds the join token.
	if cmd.Env == nil {
		cmd.Env = []string{}
	}
	cmd.ExtraFiles = []*os.File{ns, theirs}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	_ = theirs.Close()
	if err != nil {
		return nil, "", fmt.Errorf("the helper couldn't start: %w", err)
	}
	kill := time.AfterFunc(socketHelperTime, func() { _ = cmd.Process.Kill() })
	werr := cmd.Wait()
	kill.Stop()
	buf, oob := make([]byte, 4096), make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := unix.Recvmsg(fds[0], buf, oob, unix.MSG_DONTWAIT|unix.MSG_CMSG_CLOEXEC)
	if err != nil || n == 0 {
		return nil, "", fmt.Errorf("the helper gave no answer: %w", errors.Join(werr, err))
	}
	var ln *os.File
	if msgs, err := unix.ParseSocketControlMessage(oob[:oobn]); err == nil && len(msgs) == 1 {
		if got, err := unix.ParseUnixRights(&msgs[0]); err == nil && len(got) == 1 {
			ln = os.NewFile(uintptr(got[0]), "agent socket") //nolint:gosec // G115: a descriptor
		}
	}
	if buf[0] != replyDone || (ln == nil) != j.remove {
		if ln != nil {
			_ = ln.Close()
		}
		return nil, "", errors.New(string(buf[1:n]))
	}
	return ln, string(buf[1:n]), nil
}

// ServeContainerSocket is the container-socket command, of no use to
// anyone but the agent, which starts it as root with the mount namespace
// of a container on one descriptor and a socket for its answer on the
// next. It enters the namespace, gives up root for uid and gid, and makes a
// socket in a new folder with the name, or removes them.
//
// Once it is in the namespace it opens nothing there but the folders the
// socket may go to: it is one static binary, its standard library reads no
// file for what it does, and it looks up no name.
func ServeContainerSocket(uid, gid int, name string, remove bool) error {
	if !devcontainer.ValidIDs(uid, gid) || !strings.HasPrefix(name, devcontainer.AgentSocketPrefix) || strings.Contains(name, "/") {
		return errors.New("only the agent runs this")
	}
	for _, fd := range []int{helperNS, helperReply} {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil { //nolint:gosec // G115: a descriptor
			return errors.New("only the agent runs this")
		}
	}
	// It is never unlocked: the process ends with what it did here.
	runtime.LockOSThread()
	reply, rights := []byte{replyDone}, []byte(nil)
	err := enterAs(uid, gid)
	switch {
	case err != nil:
	case remove:
		err = removeInside(name, uid)
	default:
		var fd int
		var dir string
		if fd, dir, err = listenInside(name, uid); err == nil {
			reply, rights = append(reply, dir...), unix.UnixRights(fd)
		}
	}
	if err != nil {
		reply = append([]byte{replyFailed}, err.Error()...)
	}
	return errors.Join(err, unix.Sendmsg(helperReply, reply, rights, nil, 0))
}

// enterAs enters the namespace and gives up root.
func enterAs(uid, gid int) error {
	// No process of the container's may trace this one, whose other threads
	// are root until all of them gave it up.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("closing itself to others: %w", err)
	}
	// Only a thread with a root and working folder of its own may enter
	// another mount namespace, and is the one that does.
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		return fmt.Errorf("parting from its other threads: %w", err)
	}
	if err := unix.Setns(helperNS, unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("its files can't be entered: %w", err)
	}
	_ = unix.Close(helperNS)
	if err := giveUpRoot(uid, gid); err != nil {
		return fmt.Errorf("giving up root: %w", err)
	}
	return nil
}

// folderFlags open a folder itself, not where a link points.
const folderFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// removeInside removes the socket and its folder with the name, uid's, from
// the one of socketDirs it is in.
func removeInside(name string, uid int) error {
	for _, dir := range socketDirs() {
		in, err := unix.Open(dir, folderFlags, 0)
		if err != nil {
			continue
		}
		own, err := unix.Openat(in, name, folderFlags, 0)
		if err != nil {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstat(own, &st); err != nil || int(st.Uid) != uid {
			continue
		}
		if err := unix.Unlinkat(own, devcontainer.AgentSocketFile, 0); err != nil && err != unix.ENOENT {
			return err
		}
		return unix.Unlinkat(in, name, unix.AT_REMOVEDIR)
	}
	return nil
}

// listenInside makes the socket in the first of socketDirs that takes it.
func listenInside(name string, uid int) (int, string, error) {
	var errs []error
	for _, dir := range socketDirs() {
		fd, err := listenIn(dir, name, uid)
		if err == nil {
			return fd, dir, nil
		}
		errs = append(errs, fmt.Errorf("no socket can be made in its %s: %w", dir, err))
	}
	return -1, "", errors.Join(errs...)
}

// onAllThreads makes the system call on every thread of the process. A
// binary with cgo, as the tests' can be, only makes it on this one, which
// is the only one that does anything in the container.
func onAllThreads(trap, a1, a2, a3 uintptr) error {
	_, _, errno := syscall.AllThreadsSyscall6(trap, a1, a2, a3, 0, 0, 0)
	if errno == syscall.ENOTSUP {
		_, _, errno = syscall.RawSyscall6(trap, a1, a2, a3, 0, 0, 0)
	}
	if errno != 0 {
		return errno
	}
	return nil
}

// giveUpRoot takes uid and gid for good, with no other group and no
// capability, also when uid is root's: a container's root is the server's
// uid 0 unless its ids are mapped.
func giveUpRoot(uid, gid int) error {
	if err := syscall.Setgroups([]int{}); err != nil {
		return err
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return err
	}
	for c := uintptr(0); c < 64; c++ {
		if err := onAllThreads(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, c, 0); errors.Is(err, unix.EINVAL) {
			break // The first one Linux doesn't know.
		} else if err != nil {
			return err
		}
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return err
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var none [2]unix.CapUserData
	err := onAllThreads(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&none[0])), 0) //nolint:gosec // G103: capset's arguments
	runtime.KeepAlive(&hdr)
	runtime.KeepAlive(&none)
	if err != nil {
		return err
	}
	return onAllThreads(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0)
}

// socketDirs are the folders the socket may go to, the best first: /tmp
// when it is on the container's own filesystem, where nothing else is
// likely to reach it. A mounted one, and /dev/shm, may be shared with the
// server or another container.
func socketDirs() []string {
	var root, tmp unix.Stat_t
	if unix.Lstat("/", &root) == nil && unix.Lstat("/tmp", &tmp) == nil && root.Dev == tmp.Dev {
		return []string{"/tmp", "/dev/shm"}
	}
	return []string{"/dev/shm", "/tmp"}
}

// listenIn makes a folder with the name in dir, which only uid may enter,
// and listens on a socket in it. It leaves the folder this thread's working
// one, so the socket's path is short and no part of it is looked up twice.
func listenIn(dir, name string, uid int) (_ int, err error) {
	in, err := unix.Open(dir, folderFlags, 0)
	if err != nil {
		return -1, err
	}
	defer func() { _ = unix.Close(in) }()
	unix.Umask(0o077)
	if err := unix.Mkdirat(in, name, 0o700); err != nil {
		return -1, err
	}
	defer func() {
		if err != nil {
			_ = unix.Unlinkat(in, name, unix.AT_REMOVEDIR)
		}
	}()
	own, err := unix.Openat(in, name, folderFlags, 0)
	if err != nil {
		return -1, err
	}
	defer func() { _ = unix.Close(own) }()
	var st unix.Stat_t
	if err := unix.Fstat(own, &st); err != nil {
		return -1, err
	}
	if int(st.Uid) != uid || st.Mode&0o7777 != 0o700 {
		return -1, errors.New("another took its folder's place")
	}
	if err := unix.Fchdir(own); err != nil {
		return -1, err
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return -1, err
	}
	unix.Umask(0o177)
	if err = unix.Bind(fd, &unix.SockaddrUnix{Name: devcontainer.AgentSocketFile}); err == nil {
		if err = unix.Listen(fd, 16); err == nil {
			return fd, nil
		}
		_ = unix.Unlink(devcontainer.AgentSocketFile)
	}
	_ = unix.Close(fd)
	return -1, err
}
