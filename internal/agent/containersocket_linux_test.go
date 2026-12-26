package agent

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/josegonzalez/tidepool/internal/devcontainer"
)

// The variables that have the test binary be one of the processes of the
// tests below.
const (
	mountHelper  = "TIDEPOOL_TEST_MOUNT_HELPER"
	socketHelper = "TIDEPOOL_TEST_SOCKET_HELPER"
	rootGiver    = "TIDEPOOL_TEST_ROOT_GIVER"
	socketDialer = "TIDEPOOL_TEST_SOCKET_DIALER"
)

// TestMountHelper is a container's process in the tests: in a mount
// namespace of its own it has filesystems at /tmp and /dev/shm that nobody
// else has, does what its variable says with them, and waits.
func TestMountHelper(t *testing.T) {
	how := os.Getenv(mountHelper)
	if how == "" {
		t.Skip("run by TestContainerSocket")
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"/tmp", "/dev/shm"} {
		if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "mode=1777"); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	switch how {
	case "not theirs":
		// A folder that only root may write.
		err = errors.Join(os.Mkdir("/tmp/root", 0o755), unix.Unmount("/dev/shm", 0))
		err = errors.Join(err, unix.Mount("/tmp/root", "/dev/shm", "", unix.MS_BIND, ""))
	case "closed":
		err = errors.Join(os.Chmod("/tmp", 0o755), os.Chmod("/dev/shm", 0o755))
	}
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("mounted")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// TestSocketHelper is the helper in the tests.
func TestSocketHelper(t *testing.T) {
	f := strings.Fields(os.Getenv(socketHelper))
	if len(f) < 3 {
		t.Skip("run by TestContainerSocket")
	}
	uid, _ := strconv.Atoi(f[0])
	gid, _ := strconv.Atoi(f[1])
	_ = ServeContainerSocket(uid, gid, f[2], len(f) == 4)
}

// TestRootGiver gives up root for its uid and shows what it has left.
func TestRootGiver(t *testing.T) {
	uid, err := strconv.Atoi(os.Getenv(rootGiver))
	if err != nil {
		t.Skip("run by TestGiveUpRoot")
	}
	runtime.LockOSThread()
	if err := giveUpRoot(uid, uid); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/self/task/%d/status", unix.Gettid()))
	fmt.Printf("%s%v\n", b, err)
}

// TestSocketDialer connects to the socket it is told, and shows the error.
func TestSocketDialer(t *testing.T) {
	path := os.Getenv(socketDialer)
	if path == "" {
		t.Skip("run by TestContainerSocket")
	}
	c, err := net.Dial("unix", path)
	if err == nil {
		_ = c.Close()
	}
	fmt.Println("dialed:", err)
}

// needRoot skips a test only root can run (mise run test:root, and CI's
// test job).
func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("only root can take other uids and enter mount namespaces")
	}
}

// TestGiveUpRoot: the helper has one uid and gid, no other group and no
// capability it could get back, also as root in a container.
func TestGiveUpRoot(t *testing.T) {
	t.Parallel()
	needRoot(t)
	for _, uid := range []int{0, 2147480500} {
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestRootGiver$", "-test.v") // #nosec G204 -- the test's own binary.
		cmd.Env = []string{rootGiver + "=" + strconv.Itoa(uid), noRaceSleep}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Groups: []uint32{4, 27}}}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		id := fmt.Sprintf(`\s%d\s%d\s%d\s%d\n`, uid, uid, uid, uid)
		for _, want := range []string{`Uid:` + id, `Gid:` + id, `Groups:\s*\n`, `CapInh:\s0+\n`, `CapPrm:\s0+\n`, `CapEff:\s0+\n`,
			`CapBnd:\s0+\n`, `CapAmb:\s0+\n`, `NoNewPrivs:\s1\n`} {
			if !regexp.MustCompile(want).Match(out) {
				t.Errorf("uid %d: no %q in\n%s", uid, want, out)
			}
		}
	}
}

// TestContainerSocket makes sockets in another mount namespace, which only
// the user they are for reaches, and none where that user may not.
func TestContainerSocket(t *testing.T) {
	t.Parallel()
	needRoot(t)
	const uid, gid = 2147480510, 2147480511
	name := devcontainer.AgentSocketPrefix + "0a"
	for how, wantErr := range map[string]string{"plain": "", "not theirs": "", "closed": "no socket can be made in its /dev/shm: permission denied"} {
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestMountHelper$") // #nosec G204 -- the test's own binary.
		cmd.Env = []string{mountHelper + "=" + how, noRaceSleep}
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}
		in, _ := cmd.StdinPipe()
		out, _ := cmd.StdoutPipe()
		if err := cmd.Start(); errors.Is(err, fs.ErrPermission) {
			t.Skip("making a mount namespace needs more than this container's root")
		} else if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
		if line, err := bufio.NewReader(out).ReadString('\n'); line != "mounted\n" {
			t.Fatalf("%s: the container's process printed %q, %v", how, line, err)
		}
		ns, err := os.Open(fmt.Sprintf("/proc/%d/ns/mnt", cmd.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ns.Close() })
		help := func(j socketJob) (*os.File, string, error) {
			return runSocketHelper(ns, j, func(args ...string) *exec.Cmd {
				c := exec.Command("/proc/self/exe", "-test.run=^TestSocketHelper$") // #nosec G204 -- the test's own binary.
				c.Env = []string{socketHelper + "=" + strings.Join(append([]string{args[2], args[4], args[6]}, args[7:]...), " "), noRaceSleep}
				return c
			})
		}
		ln, dir, err := help(socketJob{uid: uid, gid: gid, name: name})
		if wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), wantErr) {
				t.Errorf("%s: %v", how, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", how, err)
		}
		want := "/dev/shm"
		if how == "not theirs" {
			want = "/tmp"
		}
		if dir != want {
			t.Errorf("%s: in %s", how, dir)
		}
		path := devcontainer.AgentSocketPath(dir, name)
		if _, err := os.Lstat(filepath.Dir(path)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: the folder is outside the container: %v", how, err)
		}
		inside := fmt.Sprintf("/proc/%d/root%s", cmd.Process.Pid, path)
		for p, mode := range map[string]os.FileMode{filepath.Dir(inside): fs.ModeDir | 0o700, inside: fs.ModeSocket | 0o600} {
			info, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != uid || st.Gid != gid || info.Mode() != mode {
				t.Errorf("%s: %s is %v of %+v", how, p, info.Mode(), info.Sys())
			}
		}
		l, err := net.FileListener(ln)
		if err != nil {
			t.Fatal(err)
		}
		_ = ln.Close()
		accepted := make(chan struct{}, 1)
		go func() {
			if c, err := l.Accept(); err == nil {
				_ = c.Close()
				accepted <- struct{}{}
			}
		}()
		c, err := net.Dial("unix", inside)
		if err != nil {
			t.Fatal(err)
		}
		<-accepted
		_ = c.Close()
		_ = l.Close()
		// Another user's stays, the user's own goes, and then there is none.
		for _, u := range []int{uid + 5, uid, uid} {
			_, _, err := help(socketJob{uid: u, gid: gid, name: name, remove: true})
			_, serr := os.Lstat(filepath.Dir(inside))
			if err != nil || errors.Is(serr, fs.ErrNotExist) != (u == uid) {
				t.Errorf("%s: removed as %d: %v, %v", how, u, err, serr)
			}
		}
	}
}

// TestSocketFolderIsTheUsers: another uid doesn't get to the socket.
func TestSocketFolderIsTheUsers(t *testing.T) {
	t.Parallel()
	needRoot(t)
	dir, err := os.MkdirTemp("/tmp", "tidepool-socket-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := errors.Join(os.Chmod(dir, 0o1777), os.Mkdir(dir+"/x", 0o700), os.Chown(dir+"/x", 2147480520, 2147480520)); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", dir+"/x/s")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if err := errors.Join(os.Chown(dir+"/x/s", 2147480520, 2147480520), os.Chmod(dir+"/x/s", 0o600)); err != nil {
		t.Fatal(err)
	}
	for uid, want := range map[uint32]string{2147480520: "dialed: <nil>", 2147480521: "permission denied"} {
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestSocketDialer$") // #nosec G204 -- the test's own binary.
		cmd.Env = []string{socketDialer + "=" + dir + "/x/s", noRaceSleep}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		if out, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(out, []byte(want)) {
			t.Errorf("uid %d: %v\n%s", uid, err, out)
		}
	}
}
