package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/josegonzalez/tidepool/internal/devcontainer"
	"github.com/josegonzalez/tidepool/internal/directsession"
)

// A socket for the owner's forwarded SSH agent in their devcontainer
// (§7.20.3). The agent opens the container's mount namespace, checks once
// more that it is the container's, and starts a helper, its own binary as
// container-socket, that enters it, gives up root for the remote user's
// ids, and only then makes the socket. So a path the container chose, as
// a symlink in the socket's place, gets no more than the remote user has.
// The listener goes to the session's login shell, and the agent keeps
// nothing of it. Another helper removes the socket when the session ended.

// ContainerSocketCommand is the hidden command the agent runs, as root, to
// make a socket in a container.
const ContainerSocketCommand = "container-socket"

// maxSocketHelpers is how many helpers run at once. One a filesystem in
// the container holds up counts until it ends.
const maxSocketHelpers = 4

// removeSocketTime bounds removing a socket.
const removeSocketTime = 5 * time.Second

// socketJob is what a helper does in a container: it makes the socket in
// the folder with the name, for uid and gid, or removes both.
type socketJob struct {
	uid, gid int
	name     string
	remove   bool
}

// socketRunner has a helper do the job in the mount namespace ns, and
// returns the listener of a socket it made and the folder that one's own is
// in.
type socketRunner func(ns *os.File, j socketJob) (*os.File, string, error)

// containerSockets makes the sockets.
type containerSockets struct {
	c *containerStreams
	// self is the agent's binary, DefaultExecutable when empty.
	self string
	// proc is /proc but in tests, and help runs a helper.
	proc string
	help socketRunner

	helpers chan struct{}
	// stuck is how many of the helpers were given up on and still run.
	stuck atomic.Int32
}

func newContainerSockets(c *containerStreams, self string) *containerSockets {
	if self == "" {
		self = DefaultExecutable
	}
	s := &containerSockets{c: c, self: self, proc: "/proc", helpers: make(chan struct{}, maxSocketHelpers)}
	s.help = func(ns *os.File, j socketJob) (*os.File, string, error) {
		return runSocketHelper(ns, j, func(args ...string) *exec.Cmd {
			return exec.Command(s.self, args...) //nolint:gosec // G204: the agent's own binary
		})
	}
	return s
}

// open makes a socket in the devcontainer of the account with the uid, for
// the user r names there.
func (s *containerSockets) open(ctx context.Context, uid int, r directsession.AgentRequest) (*directsession.AgentSocket, error) {
	a := s.c.account()
	if a == nil {
		return nil, errors.New("the agent hasn't read its plan yet; try again in a moment")
	}
	if a.Uid != uid || uid <= 0 {
		return nil, errors.New("only the server's owner has a devcontainer")
	}
	j := socketJob{}
	var groups []string
	ns, target, err := s.enter(ctx, r.Container, func(dir string) (err error) {
		j.uid, j.gid, groups, err = readContainer(dir, r.Container, r)
		return err
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = ns.Close() }()
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	j.name = devcontainer.AgentSocketPrefix + hex.EncodeToString(b)
	remove := func(ctx context.Context) { s.remove(ctx, target.id, j) }
	ln, in, err := s.run(ctx, ns, j, remove)
	if err != nil {
		return nil, err
	}
	return &directsession.AgentSocket{Listener: ln, Remove: remove, AgentAccepted: directsession.AgentAccepted{
		Path: devcontainer.AgentSocketPath(in, j.name), PID: target.pid, Cgroups: groups}}, nil
}

// remove removes the socket j made in the container with the id, if that
// still runs. One in a container that stopped is dead.
func (s *containerSockets) remove(ctx context.Context, id string, j socketJob) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), removeSocketTime)
	defer cancel()
	ns, _, err := s.enter(ctx, id, func(string) error { return nil })
	if err != nil {
		return
	}
	defer func() { _ = ns.Close() }()
	j.remove = true
	_, _, _ = s.run(ctx, ns, j, nil)
}

// enter opens the mount namespace of the owner's running devcontainer, and
// has read read the /proc folder of its process, only when it is the one
// with the id.
func (s *containerSockets) enter(ctx context.Context, id string, read func(dir string) error) (_ *os.File, target containerProcess, err error) {
	if target, err = s.c.checks.do(ctx, false, s.c.running); err != nil {
		return nil, target, err
	}
	if target.id != id {
		return nil, target, errors.New("the devcontainer changed as the session started")
	}
	dir := s.proc + "/" + strconv.Itoa(target.pid)
	ns, err := os.Open(dir + "/ns/mnt") //nolint:gosec // G304: the namespace of a process docker named
	if err != nil {
		return nil, target, fmt.Errorf("its files can't be reached: %w", err)
	}
	defer func() {
		if err != nil {
			_ = ns.Close()
		}
	}()
	if err := read(dir); err != nil {
		return nil, target, err
	}
	// The process may have ended and its id been taken since docker named
	// it: what was opened and read is the container's only when it still
	// runs as that process.
	again, err := s.c.checks.do(ctx, true, s.c.running)
	if err != nil {
		return nil, target, err
	}
	if again != target {
		return nil, target, errors.New("the devcontainer changed as the session started")
	}
	if own, err := os.Stat(s.proc + "/self/ns/mnt"); err != nil {
		return nil, target, err
	} else if theirs, err := ns.Stat(); err != nil || os.SameFile(own, theirs) {
		return nil, target, errors.New("its process has the server's own files")
	}
	return ns, target, nil
}

// readContainer reads, from the /proc folder of a process of the container
// with the id, the ids on the server of r's, and its control groups.
func readContainer(dir, id string, r directsession.AgentRequest) (uid, gid int, groups []string, err error) {
	files := map[string][]byte{}
	for _, name := range []string{"uid_map", "gid_map", "cgroup"} {
		b, err := os.ReadFile(dir + "/" + name) //nolint:gosec // G304: a process's own files in /proc
		if err != nil {
			return 0, 0, nil, fmt.Errorf("its process can't be read: %w", err)
		}
		files[name] = b
	}
	if uid, err = devcontainer.HostID(files["uid_map"], r.UID); err != nil {
		return 0, 0, nil, err
	}
	if gid, err = devcontainer.HostID(files["gid_map"], r.GID); err != nil {
		return 0, 0, nil, err
	}
	groups, err = devcontainer.ContainerCgroups(files["cgroup"], id)
	return uid, gid, groups, err
}

var (
	// errSocketTime means the helper took too long.
	errSocketTime = errors.New("making its socket took too long")
	// errSocketStuck means every helper there may be is held up.
	errSocketStuck = errors.New("the devcontainer's files don't answer")
)

// run runs a helper, for as long as ctx lets it, and at once fails when
// all there may be are held up. One that can't be waited for any longer
// keeps its place until it ends, and what it made is removed then, also
// when it was killed before it said so.
func (s *containerSockets) run(ctx context.Context, ns *os.File, j socketJob, remove func(context.Context)) (*os.File, string, error) {
	if s.stuck.Load() >= maxSocketHelpers {
		return nil, "", errSocketStuck
	}
	select {
	case s.helpers <- struct{}{}:
	case <-ctx.Done():
		return nil, "", errSocketTime
	}
	// The helper's own, since the caller closes ns once ctx ended.
	own, err := dupFile(ns)
	if err != nil {
		<-s.helpers
		return nil, "", err
	}
	type result struct {
		ln  *os.File
		dir string
		err error
	}
	done := make(chan result, 1)
	go func() {
		ln, dir, err := s.help(own, j)
		_ = own.Close()
		<-s.helpers
		done <- result{ln, dir, err}
	}()
	select {
	case r := <-done:
		if r.err != nil && ctx.Err() != nil && remove != nil {
			go remove(ctx) // Killed as its time ended.
		}
		return r.ln, r.dir, r.err
	case <-ctx.Done():
		s.stuck.Add(1)
		go func() {
			r := <-done
			s.stuck.Add(-1)
			if r.ln != nil {
				_ = r.ln.Close()
			}
			if remove != nil {
				remove(ctx)
			}
		}()
		return nil, "", errSocketTime
	}
}
