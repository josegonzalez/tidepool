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
// nothing of it.

// ContainerSocketCommand is the hidden command the agent runs, as root, to
// make a socket in a container.
const ContainerSocketCommand = "container-socket"

// maxSocketHelpers is how many helpers run at once. One a filesystem in
// the container holds up counts until it ends.
const maxSocketHelpers = 4

// socketMaker makes a socket in the mount namespace ns, for uid and gid,
// in a new folder with the name, and returns its listener and the folder
// that one is in.
type socketMaker func(ns *os.File, uid, gid int, name string) (*os.File, string, error)

// containerSockets makes the sockets.
type containerSockets struct {
	c *containerStreams
	// self is the agent's binary, DefaultExecutable when empty.
	self string
	// off, when it reports true, keeps SSH agents out of devcontainers. Nil
	// is on.
	off func() bool
	// proc is /proc but in tests, and make the helper.
	proc string
	make socketMaker

	helpers chan struct{}
}

func newContainerSockets(c *containerStreams, self string) *containerSockets {
	if self == "" {
		self = DefaultExecutable
	}
	s := &containerSockets{c: c, self: self, proc: "/proc", helpers: make(chan struct{}, maxSocketHelpers)}
	s.make = func(ns *os.File, uid, gid int, name string) (*os.File, string, error) {
		return runSocketHelper(ns, uid, gid, name, func(args ...string) *exec.Cmd {
			return exec.Command(s.self, args...) //nolint:gosec // G204: the agent's own binary
		})
	}
	return s
}

// open makes a socket in the devcontainer of the account with the uid, for
// the user r names there, and returns its listener.
func (s *containerSockets) open(ctx context.Context, uid int, r directsession.AgentRequest) (directsession.AgentAccepted, *os.File, error) {
	none := directsession.AgentAccepted{}
	if a := s.c.account(); a == nil || a.Uid != uid || uid <= 0 {
		return none, nil, errors.New("only the server's owner has a devcontainer")
	}
	if s.off != nil && s.off() {
		return directsession.AgentAccepted{Off: true}, nil, nil
	}
	target, err := s.c.checks.do(ctx, false, s.c.running)
	if err != nil {
		return none, nil, err
	}
	if target.id != r.Container {
		return none, nil, errors.New("the devcontainer changed as the session started")
	}
	dir := s.proc + "/" + strconv.Itoa(target.pid)
	ns, err := os.Open(dir + "/ns/mnt") //nolint:gosec // G304: the namespace of a process docker named
	if err != nil {
		return none, nil, fmt.Errorf("its files can't be reached: %w", err)
	}
	defer func() { _ = ns.Close() }()
	hostUID, hostGID, groups, err := readContainer(dir, target.id, r)
	if err != nil {
		return none, nil, err
	}
	// The process may have ended and its id been taken since docker named
	// it: what was opened and read is the container's only when it still
	// runs as that process.
	again, err := s.c.checks.do(ctx, true, s.c.running)
	if err != nil {
		return none, nil, err
	}
	if again != target {
		return none, nil, errors.New("the devcontainer changed as the session started")
	}
	if own, err := os.Stat(s.proc + "/self/ns/mnt"); err != nil {
		return none, nil, err
	} else if theirs, err := ns.Stat(); err != nil || os.SameFile(own, theirs) {
		return none, nil, errors.New("its process has the server's own files")
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	name := devcontainer.AgentSocketPrefix + hex.EncodeToString(b)
	ln, in, err := s.run(ctx, ns, hostUID, hostGID, name)
	if err != nil {
		return none, nil, err
	}
	return directsession.AgentAccepted{Path: devcontainer.AgentSocketPath(in, name), PID: target.pid, Cgroups: groups}, ln, nil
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

// errSocketTime means the helper took too long.
var errSocketTime = errors.New("making its socket took too long")

// run runs the helper, for as long as ctx lets it. One that can't be
// waited for any longer keeps its place among maxSocketHelpers.
func (s *containerSockets) run(ctx context.Context, ns *os.File, uid, gid int, name string) (*os.File, string, error) {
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
		defer func() { <-s.helpers }()
		defer func() { _ = own.Close() }()
		ln, dir, err := s.make(own, uid, gid, name)
		done <- result{ln, dir, err}
	}()
	select {
	case r := <-done:
		return r.ln, r.dir, r.err
	case <-ctx.Done():
		go func() {
			if r := <-done; r.ln != nil {
				_ = r.ln.Close()
			}
		}()
		return nil, "", errSocketTime
	}
}
