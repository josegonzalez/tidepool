package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/devcontainer"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Ports in the owner's devcontainer (§7.20.3). A container stream
// connects to the port on the loopback of the owner's devcontainer,
// inside its network namespace, so a port forward (-L) to localhost and
// a preview reach what runs in the container: the agent, root, enters
// the namespace of the container's process for the connection alone.
// Only the container the owner's record names, that docker inspect says
// is running with that id, is entered, checked before each dial and
// again once its namespace is open. On a server whose owner has none
// running the agent says so, and the gateway forwards through sshd; with
// Header.Fallback, a preview's, it connects to the server's own loopback
// then, and when nothing in the container listens on the port. When
// Docker can't say, the stream is refused rather than sent to a port of
// the server's.

// containerTimeout bounds asking Docker about the container and
// connecting in it.
const containerTimeout = 10 * time.Second

// errNoContainer means the owner has no devcontainer running.
var errNoContainer = errors.New("the owner has no devcontainer running")

// containerStreams serves container streams, and passes the rest on to
// next.
type containerStreams struct {
	next tunnel.StreamHandler
	// host serves the container streams that go to the server's own
	// loopback. Its connections aren't among the gateway's to sshd,
	// which a revocation of direct access leaves (conns.go).
	host tunnel.StreamHandler
	// account is the account of the agent's plan, the owner's, nil
	// until the agent has read it.
	account func() *gen.AgentAccount
	// dir holds the records, devcontainer.Dir when empty; trusted
	// checks them (devcontainer.RootOnly when nil).
	dir     string
	trusted func(os.FileInfo) bool
	// docker is where the docker CLI may be, devcontainer.DockerPaths
	// when nil; inspect runs it (exec when nil).
	docker  []string
	inspect func(ctx context.Context, docker string, args ...string) ([]byte, error)
	// inNetns runs dial in the network namespace of the process pid,
	// calling check once the namespace is open and dialing only when it
	// passes (netnsDial when nil).
	inNetns netnsDialer

	checks sharedCheck
}

// netnsDialer is netnsDial's type.
type netnsDialer func(ctx context.Context, pid int, check func() error, dial func() (net.Conn, error)) (net.Conn, error)

// newStreams serves an agent's dial and container streams with next, or
// on its loopback when nil, whose dial streams, the gateway's, connect
// with gateway.
func newStreams(next tunnel.StreamHandler, gateway func(ctx context.Context, network, addr string) (net.Conn, error), account func() *gen.AgentAccount) *containerStreams {
	c := &containerStreams{next: next, host: next, account: account}
	if next == nil {
		c.next, c.host = tunnel.LoopbackDialer{Dial: gateway}, tunnel.LoopbackDialer{}
	}
	return c
}

// ServeStream implements tunnel.StreamHandler.
func (c *containerStreams) ServeStream(ctx context.Context, h tunnel.Header, s *tunnel.Stream) {
	if h.Type != tunnel.TypeContainer {
		c.next.ServeStream(ctx, h, s)
		return
	}
	addrs := loopbackAddrs(h.Host)
	if addrs == nil || h.Port < 1 || h.Port > 65535 {
		s.Refuse("only a port of the loopback can be reached")
		return
	}
	dctx, cancel := context.WithTimeout(ctx, containerTimeout)
	defer cancel()
	conn, err := c.dial(dctx, addrs, h.Port)
	switch {
	case errors.Is(err, errNoContainer), h.Fallback && nothingListens(err):
		if h.Fallback {
			c.host.ServeStream(ctx, h, s)
			return
		}
		s.RefuseNoContainer()
		return
	case nothingListens(err):
		s.Refuse(fmt.Sprintf("nothing in the devcontainer listens on port %d", h.Port))
		return
	case err != nil:
		s.Refuse("the devcontainer can't be reached: " + err.Error())
		return
	}
	if err := s.Accept(); err != nil {
		_ = conn.Close()
		return
	}
	s.ServeContainer(ctx, h, conn)
}

// loopbackAddrs are the addresses a container stream's host is tried
// at, in order, none for a host that isn't the loopback's.
func loopbackAddrs(host string) []string {
	switch host {
	case "", "localhost":
		return []string{"127.0.0.1", "::1"}
	case "127.0.0.1", "::1":
		return []string{host}
	}
	return nil
}

// nothingListens reports whether err is a loopback address nothing
// listens on, or that isn't there, as ::1 without IPv6.
func nothingListens(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT)
}

// dial connects to the port in the owner's devcontainer, at the first of
// addrs something listens on. errNoContainer when none is running.
func (c *containerStreams) dial(ctx context.Context, addrs []string, port int) (net.Conn, error) {
	// A server without a record is told apart without asking Docker,
	// which keeps the gateway's question on every forward quick.
	if _, err := c.record(); err != nil {
		return nil, err
	}
	target, err := c.checks.do(ctx, false, c.running)
	if err != nil {
		return nil, err
	}
	inNetns := c.inNetns
	if inNetns == nil {
		inNetns = netnsDial
	}
	return inNetns(ctx, target.pid, func() error {
		again, err := c.checks.do(ctx, true, c.running)
		switch {
		case errors.Is(err, errNoContainer):
			// It was there a moment ago: the stream isn't sent to the
			// server for that.
			return errors.New("it stopped while it was being entered")
		case err == nil && again != target:
			return errors.New("it changed while it was being entered")
		}
		return err
	}, func() (net.Conn, error) {
		var conn net.Conn
		var err error
		for _, addr := range addrs {
			conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
			if err == nil || !nothingListens(err) {
				break
			}
		}
		return conn, err
	})
}

// record is the owner's record of a devcontainer. errNoContainer when
// there is none, or it says why sessions can't use it.
func (c *containerStreams) record() (devcontainer.Record, error) {
	dir := c.dir
	if dir == "" {
		dir = devcontainer.Dir
	}
	a := c.account()
	if a == nil {
		// Whose record counts isn't known yet, unless there is none.
		if entries, err := os.ReadDir(dir); errors.Is(err, fs.ErrNotExist) || (err == nil && len(entries) == 0) {
			return devcontainer.Record{}, errNoContainer
		}
		return devcontainer.Record{}, errors.New("the agent hasn't read its plan yet; try again in a moment")
	}
	if a.Uid <= 0 {
		return devcontainer.Record{}, errNoContainer
	}
	rec, err := devcontainer.Read(dir, a.Uid, c.trusted)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && rec.Error != "") {
		return devcontainer.Record{}, errNoContainer
	}
	return rec, err
}

// containerProcess is a running container and the process whose network
// namespace a dial enters.
type containerProcess struct {
	id  string
	pid int
}

// running is the owner's devcontainer as Docker says it runs now: the
// container the owner's record names, by that id. errNoContainer when
// there is none, or it is one sessions can't enter.
func (c *containerStreams) running(ctx context.Context) (containerProcess, error) {
	rec, err := c.record()
	if err != nil {
		return containerProcess{}, err
	}
	docker := devcontainer.FindDocker(c.docker)
	if docker == "" {
		return containerProcess{}, errors.New("the docker CLI isn't installed")
	}
	inspect := c.inspect
	if inspect == nil {
		inspect = devcontainer.RunDocker
	}
	// Asked as the login shell asks, so a session and a dial agree on
	// whether the container can be entered.
	st, err := devcontainer.ContainerState(ctx, inspect, docker, "", rec.Container)
	switch {
	case errors.Is(err, devcontainer.ErrNoContainer):
		return containerProcess{}, errNoContainer
	case err != nil:
		return containerProcess{}, fmt.Errorf("docker didn't answer: %w", err)
	case !st.Usable(rec.Container):
		return containerProcess{}, errNoContainer
	case st.Pid <= 0:
		return containerProcess{}, errors.New("docker named no process of it")
	}
	return containerProcess{id: st.ID, pid: st.Pid}, nil
}

// sharedCheck asks Docker one question at a time for the dials that
// arrive together, so many connections, as a public preview's visitors
// can make, don't each run docker.
type sharedCheck struct {
	mu sync.Mutex
	// now is the question being asked, and next the one asked after it.
	now, next *containerCheck
}

type containerCheck struct {
	done chan struct{}
	p    containerProcess
	err  error
}

// do returns ask's answer to a question shared with other dials. A fresh
// one was asked only after do was called, as the check made once a
// namespace is open must be.
func (s *sharedCheck) do(ctx context.Context, fresh bool, ask func(context.Context) (containerProcess, error)) (containerProcess, error) {
	s.mu.Lock()
	q := s.now
	switch {
	case q == nil:
		q = &containerCheck{done: make(chan struct{})}
		s.now = q
		go s.run(context.WithoutCancel(ctx), ask)
	case fresh:
		if s.next == nil {
			s.next = &containerCheck{done: make(chan struct{})}
		}
		q = s.next
	}
	s.mu.Unlock()
	select {
	case <-q.done:
		return q.p, q.err
	case <-ctx.Done():
		return containerProcess{}, ctx.Err()
	}
}

// run asks the questions until none waits. ctx is one no dial's end
// cancels, since others wait for them too.
func (s *sharedCheck) run(ctx context.Context, ask func(context.Context) (containerProcess, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.now != nil {
		q := s.now
		s.mu.Unlock()
		actx, cancel := context.WithTimeout(ctx, containerTimeout)
		q.p, q.err = ask(actx)
		cancel()
		s.mu.Lock()
		// A dial that comes once q is answered asks anew.
		s.now, s.next = s.next, nil
		close(q.done)
	}
}
