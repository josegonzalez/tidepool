package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// The gateway's own way to sshd (PRD §7.11.3). sshd's listener takes only
// so many connections that haven't logged in (MaxStartups), and counts
// those of a server's users, who reach it on the loopback too, with the
// gateway's. So the gateway's connections each get an sshd that the
// listener doesn't start (sshd -i), with the listener's options:
//
//   - With systemd, a socket unit starts it, and listens in a network
//     namespace that only root can enter. Systemd gives each connection a
//     unit of its own, in SELinux's domain for sshd, so its sessions
//     outlive the agent and share no limit on memory with it.
//   - Without, the agent starts it with one end of a TCP connection to
//     itself. Nothing ties what a session leaves to the agent then.
//
// The listener stays the way when neither works.

// The units of the private listener and where its network namespace is.
// They are in /run, so nothing is left after a restart of the machine.
const (
	ownUnitDir  = "/run/systemd/system"
	ownSocket   = "tidepool-sshd.socket"
	ownService  = "tidepool-sshd@.service"
	ownNet      = "/run/tidepool-sshd/net"
	selinuxMode = "/sys/fs/selinux/enforce"
)

const (
	// ownWait bounds what the gateway's own sshd has to greet a
	// connection, so there is time left for the listener.
	ownWait = 5 * time.Second
	// ownSetUp bounds setting the private listener up.
	ownSetUp = 30 * time.Second
	// ownRetry is how long after it failed to set the private listener up
	// the agent tries again.
	ownRetry = 30 * time.Second
	// ownSystemd is the first systemd whose sockets can be in another network
	// namespace. One before it would have the socket listen for everyone.
	ownSystemd = 242
	// ownMaxConns is far more than a tunnel's connections, and what users
	// can have left of earlier ones within ownLeft: past it, systemd turns
	// the gateway away.
	ownMaxConns = 1 << 16
	// ownLeft is what the processes of a connection have to end by
	// themselves once it closed.
	ownLeft = 10 * time.Second
	// ownCloses is how many times that root's has when it isn't the user's
	// that keeps it, as while PAM closes a session slowly: 5 minutes.
	ownCloses = 30
	// ownStartedName lists, in the agent's state folder, the sshds that the
	// agent started, a pid and a start time each.
	ownStartedName = "sshd-started"
	// ownLogName is the log, in the agent's state folder, of the sshds that
	// it starts, where the listener writes its own to stderr.
	ownLogName = "sshd-gateway.log"
)

// sshdHost is what ownSSHD asks of the kernel.
type sshdHost interface {
	// makeNet has a network namespace at path, which only root can enter,
	// with its loopback up, unless one is there.
	makeNet(path string) error
	// inNet runs f on a thread in the network namespace at path.
	inNet(path string, f func() error) error
	// start runs the program in a session of its own, with conn as its
	// input and output, and has it reaped when it ends.
	start(name string, args []string, conn *os.File) (pid int, err error)
}

// ownSSHD connects to an sshd for the gateway past sshd's listener.
type ownSSHD struct {
	steps   steps
	host    sshdHost
	log     *slog.Logger
	connect func(ctx context.Context, network, addr string) (net.Conn, error)
	// off reports whether the gateway's connections go to the listener.
	off func() bool

	// mu is held while an sshd is made ready, which can take ownSetUp.
	mu sync.Mutex
	// from is the listener whose options opts are.
	from *sshdListener
	opts []string
	// untold is why the options of the listener seen last can't be told, nil
	// when they were. Those read before it don't count then.
	untold error
	// stderr is whether that listener logs to its stderr.
	stderr bool
	// limitsOf is the listener whose unit was looked at for limits, and
	// swept is set once what earlier agents left was looked for.
	limitsOf procID
	swept    bool
	// units is the service unit in place, "" for none by this agent.
	units string
	// owed is set while systemd hasn't read its units since the socket's
	// file was removed.
	owed bool
	// failed is why the private listener isn't there, at the time tried.
	failed error
	tried  time.Time
	// gone is set when nothing answered on the private listener.
	gone atomic.Bool
	// leftFor is ownLeft, or less in a test.
	leftFor time.Duration

	startMu sync.Mutex
	// started are the sshds of ownStartedName.
	started map[procID]bool

	sayMu sync.Mutex
	// said is the last failure that was logged.
	said string
}

func newOwnSSHD(sys System, dir string, c clock.Clock, log *slog.Logger, off func() bool) *ownSSHD {
	return &ownSSHD{steps: steps{sys: sys, stateDir: dir, clock: c}, host: kernel{}, log: log, connect: (&net.Dialer{}).DialContext, off: off, leftFor: ownLeft, started: map[procID]bool{}}
}

// ownConn is a connection to an sshd of the gateway's own.
type ownConn struct {
	net.Conn
	// first is what sshd sent before the connection was handed on.
	first []byte
	// pid is the sshd that the agent started for it, and monitor that
	// process once it greeted. For one that systemd started, sockets reads
	// the kernel's tables of the TCP sockets of its network.
	pid     int
	monitor procID
	sockets readSockets
	// opts are the options its sshd was started with.
	opts []string
}

func (c *ownConn) Read(b []byte) (int, error) {
	if len(c.first) > 0 {
		n := copy(b, c.first)
		c.first = c.first[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

// errOwnOff is that the gateway's connections go to sshd's listener.
var errOwnOff = errors.New("off")

// dial starts an sshd and returns the connection to it, once it greeted.
// Any error leaves the listener to be tried: a greeting comes before sshd
// decides on anything, so nobody it refused gets another try.
func (o *ownSSHD) dial(ctx context.Context) (*ownConn, error) {
	if o.off() {
		return nil, errOwnOff
	}
	ctx, cancel := context.WithTimeout(ctx, ownWait)
	defer cancel()
	c, err := o.open(ctx)
	if err == nil {
		if err = c.greeting(ctx); err != nil {
			_ = c.Close()
			err = o.whyNot(ctx, c.opts, err)
		} else if err = o.identify(c); err != nil {
			_ = c.Close()
		}
	}
	o.sayMu.Lock()
	defer o.sayMu.Unlock()
	if err != nil {
		if o.said != err.Error() && !errors.Is(err, context.Canceled) && !errors.Is(err, errOwnOff) {
			o.said = err.Error()
			o.log.Warn("agent: the gateway reaches sshd through its listener, where users of the machine can keep it out",
				slog.String("reason", o.said))
		}
		return nil, err
	}
	o.said = ""
	return c, nil
}

// greeting waits for sshd's first bytes.
func (c *ownConn) greeting(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Unix(1, 0)) })
	b := make([]byte, 256)
	n, err := c.Conn.Read(b)
	if !stop() {
		return cmp.Or(ctx.Err(), err)
	}
	if err != nil {
		return err
	}
	if !strings.HasPrefix(string(b[:n]), "SSH-") {
		return fmt.Errorf("it answered %q", b[:n])
	}
	c.first = b[:n]
	return nil
}

// identify tells which process serves a connection whose sshd the agent
// started. It has to wait for the greeting: right after the start the
// process can still have the agent's name. One that can't be told isn't
// used, as taking away direct access would end it.
func (o *ownSSHD) identify(c *ownConn) error {
	if c.sockets != nil {
		return nil
	}
	// One that ended is gone, and another process may have its pid, but not
	// this process as its parent.
	p, ok := readSSHD(o.steps.sys, c.pid)
	if !ok || p.ppid != os.Getpid() {
		return errors.New("the agent can't tell which process is the sshd it started for a connection")
	}
	c.monitor = p.procID
	o.noteStarted(p.procID)
	return nil
}

// whyNot is err with what sshd says of its settings, as when someone broke
// them: the listener goes on with those it read before.
func (o *ownSSHD) whyNot(ctx context.Context, started []string, err error) error {
	err = fmt.Errorf("the sshd started for a connection didn't greet: %w", err)
	opts := []string{"-t"}
	for i, w := range started {
		// The reason would go to the log.
		if w != "-E" && (i == 0 || started[i-1] != "-E") {
			opts = append(opts, w)
		}
	}
	sshd, lerr := o.steps.sys.LookPath("sshd")
	if lerr != nil || ctx.Err() != nil {
		return err
	}
	out := newTail(maxStepOutput)
	if o.steps.runSSHD(ctx, out, o.steps.runningSSHD(sshd), opts...) != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out.String()))
	}
	return err
}

// open connects to a new sshd. Setting the private listener up goes on
// without ctx, so that a slow machine has it for the next connection.
func (o *ownSSHD) open(ctx context.Context) (*ownConn, error) {
	type ready struct {
		sshd    string
		opts    []string
		private bool
		err     error
	}
	done := make(chan ready, 1)
	go func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ownSetUp)
		defer cancel()
		var r ready
		r.sshd, r.opts, r.private, r.err = o.prepare(sctx)
		done <- r
	}()
	var r ready
	select {
	case r = <-done:
	case <-ctx.Done():
		return nil, fmt.Errorf("getting an sshd for the gateway ready took too long: %w", ctx.Err())
	}
	if r.err != nil {
		return nil, r.err
	}
	if r.private {
		return o.private(ctx, r.opts)
	}
	return o.direct(r.sshd, r.opts)
}

// prepare has the private listener in place where systemd runs, and
// otherwise returns the sshd to start with its options.
func (o *ownSSHD) prepare(ctx context.Context) (sshd string, opts []string, private bool, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.off() {
		// Turned off meanwhile, which took away what this would put back.
		return "", nil, false, errOwnOff
	}
	if sshd, err = o.steps.sys.LookPath("sshd"); err != nil {
		return "", nil, false, err
	}
	systemctl := o.systemctl()
	if err := o.readOptions(ctx, systemctl); err != nil {
		return "", nil, false, err
	}
	if systemctl != "" && !o.swept {
		// Before the first connection of this agent.
		o.swept = true
		o.sweep(ctx, systemctl)
	}
	// While no sshd is seen the unit in place is the one to use.
	if systemctl != "" && o.from != nil {
		if err = o.setUp(ctx, systemctl, o.steps.runningSSHD(sshd)); err == nil {
			o.sayLimits(ctx, systemctl)
		}
	} else if systemctl == "" {
		sshd = o.steps.runningSSHD(sshd)
	}
	return sshd, slices.Clone(o.opts), systemctl != "", err
}

// systemctl is systemd's when that runs the machine, "" otherwise.
func (o *ownSSHD) systemctl() string {
	b, err := o.steps.sys.ReadFile("/proc/1/comm")
	if err != nil || strings.TrimSpace(string(b)) != "systemd" {
		return ""
	}
	if _, err := o.steps.sys.Stat(ownUnitDir); err != nil {
		return ""
	}
	p, _ := o.steps.sys.LookPath("systemctl")
	return p
}

// repeated are the options of sshd's that the gateway's gets too: those
// that bear on its settings, its keys and its log. The rest say where and
// how it listens.
const repeated = "Ecfghoqu"

// commandCut finds in sshd's title an option whose value is a command,
// followed by a word with a dash that isn't another -o: it can be the
// command's own, as in "ForceCommand=internal-sftp -R".
var commandCut = regexp.MustCompile(` -\w*o[\\t"= ]*(?i:\w+command|subsystem)\b[^ ]*( [^ -][^ ]*| )* -[^o]`)

// ownOptions are the options in the listener's command line that the
// gateway's sshd gets, as the listener was given them. ok is false when
// they can't be told, so that it isn't started with fewer or other ones.
func ownOptions(cmdline string) (opts []string, ok bool) {
	if len(cmdline) >= maxProcRead {
		// readProc may have cut it.
		return nil, false
	}
	if title, is := strings.CutPrefix(cmdline, "sshd: "); is {
		// Past 1023 bytes sshd cuts its title, and [listener] can be an
		// option's.
		const end = " [listener]"
		i := strings.LastIndex(title, end)
		if i < 0 || strings.Trim(title[i+len(end):], "0123456789 -ofstarup\x00") != "" || commandCut.MatchString(title) {
			return nil, false
		}
	} else if args := strings.TrimRight(cmdline, "\x00"); !strings.Contains(args, "\x00") && strings.Contains(args, " ") {
		// The title of an sshd that was started under another name.
		return nil, false
	}
	opts, ok = sshdOptions(cmdline, repeated)
	return opts, ok && asGiven(cmdline, opts)
}

// readOptions reads the options of the sshd that listens on sshdPort,
// unless it is the one they were read of. While none is seen, as when an
// admin stopped it, the ones it had count, also in the unit of an earlier
// agent, unless they couldn't be told.
func (o *ownSSHD) readOptions(ctx context.Context, systemctl string) error {
	if o.from != nil && o.same(*o.from) {
		o.untold = nil
		return nil
	}
	var from *sshdListener
	var opts []string
	stderr := false
	for _, l := range o.steps.gatewaySSHD() {
		b, err := readProc(o.steps.sys, strconv.Itoa(l.pid), "cmdline")
		if err != nil {
			return err
		}
		if len(b) == 0 {
			// It is ending, which takes its command line before its sockets.
			continue
		}
		got, ok := ownOptions(string(b))
		if !ok || from != nil && !slices.Equal(got, opts) {
			o.untold = fmt.Errorf("the agent can't tell which options the sshd on port %d (pid %d) was started with", sshdPort, l.pid)
			return o.untold
		}
		from, opts = cmp.Or(from, &l), got
		e, _ := sshdOptions(string(b), "e")
		stderr = len(e) > 0 && !slices.Contains(opts, "-E")
	}
	if from == nil {
		if o.untold != nil {
			return o.untold
		}
		if o.from != nil || systemctl != "" && o.steps.unitActive(ctx, systemctl, ownSocket) {
			return nil
		}
		return fmt.Errorf("the agent sees no sshd that listens on port %d, whose options it could use", sshdPort)
	}
	o.from, o.opts, o.stderr, o.untold = from, opts, stderr, nil
	return nil
}

// same reports whether the listener still runs with the sockets it had: it
// has new ones once it read its settings again, and another process has a
// start time of its own.
func (o *ownSSHD) same(l sshdListener) bool {
	stat, err := o.steps.sys.ReadFile(procPath(l.pid, "stat"))
	if err != nil || startTime(stat) != l.start {
		return false
	}
	now := o.steps.listeningSockets()
	maps.DeleteFunc(now, func(_ string, port int) bool { return port != sshdPort })
	had := maps.Clone(l.sockets)
	maps.DeleteFunc(had, func(_ string, port int) bool { return port != sshdPort })
	return maps.Equal(now, had)
}

// unitWord is a word of a command in a systemd unit, which is UTF-8 and
// ends a line at a carriage return too.
func unitWord(w string) string {
	out := []byte(`"`)
	for _, c := range []byte(w) {
		switch {
		case c < ' ' || c > '~':
			out = fmt.Appendf(out, `\x%02x`, c)
		case c == '\\' || c == '"':
			out = append(out, '\\', c)
		case c == '%' || c == '$':
			out = append(out, c, c)
		default:
			out = append(out, c)
		}
	}
	return string(append(out, '"'))
}

// ownUnits are the private listener's units, for sshd with opts.
func ownUnits(sshd string, opts []string) (socket, service string) {
	cmd := unitWord(sshd) + " -i"
	for _, w := range opts {
		cmd += " " + unitWord(w)
	}
	socket = "# Made by the Tidepool agent.\n[Unit]\nDescription=Tidepool gateway's sshd\n\n" +
		"[Socket]\nListenStream=" + sshdAddr + "\nNetworkNamespacePath=" + ownNet + "\nAccept=yes\n" +
		// The tunnel and the gateway bound the connections. Past systemd's
		// limit on how often, the socket would close for good.
		"MaxConnections=" + strconv.Itoa(ownMaxConns) + "\nMaxConnectionsPerSource=0\nTriggerLimitIntervalSec=0\n"
	service = "# Made by the Tidepool agent.\n[Unit]\nDescription=Tidepool gateway's sshd\nCollectMode=inactive-or-failed\n\n" +
		// As sshd's own service: what a session leaves goes on, also when
		// something in it ran out of memory.
		"[Service]\nExecStart=-" + cmd + "\nStandardInput=socket\nStandardError=journal\nKillMode=process\nOOMPolicy=continue\n" +
		// The privilege separation folder on Debian and its derivatives, which
		// their sshd's unit removes when it stops.
		"RuntimeDirectory=sshd\nRuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=yes\n"
	return socket, service
}

// version is systemd's, 0 when it can't be told.
func (o *ownSSHD) version(ctx context.Context, systemctl string) int {
	out, _, err := askCommand(ctx, o.steps.sys, systemctl, "--version")
	if err != nil {
		return 0
	}
	// "systemd 257 (257.13-1~deb13u1)" and its features.
	if f := strings.Fields(out); len(f) > 1 {
		v, _ := strconv.Atoi(f[1])
		return v
	}
	return 0
}

// setUp has the private listener in place, for sshd with the options.
func (o *ownSSHD) setUp(ctx context.Context, systemctl, sshd string) error {
	sys := o.steps.sys
	socket, service := ownUnits(sshd, o.opts)
	if !o.gone.Load() && o.units == service {
		return nil
	}
	if o.failed != nil && o.steps.clock.Now().Sub(o.tried) < ownRetry {
		return o.failed
	}
	err := func() error {
		if v := o.version(ctx, systemctl); v < ownSystemd {
			return fmt.Errorf("it takes systemd %d, and this is %d", ownSystemd, v)
		}
		if err := o.host.makeNet(ownNet); err != nil {
			return fmt.Errorf("making a network namespace: %w", err)
		}
		for name, text := range map[string]string{ownSocket: socket, ownService: service} {
			if _, err := o.steps.writeIfChanged(filepath.Join(ownUnitDir, name), []byte(text), 0o644); err != nil {
				return err
			}
		}
		// Also when nothing changed: systemd may not have read what an earlier
		// try wrote, and an earlier agent's socket may be in a namespace that is
		// gone. Connections it took go on.
		for _, args := range [][]string{{"daemon-reload"}, {"restart", ownSocket}} {
			out := newTail(maxStepOutput)
			if err := sys.Run(ctx, out, systemctl, args...); err != nil {
				return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(out.String()))
			}
		}
		return nil
	}()
	if err != nil {
		o.failed, o.tried = fmt.Errorf("setting up a listener of the gateway's own failed: %w", err), o.steps.clock.Now()
		return o.failed
	}
	o.failed, o.units = nil, service
	o.gone.Store(false)
	return nil
}

// sayLimits logs that an admin's settings for the listener's service don't
// reach the gateway's logins, once for each listener. o.mu is held.
func (o *ownSSHD) sayLimits(ctx context.Context, systemctl string) {
	id := procID{o.from.pid, o.from.start}
	if o.limitsOf == id {
		return
	}
	o.limitsOf = id
	b, err := readProc(o.steps.sys, strconv.Itoa(id.pid), "cgroup")
	if err != nil {
		return
	}
	for line := range strings.Lines(string(b)) {
		unit := path.Base(strings.TrimSpace(line))
		if !strings.HasSuffix(unit, ".service") {
			continue
		}
		out, _, err := askCommand(ctx, o.steps.sys, systemctl, "show", "--property=FragmentPath,DropInPaths", "--value", unit)
		if err != nil {
			return
		}
		// Not those that the system came with, in /usr/lib.
		files := slices.DeleteFunc(strings.Fields(out), func(f string) bool {
			return !strings.HasPrefix(f, "/etc/systemd/") && !strings.HasPrefix(f, ownUnitDir)
		})
		if len(files) > 0 {
			o.log.Warn("agent: the settings of sshd's service don't apply to logins through the gateway; give "+ownService+" those that should",
				slog.String("service", unit), slog.Any("files", files))
		}
		return
	}
}

// A user can have root's sshd process of their connection, its monitor,
// wait for ever, by stopping the process of their own that it waits for.
// Nothing would end it once the connection closed, and systemd counts it.

// left has a connection's monitor end that is still there a while after
// the connection closed.
func (o *ownSSHD) left(monitor procID) {
	go func() {
		<-o.steps.clock.After(o.leftFor)
		wait := ownCloses * o.leftFor
		// The monitor ends as it always does once the user's process has. What
		// the session runs descends from that one, and goes on.
		for _, p := range sshdProcesses(o.steps.sys) {
			if p.ppid == monitor.pid && p.uid != 0 {
				wait = o.leftFor
				o.end(p.procID, func(now sshdProcess) bool {
					up, ok := readSSHD(o.steps.sys, now.ppid)
					return ok && up.procID == monitor && now.uid != 0
				})
			}
		}
		<-o.steps.clock.After(wait)
		o.end(monitor, func(now sshdProcess) bool { return now.uid == 0 })
	}()
}

// end kills the process, unless it is gone or not what ok wants.
func (o *ownSSHD) end(id procID, ok func(now sshdProcess) bool) {
	sent := false
	err := o.steps.sys.SignalIf(id.pid, syscall.SIGKILL, func() bool {
		now, there := readSSHD(o.steps.sys, id.pid)
		sent = there && now.procID == id && ok(now)
		return sent
	})
	if sent {
		o.log.Info("agent: ended an sshd process that stayed after the gateway's connection closed", slog.Int("pid", id.pid), slog.Any("error", err))
	}
}

// sweep has the monitors end that an earlier agent's connections left:
// those closed with that agent.
func (o *ownSSHD) sweep(ctx context.Context, systemctl string) {
	out, _, err := askCommand(ctx, o.steps.sys, systemctl, "show", "--property=MainPID", "--value", strings.Replace(ownService, "@", "@*", 1))
	if err != nil {
		return
	}
	for _, f := range strings.Fields(out) {
		if pid, err := strconv.Atoi(f); err == nil && pid > 1 {
			if p, ok := readSSHD(o.steps.sys, pid); ok && p.uid == 0 {
				o.left(p.procID)
			}
		}
	}
}

// private connects to the private listener.
func (o *ownSSHD) private(ctx context.Context, opts []string) (*ownConn, error) {
	c := &ownConn{opts: opts, sockets: func(table string) (b []byte, err error) {
		err = o.host.inNet(ownNet, func() error {
			b, err = o.steps.sys.ReadFile(procDir + "/thread-self/net/" + table)
			return err
		})
		return b, err
	}}
	err := o.host.inNet(ownNet, func() (err error) {
		c.Conn, err = o.connect(ctx, "tcp", sshdAddr)
		return err
	})
	if err != nil {
		// Someone stopped it, or took the namespace away.
		o.gone.Store(true)
		return nil, fmt.Errorf("the gateway's own listener doesn't answer: %w", err)
	}
	return c, nil
}

// direct starts an sshd with one end of a connection.
func (o *ownSSHD) direct(sshd string, opts []string) (*ownConn, error) {
	if err := o.directWorks(opts); err != nil {
		return nil, err
	}
	if err := o.steps.privsepDir(); err != nil {
		return nil, err
	}
	if o.stderr {
		// Its own stderr leads nowhere, and by default it logs to a syslog
		// that nothing may read here.
		name := filepath.Join(o.steps.stateDir, ownLogName)
		if fi, err := os.Stat(name); err == nil && fi.Size() > maxSSHDLog {
			_ = os.Truncate(name, 0)
		}
		opts = append(opts, "-E", name)
	}
	ours, theirs, err := tcpPair()
	if err != nil {
		return nil, fmt.Errorf("connecting to an sshd of the gateway's own: %w", err)
	}
	defer func() { _ = theirs.Close() }()
	pid, err := o.host.start(sshd, append([]string{"-i"}, opts...), theirs)
	if err != nil {
		_ = ours.Close()
		return nil, fmt.Errorf("starting an sshd for the gateway: %w", err)
	}
	return &ownConn{Conn: ours, opts: opts, pid: pid}, nil
}

// noteStarted keeps the sshd for the agent that an upgrade makes of this
// process, and drops those that are gone.
func (o *ownSSHD) noteStarted(id procID) {
	o.startMu.Lock()
	defer o.startMu.Unlock()
	o.started[id] = true
	var b strings.Builder
	for id := range o.started {
		if p, ok := readSSHD(o.steps.sys, id.pid); !ok || p.procID != id {
			delete(o.started, id)
			continue
		}
		fmt.Fprintln(&b, id.pid, id.start)
	}
	if err := writeFile(o.steps.stateDir, ownStartedName, []byte(b.String())); err != nil {
		o.log.Warn("agent: can't note which sshds it started, so it won't end what they leave after an upgrade", slog.String("error", err.Error()))
	}
}

// readStarted reads the list that noteStarted writes.
func (o *ownSSHD) readStarted() {
	o.startMu.Lock()
	defer o.startMu.Unlock()
	b, _ := os.ReadFile(filepath.Join(o.steps.stateDir, ownStartedName))
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) == 2 {
			pid, _ := strconv.Atoi(f[0])
			o.started[procID{pid, f[1]}] = true
		}
	}
}

// directWorks is nil unless an sshd that the agent starts would treat
// logins otherwise than the listener does.
func (o *ownSSHD) directWorks(opts []string) error {
	// It would stay in the agent's domain, from which sshd can't give a
	// session the user's.
	if b, err := o.steps.sys.ReadFile(selinuxMode); err == nil && strings.TrimSpace(string(b)) == "1" {
		return errors.New("SELinux is enforcing, and only systemd could start an sshd for the gateway")
	}
	if slices.Contains(opts, "-f") {
		return errors.New("sshd was started with settings of another file, which the agent doesn't read")
	}
	conf, _, err := o.steps.readSSHDConfig()
	if err != nil {
		return err
	}
	var found sshdConf
	if err := o.steps.scanSSHD(conf, &found, false, 0); err != nil {
		return fmt.Errorf("reading sshd's settings: %w", err)
	}
	if found.matchPort {
		return errors.New("sshd's settings have a Match LocalPort, and the port would be another one")
	}
	return nil
}

// tcpPair is a TCP connection of the agent to itself, on the loopback,
// where sshd sees the address the certificates are for. Another process
// that connects meanwhile is told by its address and refused.
func tcpPair() (ours net.Conn, theirs *os.File, err error) {
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = l.Close() }()
	return pairOn(l)
}

// pairWait bounds how long tcpPair looks for its own connection.
const pairWait = 2 * time.Second

func pairOn(l *net.TCPListener) (ours net.Conn, theirs *os.File, err error) {
	ours, err = net.DialTimeout("tcp4", l.Addr().String(), pairWait)
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (net.Conn, *os.File, error) {
		_ = ours.Close()
		return nil, nil, err
	}
	if err := l.SetDeadline(time.Now().Add(pairWait)); err != nil {
		return fail(err)
	}
	for {
		c, err := l.AcceptTCP()
		if err != nil {
			return fail(err)
		}
		if c.RemoteAddr().String() != ours.LocalAddr().String() {
			_ = c.Close()
			continue
		}
		f, err := c.File()
		_ = c.Close()
		if err != nil {
			return fail(err)
		}
		return ours, f, nil
	}
}

// adopt waits for the sshds that this process started before it became
// this agent by an upgrade, so they don't stay as zombies, and has those
// end that stay. Where the agent is PID 1, others are its children too, as
// the listener and the monitors of direct logins, so only those it noted
// end. It returns how many it waits for.
func (o *ownSSHD) adopt() int {
	n := 0
	self := os.Getpid()
	o.readStarted()
	for _, pid := range o.steps.pids() {
		stat, err := o.steps.sys.ReadFile(procPath(pid, "stat"))
		if err != nil || parentOf(stat) != self {
			continue
		}
		if comm, _, ok := procStat(o.steps.sys, pid); !ok || !sshdNames[comm] {
			continue
		}
		if p, err := os.FindProcess(pid); err == nil {
			n++
			go func() { _, _ = p.Wait() }()
		}
		if p, ok := readSSHD(o.steps.sys, pid); ok && p.uid == 0 && o.started[p.procID] {
			o.left(p.procID)
		}
	}
	return n
}

// remove takes the private listener away. Sessions that came through it go
// on, for which systemd needs the service's unit: without it, the end of one
// would end what it left.
func (o *ownSSHD) remove(ctx context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.units, o.failed = "", nil
	systemctl := o.systemctl()
	if systemctl == "" {
		return nil
	}
	run := func(args ...string) error {
		out := newTail(maxStepOutput)
		if err := o.steps.sys.Run(ctx, out, systemctl, args...); err != nil {
			return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(out.String()))
		}
		return nil
	}
	file := filepath.Join(ownUnitDir, ownSocket)
	if _, err := o.steps.sys.Stat(file); err == nil {
		if err := run("stop", ownSocket); err != nil {
			return err
		}
		if err := o.steps.sys.Remove(file); err != nil {
			return err
		}
		o.owed = true
	}
	if !o.owed {
		return nil
	}
	if err := run("daemon-reload"); err != nil {
		return err
	}
	o.owed = false
	return nil
}

// kernel is the machine's own sshdHost.
type kernel struct{}

// start implements sshdHost.
func (kernel) start(name string, args []string, conn *os.File) (int, error) {
	cmd := exec.Command(name, args...) // #nosec G204 -- the machine's sshd, with the options its listener has.
	cmd.Dir, cmd.Env = "/", plainEnv
	cmd.Stdin, cmd.Stdout = conn, conn
	// A service manager that ends the agent's process group doesn't end the
	// sessions.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	go func() { _ = cmd.Wait() }()
	return pid, nil
}
