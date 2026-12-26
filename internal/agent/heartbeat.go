package agent

import (
	"bytes"
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// The heartbeat's limits.
const (
	// minHeartbeatEvery is the least interval the agent takes from its
	// plan; the control server drops heartbeats sooner than 10 seconds
	// apart.
	minHeartbeatEvery = 10 * time.Second
	// defaultHeartbeatEvery is the interval when the plan names none.
	defaultHeartbeatEvery = 30 * time.Second
	// maxProcesses is the most process names a heartbeat names.
	maxProcesses = 32
)

// heartbeats sends a heartbeat each interval of the plan until ctx ends
// (§7.6.3), the first at once. A plan from plans replaces hp from the
// next heartbeat, which comes an interval of it later.
func (a *Agent) heartbeats(ctx context.Context, hp gen.AgentHeartbeatPlan, plans <-chan gen.AgentHeartbeatPlan) {
	t := a.clock.NewTicker(heartbeatEvery(hp))
	defer t.Stop()
	for {
		// A host key regenerated since is reported before the gateway
		// meets it.
		a.keys.heartbeat()
		a.dropOldLeftOut()
		a.out.sendRaw(tunnel.MessageHeartbeat, fit(tunnel.MaxHeartbeatBody, "", "", func(string) any { return a.probe.beat(hp) }))
	wait:
		select {
		case <-ctx.Done():
			return
		case hp = <-plans:
			t.Reset(heartbeatEvery(hp))
			goto wait
		case <-t.C():
		}
	}
}

// heartbeatEvery is the plan's interval, within the agent's limits.
func heartbeatEvery(hp gen.AgentHeartbeatPlan) time.Duration {
	every := time.Duration(hp.IntervalSeconds) * time.Second
	if every <= 0 {
		every = defaultHeartbeatEvery
	}
	return max(every, minHeartbeatEvery)
}

// probe reads the activity signals (§7.7.1) from the machine's /proc and
// /dev/pts.
type probe struct {
	sys System
	now func() time.Time
	// cmdlines reads the command lines of sshd's processes, within
	// wait, or cmdlineWait when it is 0.
	cmdlines cmdlines
	wait     time.Duration

	mu sync.Mutex
	// cpu are the CPU's counters as they were read, oldest first, over
	// the window.
	cpu []cpuSample
	// sessions is the last count of them all.
	sessions int
}

type cpuSample struct {
	at          time.Time
	busy, total uint64
}

// beat is a heartbeat with the signals the plan enables.
func (p *probe) beat(hp gen.AgentHeartbeatPlan) gen.AgentHeartbeatMessage {
	m := gen.AgentHeartbeatMessage{}
	pids, all := p.processes()
	m.Sessions = p.count(sessions(pids), all)
	for _, sig := range hp.Signals {
		switch sig {
		case gen.AgentHeartbeatPlanSignalsInput:
			if at := p.lastInput(); !at.IsZero() {
				m.InputAt = &at
			}
		case gen.AgentHeartbeatPlanSignalsAgentLoad:
			if pct, ok := p.cpuPercent(time.Duration(hp.WindowSeconds) * time.Second); ok {
				f := float32(pct)
				m.CpuPercent = &f
			}
			if running := matching(pids, hp.Processes); len(running) > 0 {
				m.Processes = &running
			}
		}
	}
	return m
}

// process is a process's name and whether it is an SSH session's, by its
// command line, which isn't kept: there can be many processes.
type process struct {
	comm string
	ssh  bool
}

// count is the sessions to report when n were counted. While some of
// sshd's processes can't be read, that is no fewer than the last time all
// could, and no fewer than one: someone may be logged in, and a server
// without sessions is stopped as idle.
func (p *probe) count(n int, all bool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if all {
		p.sessions = n
		return n
	}
	return max(n, p.sessions, 1)
}

// processes reads every process's name, and whether one named as sshd's
// is a session's. all is false when that couldn't be told for some.
func (p *probe) processes() (out []process, all bool) {
	entries, err := p.sys.ReadDir(procDir)
	if err != nil {
		return nil, true
	}
	wait := p.wait
	if wait == 0 {
		wait = cmdlineWait
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	all = true
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		comm, err := readProc(p.sys, e.Name(), "comm")
		if err != nil {
			continue
		}
		pr := process{comm: strings.TrimSpace(string(comm))}
		if sshdNames[pr.comm] {
			cmdline, ok := p.cmdlines.read(ctx, p.sys, e.Name())
			pr.ssh = sshSession(cmdline)
			all = all && ok
		}
		out = append(out, pr)
	}
	return out, all
}

// sshSession reports whether a command line is of one of sshd's
// per-session processes, named "sshd: user@..." (or sshd-session's).
func sshSession(cmdline []byte) bool {
	cmdline = bytes.ReplaceAll(cmdline, []byte{0}, []byte{' '})
	name, rest, ok := strings.Cut(string(cmdline), ": ")
	user, _, at := strings.Cut(rest, "@")
	return ok && at && user != "" && (name == "sshd" || name == "sshd-session")
}

// sessions counts the open SSH and mosh sessions: sshd's per-session
// processes and mosh servers.
func sessions(ps []process) int {
	n := 0
	for _, pr := range ps {
		if pr.ssh || pr.comm == "mosh-server" {
			n++
		}
	}
	return n
}

// matching are the names in want that a running process has, at most
// maxProcesses.
func matching(ps []process, want []string) []string {
	var out []string
	for _, pr := range ps {
		if slices.Contains(want, pr.comm) && !slices.Contains(out, pr.comm) && len(out) < maxProcesses {
			out = append(out, pr.comm)
		}
	}
	return out
}

// lastInput is when a terminal last had input or output: the latest
// change or access time of /dev/pts's terminals.
func (p *probe) lastInput() time.Time {
	entries, err := p.sys.ReadDir("/dev/pts")
	if err != nil {
		return time.Time{}
	}
	var last time.Time
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		fi, err := p.sys.Stat("/dev/pts/" + e.Name())
		if err != nil {
			continue
		}
		t := fi.ModTime()
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			if a := accessTime(st); a.After(t) {
				t = a
			}
		}
		if t.After(last) {
			last = t
		}
	}
	return last
}

// cpuPercent is the CPU's use since the oldest sample within window,
// from /proc/stat's first line; false until two samples are apart.
func (p *probe) cpuPercent(window time.Duration) (float64, bool) {
	b, err := p.sys.ReadFile("/proc/stat")
	if err != nil {
		return 0, false
	}
	line, _, _ := bytes.Cut(b, []byte("\n"))
	fields := strings.Fields(string(line))
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, false
	}
	var s cpuSample
	for i, f := range fields[1:] {
		v, err := strconv.ParseUint(f, 10, 64)
		if err != nil {
			return 0, false
		}
		s.total += v
		// idle and iowait.
		if i != 3 && i != 4 {
			s.busy += v
		}
	}
	s.at = p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cpu = append(p.cpu, s)
	// The oldest sample kept is the newest one at least window old, so
	// the use covers the whole window once there is one.
	for len(p.cpu) > 2 && s.at.Sub(p.cpu[1].at) >= window {
		p.cpu = p.cpu[1:]
	}
	first := p.cpu[0]
	if len(p.cpu) < 2 || s.total <= first.total {
		return 0, false
	}
	return 100 * float64(s.busy-first.busy) / float64(s.total-first.total), true
}
