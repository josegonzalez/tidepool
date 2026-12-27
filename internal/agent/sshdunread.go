package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// sshdSeenName is a file in the state directory that holds what the end of
// the last plan found of sshd (sshdSeen).
const sshdSeenName = "sshd-seen"

// sshdSeen is what sshd's settings were, by content (settingsSum) and by
// change time (settingsStamp), and the sshds on sshdPort, in the boot.
type sshdSeen struct {
	Boot  string    `json:"boot"`
	Sum   string    `json:"sum"`
	Stamp string    `json:"stamp"`
	Runs  []sshdRun `json:"runs"`
}

// sshdRun is an sshd's process and what changes when it starts over in it:
// where its stack starts, which the kernel picks anew for each program it
// runs, and its sockets, unless systemd holds them. Read is the sum of the
// settings it read last, "" when that can't be told.
type sshdRun struct {
	PID     int            `json:"pid"`
	Start   string         `json:"start"`
	Stack   string         `json:"stack"`
	Sockets map[string]int `json:"sockets"`
	Read    string         `json:"read"`
}

// programOf is when a process started and where its stack starts, the 28th
// field of its stat file (startTime).
func (s steps) programOf(pid int) (start, stack string) {
	stat, _ := s.sys.ReadFile(procPath(pid, "stat"))
	if f := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:])); len(f) > 25 {
		stack = f[25]
	}
	return startTime(stat), stack
}

// goesOn reports whether r hasn't started over. It asks for the files of
// its process, since /proc/net/tcp can leave a socket out while a user
// closes others.
func (s steps) goesOn(r sshdRun) bool {
	start, stack := s.programOf(r.PID)
	held, _ := s.socketsOf(r.PID, r.Sockets)
	return start == r.Start && stack == r.Stack && len(held) > 0
}

// seeRuns is an sshdSeen, with the runs of was that go on, listed or not,
// and those that are new, for which it looks twice, as goesOn says why.
// read says what each run read, unless its pid file is newer than the
// settings: sshd writes it each time it reads them.
func (s steps) seeRuns(was sshdSeen, read func(now sshdSeen, r sshdRun, known bool) string) sshdSeen {
	now := sshdSeen{Boot: s.bootID(), Sum: s.settingsSum()}
	now.Stamp = s.settingsStamp()
	for _, r := range was.Runs {
		if was.Boot == now.Boot && s.goesOn(r) {
			now.Runs = append(now.Runs, r)
		}
	}
	known := len(now.Runs)
	for _, l := range slices.Concat(s.gatewaySSHD(), s.gatewaySSHD()) {
		if !slices.ContainsFunc(now.Runs, func(r sshdRun) bool { return r.PID == l.pid }) {
			start, stack := s.programOf(l.pid)
			now.Runs = append(now.Runs, sshdRun{PID: l.pid, Start: start, Stack: stack, Sockets: l.sockets})
		}
	}
	for i, r := range now.Runs {
		now.Runs[i].Read = now.Sum
		if s.wrotePID(r.PID) <= lastChange(now.Stamp) {
			now.Runs[i].Read = read(now, r, i < known)
		}
	}
	return now
}

// seeStart looks at sshd before a plan's steps. One that started over since
// the last plan has read its settings if no file changed since.
// Without a last plan there is nothing to compare with.
func (s steps) seeStart() sshdSeen {
	var was sshdSeen
	if b, err := os.ReadFile(filepath.Join(s.stateDir, sshdSeenName)); err == nil {
		_ = json.Unmarshal(b, &was)
	}
	return s.seeRuns(was, func(now sshdSeen, r sshdRun, known bool) string {
		if was.Sum == "" || !known && was.Stamp == now.Stamp {
			return now.Sum
		}
		return r.Read
	})
}

// seeEnd looks again after the steps and keeps what it sees for the next
// plan. An sshd that started over since start, or that a step had reload,
// has read its settings: the steps tell of their own failures. It returns
// those that hadn't at start and still haven't.
func (s steps) seeEnd(start sshdSeen) (unread []sshdRun, err error) {
	told, ok := s.told()
	now := s.seeRuns(start, func(now sshdSeen, r sshdRun, known bool) string {
		if !known || ok && told.Boot == now.Boot && !(sshdListener{sockets: r.Sockets}).newSince(told.Read) {
			return now.Sum
		}
		if r.Read != start.Sum && r.Read != now.Sum {
			unread = append(unread, r)
		}
		return r.Read
	})
	b, err := json.Marshal(now)
	if err == nil {
		err = os.MkdirAll(s.stateDir, 0o700)
	}
	if err == nil {
		err = writeFile(s.stateDir, sshdSeenName, b)
	}
	return unread, err
}

// unreadWarning asks an admin to have these sshds read their settings.
func (s steps) unreadWarning(ctx context.Context, runs []sshdRun) string {
	var pids []string
	sockets := map[string]int{}
	for _, r := range runs {
		pids = append(pids, strconv.Itoa(r.PID))
		maps.Copy(sockets, r.Sockets)
	}
	out := "sshd may not have read its settings as they are now, so logins through Tidepool may fail: check that sshd -t takes them and that they still let you and the gateway in, then reload sshd (pid " +
		strings.Join(pids, ", ") + "), once more if you already have"
	if held, _ := s.socketsOf(1, sockets); len(held) < len(sockets) && s.keepPorts(ctx, s.portsOf(ctx, sockets)) != nil {
		out += "; users may bind its port, so one of them could take it while sshd starts over: check that it still listens on every address"
	}
	return out
}

// wrotePID is when one of sshd's usual pid files was written that names
// the process, 0 for none. A link to it changes its change time alone, and
// a copy that keeps the times its modification time alone.
func (s steps) wrotePID(pid int) (at int64) {
	for _, f := range sshdPIDFiles {
		b, err := s.sys.ReadFile(f)
		if err != nil || strings.TrimSpace(string(b)) != strconv.Itoa(pid) {
			continue
		}
		if fi, err := s.sys.Stat(f); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				at = max(at, min(changeTime(st).UnixNano(), fi.ModTime().UnixNano()))
			}
		}
	}
	return at
}

// lastChange is the latest change time in a settingsStamp.
func lastChange(stamp string) (last int64) {
	for line := range strings.Lines(stamp) {
		line = strings.TrimSpace(line)
		if ns, err := strconv.ParseInt(line[strings.LastIndexByte(line, ' ')+1:], 10, 64); err == nil {
			last = max(last, ns)
		}
	}
	return last
}

// settingsSum is a sum of what the files with sshd's settings hold, but
// for the agent's exemption, which dropUnknown takes out without a reload.
func (s steps) settingsSum() string {
	var found sshdConf
	conf, _, err := s.readSSHDConfig()
	if err == nil {
		err = s.scanSSHD(conf, &found, false, 0)
	}
	h := sha256.New()
	_, _ = fmt.Fprintln(h, err)
	for _, f := range slices.Concat([]string{SSHDConfig, SSHDDropIn}, found.files) {
		b, err := s.sys.ReadFile(f)
		_, _ = fmt.Fprintf(h, "%q %q %v\n", f, bytes.ReplaceAll(b, []byte(exemption("")), nil), err)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}
