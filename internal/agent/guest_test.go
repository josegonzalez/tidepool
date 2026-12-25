package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

var gus = tunnel.GuestRequest{Login: "gus", UID: 10001, GID: 10001, Principal: "tidepool:vm1:gus"}

// guestProcess adds a process of uid to m.
func guestProcess(m *agenttest.Machine, comm string, uid int) int {
	pid := m.Process(comm, "S")
	m.Write(fmt.Sprintf("/proc/%d/status", pid), fmt.Sprintf("Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n", comm, uid, uid, uid, uid))
	return pid
}

// guestProcessAs adds a process with the real, effective, saved and
// filesystem uids to m.
func guestProcessAs(m *agenttest.Machine, uids ...int) int {
	pid := m.Process("mixed", "S")
	setUIDs(m, pid, uids...)
	return pid
}

func setUIDs(m *agenttest.Machine, pid int, uids ...int) {
	m.Write(fmt.Sprintf("/proc/%d/status", pid), "Name:\tmixed\nUid:\t"+strings.Trim(fmt.Sprint(uids), "[]")+"\n")
}

// zombie adds a process of uid to m whose leader is dead and not yet
// waited for, with a thread in each of the states.
func zombie(m *agenttest.Machine, uid int, threads ...string) int {
	pid := m.Process("defunct", "Z")
	m.Write(fmt.Sprintf("/proc/%d/status", pid), fmt.Sprintf("Name:\tdefunct\nUid:\t%d\t%d\t%d\t%d\n", uid, uid, uid, uid))
	for i, state := range threads {
		m.Write(fmt.Sprintf("/proc/%d/task/%d/stat", pid, pid+1000+i), fmt.Sprintf("%d (defunct) %s 1 1 1 0 -1\n", pid+1000+i, state))
	}
	return pid
}

// guestKill is the command the agent kills the account's processes
// with.
const guestKill = "tidepool guest-kill --uid 10001 --gid 10001 --as 64900"

// fakeKill has guest-kill on m end every process whose real or saved uid
// is one of its uids, as the agent sees them, and then call after with
// each uid, when it isn't nil.
func fakeKill(m *agenttest.Machine, after func(uid int)) {
	m.Handle("tidepool", func(_ context.Context, _ io.Writer, args []string) error {
		uids := uidsOf(args[2])
		ps, _, _ := uidProcesses(HostSystem{Root: m.Root})
		for _, p := range ps {
			if (slices.Contains(uids, p.uids[0]) || slices.Contains(uids, p.uids[2])) && alive(HostSystem{Root: m.Root}, p.pid) {
				m.Exit(p.pid)
			}
		}
		for _, uid := range uids {
			if after != nil {
				after(uid)
			}
		}
		return nil
	})
}

// uidsOf are the uids of guest-kill's --uid.
func uidsOf(list string) []int {
	var uids []int
	for f := range strings.SplitSeq(list, ",") {
		uid, _ := strconv.Atoi(f)
		uids = append(uids, uid)
	}
	return uids
}

// killRuns are the uids each run of guest-kill on m got, and the flags
// after them.
func killRuns(m *agenttest.Machine) (uids [][]int, flags []string) {
	for _, c := range m.Ran() {
		if rest, ok := strings.CutPrefix(c, "tidepool guest-kill --uid "); ok {
			list, after, _ := strings.Cut(rest, " ")
			uids, flags = append(uids, uidsOf(list)), append(flags, after)
		}
	}
	return uids, flags
}

// count is how often cmd ran on m.
func count(m *agenttest.Machine, cmd string) int {
	n := 0
	for _, c := range m.Ran() {
		if c == cmd {
			n++
		}
	}
	return n
}

func TestGuestAccount(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.Write(SudoersFile, "bob"+sudoersLineSufix+"\n")
	if n, err := s.guest(t.Context(), gus); err != nil || n != 0 {
		t.Fatalf("guest = %d, %v", n, err)
	}
	// The account step's account, with a home on the server's disk and
	// no sudo.
	want := []string{"groupadd -g 10001 gus", "useradd -m -d /home/gus -u 10001 -g 10001 -s /usr/local/bin/tidepool-shell gus", "usermod -p * gus"}
	if got := m.Ran(); !slices.Equal(got, want) {
		t.Errorf("ran %q", got)
	}
	if got := m.Read(PrincipalsDir + "/gus"); got != "tidepool:vm1:gus\n" {
		t.Errorf("principals = %q", got)
	}
	if got := m.Read(GuestsDir + "/gus"); got != "10001\n" {
		t.Errorf("marker = %q", got)
	}
	if got := m.Read(SudoersFile); strings.Contains(got, "gus") {
		t.Errorf("sudoers = %q", got)
	}
	// Its home, made with it, is its own alone.
	if fi, err := os.Stat(m.Path("/home/gus")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("home = %v, %v", fi, err)
	}
	// Again: nothing to do, and a mode the owner gave the home since
	// stands.
	if err := os.Chmod(m.Path("/home/gus"), 0o750); err != nil { // #nosec G302 -- a test's folder.
		t.Fatal(err)
	}
	if _, err := s.guest(t.Context(), gus); err != nil || len(m.Ran()) != 3 {
		t.Errorf("again = %v, ran %q", err, m.Ran())
	}
	if fi, err := os.Stat(m.Path("/home/gus")); err != nil || fi.Mode().Perm() != 0o750 {
		t.Errorf("home after the owner's change = %v, %v", fi, err)
	}

	// Ending it removes its principal, locks it, has cron and at refuse
	// it, kills its processes and removes what it scheduled, and
	// touches no one else's.
	for _, tool := range []string{"crontab", "atq", "atrm", "loginctl"} {
		m.Exec("/usr/bin/" + tool)
	}
	jobs := map[string]string{"7": "gus", "8": "ada", "9": "gus"}
	m.Handle("atq", func(_ context.Context, out io.Writer, _ []string) error {
		for _, id := range []string{"7", "8", "9", "11"} {
			if who := jobs[id]; who != "" {
				_, _ = fmt.Fprintf(out, "%s\tFri Dec 25 10:00:00 2026 a %s\n\n", id, who)
			}
		}
		return nil
	})
	m.Handle("atrm", func(_ context.Context, _ io.Writer, args []string) error {
		delete(jobs, args[0])
		return nil
	})
	m.Write("/var/spool/cron/crontabs/gus", "* * * * * true\n")
	m.Write(lingerDir+"/gus", "")
	m.Write("/usr/sbin/nologin", "")
	m.Write("/etc/cron.deny", "bob\n")
	shell, editor := guestProcess(m, "bash", 10001), guestProcess(m, "vim", 10001)
	// A process whose leader exited while a thread runs on is alive,
	// and one whose threads are all dead is not.
	other, dead, threaded := guestProcess(m, "bash", 10000), zombie(m, 10001, "Z"), zombie(m, 10001, "Z", "S")
	m.Process("unread", "S")
	m.Write("/proc/self/status", "Name:\tagent\nUid:\t10001\n")
	// The first kill leaves a process that was starting: the round's
	// second kill ends it.
	kills := 0
	fakeKill(m, func(uid int) {
		if kills++; kills == 1 {
			guestProcess(m, "sleep", uid)
		}
	})
	waits := 0
	s.killWait = func(context.Context) error { waits++; return nil }
	end := gus
	end.Remove = true
	if n, err := s.guest(t.Context(), end); err != nil || n != 4 || waits != 0 {
		t.Fatalf("end = %d, %v after %d waits (pids %d, %d)", n, err, waits, shell, editor)
	}
	if _, err := os.Stat(m.Path(fmt.Sprintf("/proc/%d", threaded))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a process with a dead leader and a live thread is left: %v", err)
	}
	did := m.Ran()[3:]
	wantOrder := []string{"usermod -L -e 1 -s /usr/sbin/nologin gus", guestKill, "crontab -r -u gus", "atq", "atrm 7", "atrm 9",
		"loginctl disable-linger gus", "loginctl terminate-user gus", "systemctl stop --no-block user@10001.service", guestKill}
	at := -1
	for _, want := range wantOrder {
		i := slices.Index(did[at+1:], want)
		if i < 0 {
			t.Fatalf("ending didn't run %q in its turn: %q", want, did)
		}
		at += i + 1
	}
	if kills != 2 || slices.Contains(did, "atrm 8") || strings.Contains(strings.Join(did, "\n"), "kill SIG") {
		t.Errorf("ending killed %d times, or touched another account: %q", kills, did)
	}
	for _, kept := range []int{other, dead} {
		if _, err := os.Stat(m.Path(fmt.Sprintf("/proc/%d", kept))); err != nil {
			t.Errorf("process %d: %v", kept, err)
		}
	}
	for _, gone := range []string{PrincipalsDir + "/gus", "/var/spool/cron/crontabs/gus", lingerDir + "/gus"} {
		if _, err := os.Stat(m.Path(gone)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is left: %v", gone, err)
		}
	}
	if got := m.Read(passwdFile); !strings.Contains(got, "gus:x:10001:10001::/home/gus:/usr/sbin/nologin") {
		t.Errorf("passwd = %q", got)
	}
	if got := m.Read(shadowFile); !strings.Contains(got, "gus:!*:19000:0:99999:7::1:") {
		t.Errorf("shadow = %q", got)
	}
	// A list of the refused that is there is added to; none is made.
	if cron := m.Read("/etc/cron.deny"); cron != "bob\ngus\n" {
		t.Errorf("cron.deny = %q", cron)
	}
	if _, err := os.Stat(m.Path("/etc/at.deny")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("at.deny was made: %v", err)
	}
	// Again, with nothing left that /proc shows: the kill runs all the
	// same.
	if n, err := s.guest(t.Context(), end); err != nil || n != 0 || kills != 4 {
		t.Errorf("end again = %d, %v after %d kills", n, err, kills)
	}
	// A kill that can't run fails the end, whatever /proc shows.
	m.Fail("tidepool", errors.New("exit status 1"), "")
	if _, err := s.guest(t.Context(), end); err == nil || !strings.Contains(err.Error(), "killing the processes of uid 10001: tidepool failed") {
		t.Errorf("end with the kill failing and no process = %v", err)
	}
	// Processes that can't be killed, or that are never gone, fail it.
	stuck := guestProcess(m, "stuck", 10001)
	m.Fail("tidepool", errors.New("exit status 1"), "dropping the groups: operation not permitted\n")
	if n, err := s.guest(t.Context(), end); err == nil || n != 0 || waits != killPasses-1 ||
		!strings.Contains(err.Error(), "1 processes of uid 10001 are left: tidepool failed") {
		t.Errorf("end with the kill failing = %d, %v after %d waits", n, err, waits)
	}
	m.Fail("tidepool", nil, "")
	m.Handle("tidepool", func(context.Context, io.Writer, []string) error { return nil })
	waits = 0
	if n, err := s.guest(t.Context(), end); err == nil || n != 0 || waits != killPasses-1 || !strings.HasSuffix(err.Error(), "are left") {
		t.Errorf("end with a process that stays = %d, %v after %d waits", n, err, waits)
	}
	s.killWait = func(context.Context) error { return context.Canceled }
	if _, err := s.guest(t.Context(), end); !errors.Is(err, context.Canceled) {
		t.Errorf("end with the wait cut = %v", err)
	}
	// So does something scheduled that can't be removed.
	m.Exit(stuck)
	m.Handle("atrm", func(context.Context, io.Writer, []string) error { return errors.New("no") })
	jobs["11"] = "gus"
	s.killWait = func(context.Context) error { return nil }
	if _, err := s.guest(t.Context(), end); err == nil || !strings.Contains(err.Error(), "what the account gus scheduled is left") {
		t.Errorf("end with a job that stays = %v", err)
	}
	delete(jobs, "11")
	m.Write(lingerDir+"/gus", "")
	if err := os.Chmod(m.Path(lingerDir), 0o555); err != nil { // #nosec G302 -- a test's folder.
		t.Fatal(err)
	}
	if _, err := s.guest(t.Context(), end); os.Geteuid() != 0 && (err == nil || !strings.Contains(err.Error(), "scheduled is left")) {
		t.Errorf("end with a linger that stays = %v", err)
	}
	if err := os.Chmod(m.Path(lingerDir), 0o755); err != nil { // #nosec G302 -- a test's folder.
		t.Fatal(err)
	}
	m.RemoveAll("/proc")
	if n, err := s.guest(t.Context(), end); err == nil || n != 0 {
		t.Errorf("end with no /proc = %d, %v", n, err)
	}
	if err := os.Mkdir(m.Path("/proc"), 0o755); err != nil { // #nosec G301 -- a test's folder.
		t.Fatal(err)
	}

	// Shared again: the account logs in again, with its shell, and cron
	// and at take it.
	if _, err := s.guest(t.Context(), gus); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(m.Ran(), "usermod -U -e  -s /usr/local/bin/tidepool-shell gus") {
		t.Errorf("sharing again ran %q", m.Ran())
	}
	if got := m.Read(passwdFile); !strings.Contains(got, "gus:x:10001:10001::/home/gus:/usr/local/bin/tidepool-shell") {
		t.Errorf("passwd after sharing again = %q", got)
	}
	if got := m.Read(shadowFile); !strings.Contains(got, "gus:*:19000:0:99999:7:::") {
		t.Errorf("shadow after sharing again = %q", got)
	}
	if got := m.Read(PrincipalsDir + "/gus"); got != "tidepool:vm1:gus\n" {
		t.Errorf("principals after sharing again = %q", got)
	}
	if cron := m.Read("/etc/cron.deny"); cron != "bob\n" {
		t.Errorf("after sharing again cron.deny = %q", cron)
	}
	// A shell the owner gave the ended account stays.
	if _, err := s.guest(t.Context(), end); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.Path(passwdFile), []byte(strings.Replace(m.Read(passwdFile), "/home/gus:/usr/sbin/nologin", "/home/gus:/bin/bash", 1)), 0o644); err != nil { // #nosec G306 -- a test's file.
		t.Fatal(err)
	}
	if _, err := s.guest(t.Context(), gus); err != nil || !slices.Contains(m.Ran(), "usermod -U -e  gus") {
		t.Errorf("sharing again with the owner's shell = %v, ran %q", err, m.Ran())
	}
}

// TestGuestEndedByHand: without usermod, as on busybox, or when it
// refuses, the agent edits the account files itself, and has their
// labels restored.
func TestGuestEndedByHand(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	if _, err := s.guest(t.Context(), gus); err != nil {
		t.Fatal(err)
	}
	m.RemoveAll("/usr/sbin/usermod")
	m.Exec("/usr/sbin/restorecon")
	end := gus
	end.Remove = true
	if _, err := s.guest(t.Context(), end); err != nil {
		t.Fatal(err)
	}
	if got := m.Read(passwdFile); !strings.Contains(got, "gus:x:10001:10001::/home/gus:/bin/false") {
		t.Errorf("passwd = %q", got)
	}
	if got := m.Read(shadowFile); !strings.Contains(got, "gus:!*:19000:0:99999:7::1:") {
		t.Errorf("shadow = %q", got)
	}
	if n := count(m, "restorecon /etc/passwd /etc/shadow"); n != 1 {
		t.Errorf("restorecon ran %d times: %q", n, m.Ran())
	}
	if _, err := s.guest(t.Context(), gus); err != nil {
		t.Fatal(err)
	}
	if got := m.Read(passwdFile); !strings.Contains(got, "gus:x:10001:10001::/home/gus:/usr/local/bin/tidepool-shell") {
		t.Errorf("passwd after sharing again = %q", got)
	}
	if got := m.Read(shadowFile); !strings.Contains(got, "gus:*:19000:0:99999:7:::") {
		t.Errorf("shadow after sharing again = %q", got)
	}

	// usermod won't unlock an account that has no password: the agent
	// edits the files, and the account step gives it one no password
	// matches.
	m.Exec("/usr/sbin/usermod")
	if _, err := s.guest(t.Context(), end); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.Path(shadowFile), []byte(strings.Replace(m.Read(shadowFile), "gus:!*:", "gus:!:", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.guest(t.Context(), gus); err != nil {
		t.Fatal(err)
	}
	if got := m.Read(shadowFile); !strings.Contains(got, "gus:*:19000:0:99999:7:::") {
		t.Errorf("shadow after usermod refused = %q", got)
	}
	// An account with no line in /etc/shadow is ended by its shell
	// alone.
	if _, err := s.guest(t.Context(), end); err != nil {
		t.Fatal(err)
	}
	m.RemoveAll(shadowFile)
	if _, err := s.guest(t.Context(), gus); err != nil {
		t.Fatal(err)
	}
	if got := m.Read(passwdFile); !strings.Contains(got, "gus:x:10001:10001::/home/gus:/usr/local/bin/tidepool-shell") {
		t.Errorf("passwd without /etc/shadow = %q", got)
	}

	// What can't be read, written or locked fails the requests.
	m.RemoveAll(shadowFile)
	if err := os.MkdirAll(m.Path(shadowFile), 0o755); err != nil { // #nosec G301 -- a test's folder.
		t.Fatal(err)
	}
	if _, err := s.guest(t.Context(), gus); err == nil {
		t.Error("made with an /etc/shadow that can't be read")
	}
	m.RemoveAll(shadowFile)
	m.RemoveAll("/usr/sbin/usermod")
	m.RemoveAll("/etc/.pwd.lock")
	if err := os.MkdirAll(m.Path("/etc/.pwd.lock"), 0o755); err != nil { // #nosec G301 -- a test's folder.
		t.Fatal(err)
	}
	if _, err := s.guest(t.Context(), end); err == nil {
		t.Error("ended without the account files' lock")
	}
	m.RemoveAll("/etc/.pwd.lock")
	for _, deny := range []string{"/etc/at.deny", "/etc/cron.deny"} {
		m.RemoveAll(deny)
		if err := os.MkdirAll(m.Path(deny+"/held"), 0o755); err != nil { // #nosec G301 -- a test's folder.
			t.Fatal(err)
		}
		if _, err := s.guest(t.Context(), end); err == nil {
			t.Errorf("ended with a %s that can't be read", deny)
		}
		if _, err := s.guest(t.Context(), gus); err == nil {
			t.Errorf("made with a %s that can't be read", deny)
		}
		m.RemoveAll(deny)
	}
	// An empty list stays an empty file.
	m.Write("/etc/at.deny", "gus\n")
	if _, err := s.guest(t.Context(), gus); err != nil || m.Read("/etc/at.deny") != "" {
		t.Errorf("made with an at.deny of the guest alone = %v, %q", err, m.Read("/etc/at.deny"))
	}
}

// chmodFails is a system whose Chmod fails.
type chmodFails struct {
	System
	err error
}

func (c chmodFails) Chmod(string, fs.FileMode) error { return c.err }

// TestAccountHome: a home is made its account's alone only when it is
// made with the account, and never when it is a mount point or was
// there before.
func TestAccountHome(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.Write("/home/old/.profile", "")
	m.Write(mountInfo, "36 25 0:32 / /home/vol rw,relatime - ext4 /dev/vdb rw\n")
	for i, c := range []struct {
		login string
		mode  fs.FileMode
	}{{"new", 0o700}, {"old", 0o755}, {"vol", 0o755}} {
		if _, err := s.account(t.Context(), gen.AgentAccount{Login: c.login, Uid: 10010 + i, Gid: 10010 + i, Principal: "p"}); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(m.Path("/home/" + c.login)); err != nil || fi.Mode().Perm() != c.mode {
			t.Errorf("home of %s = %v, %v", c.login, fi, err)
		}
	}
	// A home the agent may not change, or that wasn't made, is left; any
	// other failure fails the step.
	s.sys = chmodFails{System: s.sys, err: syscall.EPERM}
	if _, err := s.account(t.Context(), gen.AgentAccount{Login: "nfs", Uid: 10020, Gid: 10020, Principal: "p"}); err != nil {
		t.Errorf("a home whose mode can't be changed = %v", err)
	}
	s.sys = chmodFails{System: s.sys, err: fs.ErrNotExist}
	if _, err := s.account(t.Context(), gen.AgentAccount{Login: "none", Uid: 10021, Gid: 10021, Principal: "p"}); err != nil {
		t.Errorf("a home that wasn't made = %v", err)
	}
	s.sys = chmodFails{System: s.sys, err: syscall.EIO}
	if _, err := s.account(t.Context(), gen.AgentAccount{Login: "bad", Uid: 10022, Gid: 10022, Principal: "p"}); err == nil ||
		!strings.Contains(err.Error(), "making the home /home/bad the account's alone") {
		t.Errorf("a home whose chmod fails = %v", err)
	}
}

// TestGuestSubordinateIDs: a guest's account is made without
// subordinate ids, and the ones it was given later are taken from it
// when it is ended, noted in its file, and their processes killed with
// its own.
func TestGuestSubordinateIDs(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	for _, file := range subIDFiles {
		m.Write(file, "ada:100000:65536\ngus:165536:65536\n10001:231072:10\njunk\n")
	}
	if _, err := s.guest(t.Context(), gus); err != nil {
		t.Fatal(err)
	}
	for _, file := range subIDFiles {
		if got := m.Read(file); got != "ada:100000:65536\njunk\n" {
			t.Errorf("%s after the account was made = %q", file, got)
		}
	}
	// Ranges the owner gives it later stay while it is shared.
	m.Write("/etc/subuid", "ada:100000:65536\ngus:200000:1000\n10001:300000:10\ngus:x:y\n")
	m.Write("/etc/subgid", "gus:200000:1000\n")
	if _, err := s.guest(t.Context(), gus); err != nil || !strings.Contains(m.Read("/etc/subuid"), "gus:200000:1000") {
		t.Fatalf("again = %v, subuid %q", err, m.Read("/etc/subuid"))
	}
	// The kill helper's own uid is one no account has, no process
	// holds and no range covers.
	if err := os.WriteFile(m.Path(passwdFile), []byte(m.Read(passwdFile)+"spare:x:64900:64900::/:/bin/sh\n"), 0o644); err != nil { // #nosec G306 -- a test's file.
		t.Fatal(err)
	}
	m.Write("/etc/subuid", m.Read("/etc/subuid")+"ada:64902:1\n")
	holder := m.Process("holder", "S")
	m.Write(fmt.Sprintf("/proc/%d/status", holder), "Name:\tholder\nUid:\t0\t0\t64901\t0\n")
	own, sub, numbered := guestProcess(m, "bash", 10001), guestProcess(m, "podman", 200005), guestProcess(m, "podman", 300001)
	adas, beyond := guestProcess(m, "podman", 100001), guestProcess(m, "podman", 201000)
	// While it is being ended they are noted, and reserved under a name
	// no account has.
	const noted, reserved = "10001\nsub 200000 1000\nsub 300000 10\n", "!tidepool,gus:200000:1000\n!tidepool,gus:300000:10\n"
	const adasLines = "ada:100000:65536\nada:64902:1\n"
	check := func(when, mark, uids, gids string) {
		t.Helper()
		if got := m.Read(GuestsDir + "/gus"); got != mark {
			t.Errorf("marker %s = %q", when, got)
		}
		if uid, gid := m.Read("/etc/subuid"), m.Read("/etc/subgid"); uid != uids || gid != gids {
			t.Errorf("subuid %s = %q, subgid = %q", when, uid, gid)
		}
	}
	fakeKill(m, func(int) { check("at a kill", noted, adasLines+reserved, reserved) })
	end := gus
	end.Remove = true
	if n, err := s.guest(t.Context(), end); err != nil || n != 3 {
		t.Fatalf("end = %d, %v (pids %d, %d, %d)", n, err, own, sub, numbered)
	}
	// Ended clean, they are no longer.
	check("after a clean end", "10001\n", adasLines, "")
	fakeKill(m, nil)
	// The first run gets every uid a process holds, and no other
	// account's, and the later ones the account's own.
	runs, flags := killRuns(m)
	for i, uids := range runs {
		want := []int{10001}
		if i == 0 {
			want = []int{10001, 200005, 300001}
		}
		// The account's own is the first killed.
		first := uids[0]
		if slices.Sort(uids); first != 10001 || !slices.Equal(uids, want) || flags[i] != "--gid 10001 --as 64903" {
			t.Errorf("run %d of the helper was for %d, %s", i, uids, flags[i])
		}
	}
	if len(runs) != 2 {
		t.Errorf("the helper ran %d times", len(runs))
	}
	for _, pid := range []int{adas, beyond, holder} {
		if _, err := os.Stat(m.Path(fmt.Sprintf("/proc/%d", pid))); err != nil {
			t.Errorf("process %d: %v", pid, err)
		}
	}
	// With no uid free for the helper nothing is killed, and the end
	// fails.
	m.Write("/etc/subuid", "ada:64000:2000\n")
	stays := guestProcess(m, "stays", 10001)
	s.killWait = func(context.Context) error { return nil }
	if _, err := s.guest(t.Context(), end); err == nil || !strings.Contains(err.Error(), "no uid from 64900 to 64999 is free") {
		t.Errorf("end without a spare uid = %v", err)
	}
	m.Exit(stays)
	m.Write("/etc/subuid", "")
	// An end that fails leaves them noted and reserved, and so do the
	// next one, sharing again and the sweep, which change nothing.
	m.Write("/etc/subuid", adasLines+"gus:200000:1000\n")
	m.Write("/etc/subgid", "")
	stays = guestProcessAs(m, 0, 200005, 0, 200005)
	const one, oneReserved = "10001\nsub 200000 1000\n", "!tidepool,gus:200000:1000\n"
	for _, req := range []tunnel.GuestRequest{end, end, gus} {
		if _, err := s.guest(t.Context(), req); (err != nil) != req.Remove {
			t.Errorf("remove %v = %v", req.Remove, err)
		}
		check("after a failed end", one, adasLines+oneReserved, oneReserved)
	}
	if n, err := s.sweepGuest(t.Context(), "gus"); err != nil || n != 0 {
		t.Errorf("sweep = %d, %v", n, err)
	}
	check("after the sweep", one, adasLines+oneReserved, oneReserved)
	// The sweep reserves what an agent from before noted alone, also for
	// an account that isn't ended. Lines around it stay as they are, and
	// a range it is given and loses again is noted once.
	m.Write("/etc/subuid", "ada:100000:65536")
	if _, err := s.sweepGuest(t.Context(), "gus"); err != nil {
		t.Error(err)
	}
	check("after a sweep without a reservation", one, "ada:100000:65536\n"+oneReserved, oneReserved)
	m.Write("/etc/subuid", oneReserved+"ada:100000:65536\ngus:200000:1000\n")
	if _, err := s.guest(t.Context(), end); err == nil {
		t.Error("ended with a process left")
	}
	check("after a range came back", one, oneReserved+"ada:100000:65536\n", oneReserved)
	// A clean end is still made good by the next when it couldn't drop
	// the reservation.
	m.Exit(stays)
	s.sys = &subIDLocks{System: s.sys, fail: 1}
	if _, err := s.guest(t.Context(), end); !errors.Is(err, errLocked) {
		t.Errorf("end that can't drop the reservation = %v", err)
	}
	check("before the reservation is dropped", "10001\n", oneReserved+"ada:100000:65536\n", oneReserved)
	if _, err := s.guest(t.Context(), end); err != nil {
		t.Error(err)
	}
	check("once it is dropped", "10001\n", "ada:100000:65536\n", "")
	// While another process has the files' lock, an end notes the ranges,
	// kills the processes under them too, and fails, and nothing is taken
	// or shared.
	m.Write("/etc/subuid", "gus:200000:1000\n")
	locks := &subIDLocks{System: s.sys, fail: 9}
	s.sys = locks
	guestProcess(m, "bash", 10001)
	unnoted := guestProcess(m, "podman", 200005)
	// The kill helper refuses a uid the account's file doesn't name.
	fakeKill(m, func(uid int) {
		if holds, err := guestUIDs(HostSystem{Root: m.Root}, GuestsDir); err != nil || !holds(uid) {
			t.Errorf("uid %d was killed and not noted: %v", uid, err)
		}
	})
	if n, err := s.guest(t.Context(), end); !errors.Is(err, errLocked) || n != 2 {
		t.Errorf("end with the files locked = %d, %v (pid %d)", n, err, unnoted)
	}
	check("with the files locked", one, "gus:200000:1000\n", "")
	if _, err := s.guest(t.Context(), gus); !errors.Is(err, errLocked) {
		t.Errorf("sharing with the files locked = %v", err)
	}
	locks.fail = 0
	m.Write("/etc/subuid", "")
	// Another uid's ranges aren't the guest's.
	m.Write(GuestsDir+"/gus", "10009\nsub 400000 10\n")
	if _, err := s.guest(t.Context(), gus); err != nil || m.Read(GuestsDir+"/gus") != "10001\n" {
		t.Errorf("sharing over another uid's file = %v, marker %q", err, m.Read(GuestsDir+"/gus"))
	}
	// What can't be read fails the end.
	for _, file := range subIDFiles {
		m.RemoveAll(file)
		if err := os.MkdirAll(m.Path(file), 0o755); err != nil { // #nosec G301 -- a test's folder.
			t.Fatal(err)
		}
		if _, err := s.guest(t.Context(), end); err == nil {
			t.Errorf("ended with a %s that can't be read", file)
		}
		m.RemoveAll(file)
		if _, err := s.guest(t.Context(), gus); err != nil {
			t.Fatal(err)
		}
	}
	// An account whose group isn't a number isn't ended.
	if err := os.WriteFile(m.Path(passwdFile), []byte(strings.Replace(m.Read(passwdFile), "gus:x:10001:10001:", "gus:x:10001:users:", 1)), 0o644); err != nil { // #nosec G306 -- a test's file.
		t.Fatal(err)
	}
	if _, err := s.guest(t.Context(), end); err == nil || !strings.Contains(err.Error(), "has no group of its own") {
		t.Errorf("end of an account without a gid = %v", err)
	}
}

// errLocked is why subIDLocks fails.
var errLocked = errors.New("held by another process")

// subIDLocks is a system whose LockSubIDs fails the next fail times.
type subIDLocks struct {
	System
	fail int
}

func (l *subIDLocks) LockSubIDs(ctx context.Context) (func(), error) {
	if l.fail > 0 {
		l.fail--
		return nil, errLocked
	}
	return l.System.LockSubIDs(ctx)
}

// TestReserveSubIDs: only the account's own lines and its reservation
// change; every other line stays byte for byte, and doing it again
// changes nothing.
func TestReserveSubIDs(t *testing.T) {
	t.Parallel()
	mark := guestMark{uid: 10001, sub: []idRange{{200000, 10}, {200000, 10}, {300000, 5}}}
	const lines = "# note\r\n\nada:1:2:3\n!tidepool,ada:200000:10\ngusto:5:5\n100011:7:7\n"
	const gone = "!tidepool,gus:9:9\n!tidepool,gus:x:1\n"
	const kept = "!tidepool,gus:300000:5\n"
	for _, c := range []struct {
		name, in, want string
		mark           guestMark
		take           bool
	}{
		{"empty", "", "!tidepool,gus:200000:10\n" + kept, mark, true},
		{"nothing to do", lines + "gus:1:1\n", lines + "gus:1:1\n", guestMark{uid: 10001}, false},
		{"take", lines + "gus:1:1\n10001:2:2\ngus:x:y\n", lines, guestMark{uid: 10001}, true},
		{"drop", gone + lines + kept, lines, guestMark{uid: 10001}, false},
		{"swap", gone + kept + lines + kept + "gus:200000:10", kept + lines + "!tidepool,gus:200000:10\n", mark, true},
		{"no last newline", "ada:1:1", "ada:1:1\n!tidepool,gus:200000:10\n" + kept, mark, false},
	} {
		got := string(reserveSubIDs([]byte(c.in), "gus", c.mark, c.take))
		if got != c.want {
			t.Errorf("%s = %q, want %q", c.name, got, c.want)
		}
		if again := string(reserveSubIDs([]byte(got), "gus", c.mark, c.take)); again != got {
			t.Errorf("%s again = %q", c.name, again)
		}
	}
	// The name is one the agent takes for no login, and useradd skips
	// lines that start with + or -.
	if name := reservedName("gus"); loginRE.MatchString(name) || strings.ContainsAny(name[:1], "+-") {
		t.Errorf("reserved name %q", name)
	}
}

// TestSubIDWriteFails: an end whose ranges can't be noted, or whose
// files can't be written, fails with the account's lines there to take
// again, and files that aren't there aren't made.
func TestSubIDWriteFails(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	mark := guestMark{uid: 10001}
	edit := func(sys System) (guestMark, error) {
		s := s
		s.sys = sys
		return s.editSubIDs(t.Context(), "gus", mark, subIDsNote)
	}
	if got, err := edit(s.sys); err != nil || len(got.sub) != 0 {
		t.Errorf("without the files = %+v, %v", got, err)
	}
	m.Write("/etc/subuid", "gus:200000:10\n")
	m.Write(GuestsDir+"/gus", "10001\n")
	for _, path := range []string{GuestsDir + "/gus", "/etc/subuid"} {
		if _, err := edit(writeFails{System: s.sys, path: path}); !errors.Is(err, syscall.EROFS) || m.Read("/etc/subuid") != "gus:200000:10\n" {
			t.Errorf("with %s read-only = %v, subuid %q", path, err, m.Read("/etc/subuid"))
		}
	}
	if m.Read(GuestsDir+"/gus") != "10001\nsub 200000 10\n" {
		t.Errorf("the range wasn't noted first: %q", m.Read(GuestsDir+"/gus"))
	}
	if _, err := edit(s.sys); err != nil || m.Read("/etc/subuid") != "!tidepool,gus:200000:10\n" {
		t.Errorf("edit = %v, subuid %q", err, m.Read("/etc/subuid"))
	}
	if _, err := os.Stat(m.Path("/etc/subgid")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("made /etc/subgid: %v", err)
	}
	// A clean end whose file can't be written keeps both.
	fakeKill(m, nil)
	s.sys = writeFails{System: s.sys, path: GuestsDir + "/gus"}
	if _, err := s.finishEnd(t.Context(), "gus", guestMark{uid: 10001, sub: []idRange{{200000, 10}}}, 10001); !errors.Is(err, syscall.EROFS) || m.Read("/etc/subuid") != "!tidepool,gus:200000:10\n" {
		t.Errorf("end = %v, subuid %q", err, m.Read("/etc/subuid"))
	}
}

// writeFails is a system that can't write the file at path.
type writeFails struct {
	System
	path string
}

func (w writeFails) WriteFile(path string, data []byte, mode fs.FileMode) error {
	if path == w.path {
		return syscall.EROFS
	}
	return w.System.WriteFile(path, data, mode)
}

// TestGuestEndUnsure: a process that ends between its listing in /proc
// and the read of its uids may have been under a subordinate uid, so an
// account that had some isn't ended in a round that saw one.
func TestGuestEndUnsure(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	fakeKill(m, nil)
	// A process whose uids are never there to read.
	hopper := m.Process("hopper", "S")
	waits := 0
	s.killWait = func(context.Context) error { waits++; return nil }
	if n, err := s.endProcesses(t.Context(), "gus", guestMark{uid: 10001}, 10001); err != nil || n != 0 || waits != 0 {
		t.Errorf("without subordinate uids = %d, %v after %d waits", n, err, waits)
	}
	mark := guestMark{uid: 10001, sub: []idRange{{200000, 10}}}
	if _, err := s.endProcesses(t.Context(), "gus", mark, 10001); err == nil || !strings.Contains(err.Error(), "subordinate uids may be left") || waits != killPasses-1 {
		t.Errorf("with subordinate uids = %v after %d waits", err, waits)
	}
	// Once none is missed the end is done, and one that shows is killed.
	waits = 0
	s.killWait = func(context.Context) error {
		if waits++; waits == 1 {
			setUIDs(m, hopper, 200003, 200003, 200003, 200003)
		}
		return nil
	}
	if n, err := s.endProcesses(t.Context(), "gus", mark, 10001); err != nil || n != 1 || waits != 1 {
		t.Errorf("with the process seen = %d, %v after %d waits", n, err, waits)
	}
	// So may one that is a zombie by then: only a zombie that was there
	// the round before is one that stays.
	zombie(m, 200004)
	zombie(m, 10001)
	waits = 0
	s.killWait = func(context.Context) error {
		if waits++; waits < 4 {
			zombie(m, 200004+waits)
		}
		return nil
	}
	if n, err := s.endProcesses(t.Context(), "gus", mark, 10001); err != nil || n != 0 || waits != 4 {
		t.Errorf("with zombies = %d, %v after %d waits", n, err, waits)
	}
}

// TestGuestKillUnreached: a process that holds the account's uid only as
// its effective or filesystem uid, which the kill helper can't signal, is
// killed by its pid. Root's, the agent and one that no longer holds the
// uid as it is about to be killed aren't.
func TestGuestKillUnreached(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.OnKill = func(pid int, _ syscall.Signal) { m.Exit(pid) }
	fakeKill(m, nil)
	s.killWait = func(context.Context) error { return nil }
	mark := guestMark{uid: 10001, sub: []idRange{{200000, 10}}}
	effective, filesystem := guestProcessAs(m, 2000, 10001, 2000, 10001), guestProcessAs(m, 2000, 2000, 2000, 10001)
	sub, reached := guestProcessAs(m, 2000, 200003, 2000, 200003), guestProcessAs(m, 2000, 10001, 10001, 10001)
	other := guestProcessAs(m, 2000, 2000, 2000, 2000)
	if n, err := s.endProcesses(t.Context(), "gus", mark, 10001); err != nil || n != 4 {
		t.Errorf("end = %d, %v", n, err)
	}
	var kills []string
	for _, c := range m.Ran() {
		if strings.HasPrefix(c, "kill ") {
			kills = append(kills, c)
		}
	}
	var want []string
	for _, pid := range []int{effective, filesystem, sub} {
		want = append(want, fmt.Sprintf("kill killed %d", pid))
	}
	if !slices.Equal(kills, want) {
		t.Errorf("killed %q, want %q (not %d, %d)", kills, want, reached, other)
	}

	// A daemon of root's under the account's uid is waited for.
	daemon := guestProcessAs(m, 0, 10001, 0, 10001)
	waits := 0
	s.killWait = func(context.Context) error {
		if waits++; waits == 2 {
			setUIDs(m, daemon, 0, 0, 0, 0)
		}
		return nil
	}
	if n, err := s.endProcesses(t.Context(), "gus", mark, 10001); err != nil || n != 0 || waits != 2 {
		t.Errorf("with root's daemon = %d, %v after %d waits", n, err, waits)
	}

	for _, p := range []uidProcess{
		{pid: 1, uids: []int{2000, 10001, 2000, 10001}},
		{pid: os.Getpid(), uids: []int{2000, 10001, 2000, 10001}},
		{pid: 50, uids: []int{2000, 10001, 0, 10001}},
		{pid: 50, uids: []int{0, 10001, 2000, 10001}},
		{pid: 50, uids: []int{10001, 10001, 2000, 10001}},
		{pid: 50, uids: []int{2000, 2000, 2000, 2000}},
		{pid: 50, uids: []int{2000, 10001}},
		{pid: 50},
	} {
		if p.unreached(mark) || s.killUnreached(p, mark) {
			t.Errorf("%+v would be killed", p)
		}
	}

	// The pid is another process's, or no one's, by the time it is held,
	// and a kill that fails isn't counted.
	ran := len(m.Ran())
	reused := guestProcessAs(m, 2000, 2000, 2000, 2000)
	if s.killUnreached(uidProcess{pid: reused, uids: []int{2000, 10001, 2000, 10001}}, mark) {
		t.Error("killed a process that got the pid")
	}
	m.Exit(reused)
	if s.killUnreached(uidProcess{pid: reused, uids: []int{2000, 10001, 2000, 10001}}, mark) || len(m.Ran()) != ran {
		t.Errorf("killed a pid no process has: %q", m.Ran()[ran:])
	}
	m.Fail("kill", syscall.EPERM, "")
	refused := guestProcessAs(m, 2000, 10001, 2000, 10001)
	if _, err := s.endProcesses(t.Context(), "gus", mark, 10001); err == nil || !strings.Contains(err.Error(), "1 processes of uid 10001 are left") {
		t.Errorf("with the kill refused = %v (pid %d)", err, refused)
	}
}

// TestGuestMark: a guest account's file names its uid first, and then
// the subordinate uids taken from it.
func TestGuestMark(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"", "junk\n", "0\n", "-4\n", "1 2\n"} {
		if _, ok := parseMark([]byte(bad)); ok {
			t.Errorf("%q names a uid", bad)
		}
	}
	m, ok := parseMark([]byte("10001\nsub 200000 1000\nsub x 5\nsub 5 0\nother\n"))
	if !ok || m.uid != 10001 || len(m.sub) != 1 || string(m.bytes()) != "10001\nsub 200000 1000\n" {
		t.Fatalf("mark = %+v, %v", m, ok)
	}
	for uid, want := range map[int]bool{10001: true, 200000: true, 200999: true, 201000: false, 199999: false, 10002: false} {
		if m.holds(uid) != want {
			t.Errorf("holds(%d) = %v", uid, !want)
		}
	}

	// The kill helper reads the files of a folder for a uid.
	dir := t.TempDir()
	if holds, err := guestUIDs(HostSystem{}, filepath.Join(dir, "none")); err != nil || holds(10001) {
		t.Errorf("without the folder = %v, %v", ok, err)
	}
	for name, content := range map[string]string{"gus": "10001\nsub 200000 1000\n", "junk": "junk\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "folder"), 0o755); err != nil { // #nosec G301 -- a test's folder.
		t.Fatal(err)
	}
	for uid, want := range map[int]bool{10001: true, 200500: true, 10002: false} {
		if holds, err := guestUIDs(HostSystem{}, dir); err != nil || holds(uid) != want {
			t.Errorf("guestUIDs(%d) isn't %v, or %v", uid, want, err)
		}
	}
	if _, err := guestUIDs(HostSystem{}, filepath.Join(dir, "gus")); err == nil {
		t.Error("a file was read as the folder")
	}
}

// TestKillAccount: the process takes each uid in turn as its effective
// uid, a spare one as its real uid and root's as its saved one, with no
// other group, before it signals every process it may, and signals
// nothing as a uid it couldn't take, or for one that isn't a guest's.
func TestKillAccount(t *testing.T) {
	t.Parallel()
	// The time stands still, so only the runs themselves call reset.
	synctest.Test(t, testKillAccount)
}

func testKillAccount(t *testing.T) {
	const stop, kill = int(syscall.SIGSTOP), int(syscall.SIGKILL)
	var did []string
	ruid, euid, suid := 0, 0, 0
	fail := ""
	step := func(name string) error {
		did = append(did, name)
		if name == fail {
			return syscall.EPERM
		}
		return nil
	}
	var guestErr error
	k := accountKiller{
		guests: func() (func(int) bool, error) {
			return guestMark{uid: 10001, sub: []idRange{{200000, 10}}}.holds, guestErr
		},
		setgroups: func(g []int) error { return step(fmt.Sprintf("setgroups %v", g)) },
		setresgid: func(r, e, s int) error { return step(fmt.Sprintf("setresgid %d %d %d", r, e, s)) },
		// As Linux does: without root's effective uid, only a uid it has.
		setresuid: func(r, e, s int) error {
			for _, id := range []int{r, e, s} {
				if euid != 0 && id != ruid && id != euid && id != suid {
					t.Errorf("took uid %d with %d, %d and %d", id, ruid, euid, suid)
					return syscall.EPERM
				}
			}
			if err := step(fmt.Sprintf("setresuid %d %d %d", r, e, s)); err != nil {
				return err
			}
			ruid, euid, suid = r, e, s
			return nil
		},
		getuid:  func() int { return ruid },
		geteuid: func() int { return euid },
		kill: func(pid int, sig syscall.Signal) error {
			if ruid != 64900 || euid != 10001 && euid != 200001 {
				t.Errorf("signalled as uid %d, %d", ruid, euid)
			}
			if err := step(fmt.Sprintf("kill %d %d as %d", pid, sig, euid)); err != nil {
				return err
			}
			// No process is left to signal once they are killed.
			if sig == syscall.SIGKILL {
				return syscall.ESRCH
			}
			return nil
		},
	}
	k.scheduling = func() func() {
		return func() {
			if _ = step("reset"); euid != 0 {
				t.Errorf("reset the scheduling as uid %d", euid)
			}
		}
	}
	run := func(f string, uids ...int) error {
		did, ruid, euid, suid, fail = nil, 0, 0, 0, f
		return k.run(uids, 10002, 64900)
	}
	dropped := []string{"setgroups []", "setresgid 10002 10002 10002"}
	as := func(uid int) []string {
		return []string{"setresuid 64900 0 0", "reset", fmt.Sprintf("setresuid 64900 %d 0", uid),
			fmt.Sprintf("kill -1 %d as %d", stop, uid), fmt.Sprintf("kill -1 %d as %d", kill, uid)}
	}
	both := slices.Concat(dropped, as(10001), as(200001))
	if err := run("", 10001, 200001); err != nil || !slices.Equal(did, both) {
		t.Errorf("run = %v, did %q", err, did)
	}
	// It stops at a uid it can't take, and goes on after one whose
	// processes it can't signal.
	for f, want := range map[string][]string{
		both[0]:  both[:1],
		both[1]:  both[:2],
		both[2]:  both[:3],
		both[4]:  both[:5],
		both[5]:  slices.Concat(both[:6], as(200001)),
		both[6]:  both,
		both[9]:  both[:10],
		both[11]: both,
	} {
		if err := run(f, 10001, 200001); !errors.Is(err, syscall.EPERM) || !slices.Equal(did, want) {
			t.Errorf("with %q failing = %v, did %q", f, err, did)
		}
	}
	// It skips a uid that isn't a guest's, and fails for it.
	if err := run("", 10005, 200001, 200010); err == nil || !strings.Contains(err.Error(), "10005 isn't a guest account's") ||
		!strings.Contains(err.Error(), "200010 isn't a guest account's") || !slices.Equal(did, slices.Concat(dropped, as(200001))) {
		t.Errorf("with uids that aren't a guest's = %v, did %q", err, did)
	}
	if err := run("", 10005); err == nil || len(did) != 0 {
		t.Errorf("for a uid that isn't a guest's = %v, did %q", err, did)
	}
	// Nor does it do anything with a spare uid that is a guest's, or
	// when it can't tell.
	did = nil
	if err := k.run([]int{10001}, 10002, 200002); err == nil || !strings.Contains(err.Error(), "spare uid 200002 is a guest account's") || len(did) != 0 {
		t.Errorf("with a guest's uid as the spare one = %v, did %q", err, did)
	}
	guestErr = errors.New("unreadable")
	if err := run("", 10001); err == nil || len(did) != 0 {
		t.Errorf("with the guests unreadable = %v, did %q", err, did)
	}
	guestErr = nil
	// A process that didn't take the uids kills nothing.
	k.setresuid = func(int, int, int) error { return nil }
	if err := run("", 10001, 200001); err == nil || !slices.Equal(did, append(dropped, "reset")) {
		t.Errorf("without the uid = %v, did %q", err, did)
	}
	// Root's ids, none, and a spare uid that is one of the account's are
	// refused before anything is done, and so is a uid no file in the
	// system's folder names.
	for _, ids := range []struct {
		uids    []int
		gid, as int
	}{
		{nil, 10001, 64900}, {[]int{0}, 10001, 64900}, {[]int{10001, 0}, 10001, 64900}, {[]int{10001}, 0, 64900}, {[]int{-1}, 5, 64900},
		{[]int{10001}, 10001, 0}, {[]int{10002, 10001}, 10001, 10001}, {[]int{2147480001}, 5, 64900},
	} {
		if err := KillAccount(ids.uids, ids.gid, ids.as); err == nil {
			t.Errorf("KillAccount(%v) worked", ids)
		}
	}
}

// TestResetSchedulingRepeats: the helper's thread gets its scheduling back
// over and over until the run is done.
func TestResetSchedulingRepeats(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		at, done, over := time.Now(), make(chan struct{}), make(chan struct{})
		resets := make(chan time.Duration)
		go func() {
			defer close(over)
			resetScheduling(func() { resets <- time.Since(at) }, done)
		}()
		for i := range 3 {
			if got := <-resets; got != time.Duration(i+1)*schedulingReset {
				t.Errorf("reset %d came after %v", i+1, got)
			}
		}
		close(done)
		<-over
	})
}

// TestGuestKillBatches: an end with many uids has few runs of the helper,
// each with a spare uid picked for it, none with more uids than a run
// takes, and none of them keeps the others from running when it fails.
func TestGuestKillBatches(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	mark := guestMark{uid: 10001, sub: []idRange{{200000, 1000}}, removed: true}
	const procs = 2*killBatch + 10
	for i := range procs {
		guestProcess(m, "podman", 200000+i)
	}
	locked, runs := 0, 0
	s.guestFiles = lockHook(func() { locked++ })
	fakeKill(m, nil)
	s.sys = runHook{s.sys, func() error {
		if runs++; runs == 1 {
			// The next run's spare uid is another then.
			guestProcess(m, "late", spareFirst)
			return errors.New("ended halfway")
		}
		return nil
	}}
	n, err := s.endProcesses(t.Context(), "gus", mark, 10001)
	if err != nil || n != procs {
		t.Errorf("end = %d, %v", n, err)
	}
	// Three runs, and then one for the uids the first didn't kill.
	got, flags := killRuns(m)
	if runs != 4 || locked != 4 || len(got) != 3 {
		t.Fatalf("the helper ran %d times, with the lock taken %d times", runs, locked)
	}
	if sizes := []int{len(got[0]), len(got[1]), len(got[2])}; !slices.Equal(sizes, []int{killBatch, 10, killBatch}) {
		t.Errorf("the runs were for %d uids", sizes)
	}
	for i, f := range flags {
		if f != "--gid 10001 --as 64901" {
			t.Errorf("run %d had %s", i+1, f)
		}
	}
}

// runHook is a system that asks before it runs guest-kill.
type runHook struct {
	System
	before func() error
}

func (r runHook) Run(ctx context.Context, out io.Writer, name string, args ...string) error {
	if len(args) > 0 && args[0] == GuestKillCommand {
		if err := r.before(); err != nil {
			return err
		}
	}
	return r.System.Run(ctx, out, name, args...)
}

// TestGuestPause: the wait between two passes is the clock's, and ends
// with the request.
func TestGuestPause(t *testing.T) {
	t.Parallel()
	s, _ := newSteps(t)
	if err := s.pause(t.Context(), 0); err != nil {
		t.Errorf("pause = %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.pause(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("pause of an ended request = %v", err)
	}
}

// TestGuestEndAfterFailedMake: an account the agent couldn't make as a
// guest's, since its name or ids are another's, isn't marked, and
// ending it touches nothing.
func TestGuestEndAfterFailedMake(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	if err := os.WriteFile(m.Path(passwdFile), []byte(m.Read(passwdFile)+"gus:x:2000:2000::/home/gus:/bin/sh\nold:x:10001:10001::/home/old:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.Write(PrincipalsDir+"/old", "someone\n")
	theirs, olds := guestProcess(m, "bash", 2000), guestProcess(m, "bash", 10001)
	if _, err := s.guest(t.Context(), gus); err == nil || !strings.Contains(err.Error(), "exists with id 2000") {
		t.Fatalf("make = %v", err)
	}
	if got := m.Read(GuestsDir + "/gus"); got != "" {
		t.Errorf("a failed make left the marker %q", got)
	}
	end := gus
	end.Remove = true
	if n, err := s.guest(t.Context(), end); err != nil || n != 0 || len(m.Ran()) != 0 {
		t.Errorf("end = %d, %v, ran %q (pids %d, %d)", n, err, m.Ran(), theirs, olds)
	}
	// A marker from before the check, for a login that is another uid's
	// in /etc/passwd, or a uid that is another login's: nothing is
	// killed.
	m.Write(GuestsDir+"/gus", "10001\n")
	if n, err := s.guest(t.Context(), end); err == nil || n != 0 || !strings.Contains(err.Error(), "isn't the uid 10001's") || len(m.Ran()) != 0 {
		t.Errorf("end with another's login = %d, %v, ran %q", n, err, m.Ran())
	}
	m.Write(GuestsDir+"/new", "10001\n")
	if n, err := s.guest(t.Context(), tunnel.GuestRequest{Login: "new", UID: 10001, GID: 10001, Remove: true}); err != nil || n != 0 || len(m.Ran()) != 0 {
		t.Errorf("end of an account never made = %d, %v, ran %q", n, err, m.Ran())
	}
	if got := m.Read(passwdFile); !strings.Contains(got, "gus:x:2000:2000::/home/gus:/bin/sh") {
		t.Errorf("passwd = %q", got)
	}
	// What can't be read fails the requests.
	m.RemoveAll(groupFile)
	if _, err := s.guest(t.Context(), gus); err == nil {
		t.Error("made without /etc/group")
	}
	m.Write(groupFile, "")
	m.RemoveAll(passwdFile)
	if _, err := s.guest(t.Context(), gus); err == nil {
		t.Error("made without /etc/passwd")
	}
	if _, err := s.guest(t.Context(), end); err == nil {
		t.Error("ended without /etc/passwd")
	}
}

func TestGuestAccountRefuses(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	for _, req := range []tunnel.GuestRequest{{Login: "Not A Login", UID: 10001, GID: 10001}, {Login: "gus", GID: 10001}, {Login: "gus", UID: 10001}} {
		if _, err := s.guest(t.Context(), req); err == nil || !strings.Contains(err.Error(), "isn't one the agent makes") {
			t.Errorf("%+v = %v", req, err)
		}
	}
	// An account the agent didn't make as a guest's is never ended: the
	// owner's, or one with the login and another uid.
	m.Write(PrincipalsDir+"/ada", "tidepool:vm1:ada\n")
	owner := guestProcess(m, "bash", 10000)
	if n, err := s.guest(t.Context(), tunnel.GuestRequest{Login: "ada", UID: 10000, GID: 10000, Remove: true}); err != nil || n != 0 {
		t.Errorf("ending the owner's = %d, %v", n, err)
	}
	if got := m.Read(PrincipalsDir + "/ada"); got == "" || len(m.Ran()) != 0 {
		t.Errorf("the owner's account was touched: %q, %q (pid %d)", got, m.Ran(), owner)
	}
	m.Write(GuestsDir+"/gus", "10002\n")
	end := gus
	end.Remove = true
	if _, err := s.guest(t.Context(), end); err == nil || !strings.Contains(err.Error(), "isn't the guest account with uid 10001") {
		t.Errorf("another uid's marker = %v", err)
	}
	m.Write(GuestsDir+"/gus", "junk\n")
	if _, err := s.guest(t.Context(), end); err == nil {
		t.Error("a marker that isn't a uid ended an account")
	}

	// What can't be read or written fails the request.
	m.RemoveAll(GuestsDir + "/gus")
	if err := os.MkdirAll(m.Path(GuestsDir+"/gus"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := s.guest(t.Context(), end); err == nil {
		t.Error("a marker that is a folder was read")
	}
	if _, err := s.guest(t.Context(), gus); err == nil {
		t.Error("a marker that is a folder was written")
	}
	m.RemoveAll(GuestsDir)
	m.Write(GuestsDir, "a file")
	if _, err := s.guest(t.Context(), gus); err == nil {
		t.Error("the markers' folder was made over a file")
	}
	m.RemoveAll(GuestsDir)
	m.Write(GuestsDir+"/gus", "10001\n")
	m.Write(PrincipalsDir+"/gus/held", "x")
	if _, err := s.guest(t.Context(), end); err == nil {
		t.Error("a principal that can't be removed ended the account")
	}
}

// TestAgentTakesGuests: the agent answers the control server's guest
// streams, making and ending the account, and says why one failed.
func TestAgentTakesGuests(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	m := agenttest.New(t)
	// An account ended before the agent started, with a process: the
	// tunnel's opening kills it.
	if err := os.WriteFile(m.Path(passwdFile), []byte(m.Read(passwdFile)+"zed:x:10002:10002::/home/zed:/usr/sbin/nologin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.Write(GuestsDir+"/zed", "10002\n")
	left := guestProcess(m, "left", 10002)
	swept := make(chan int, 64)
	fakeKill(m, func(uid int) { swept <- uid })
	a := e.newAgentOn(t, t.TempDir(), HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	run(t, a)
	e.tunnelSerial(t, "")
	select {
	case uid := <-swept:
		if _, err := os.Stat(m.Path(fmt.Sprintf("/proc/%d", left))); uid != 10002 || !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the tunnel's opening killed uid %d's processes, and left %d: %v", uid, left, err)
		}
	case <-t.Context().Done():
		t.Fatal("the tunnel's opening didn't kill the ended account's process")
	}
	tn, _ := e.hub.Get(vm1)
	if n, err := tn.Guest(t.Context(), gus); err != nil || n.Killed != 0 {
		t.Fatalf("guest = %+v, %v", n, err)
	}
	if got := m.Read(PrincipalsDir + "/gus"); got != "tidepool:vm1:gus\n" {
		t.Errorf("principals = %q", got)
	}
	pid := guestProcess(m, "bash", 10001)
	end := gus
	end.Remove = true
	if n, err := tn.Guest(t.Context(), end); err != nil || n.Killed != 1 {
		t.Errorf("end = %+v, %v (pid %d)", n, err, pid)
	}
	// While it stays ended, what it left to start later is killed when a
	// tunnel opens. Accounts that aren't ended guests are left alone.
	m.Write(GuestsDir+"/junk", "junk\n")
	m.Write(GuestsDir+"/ada", "10000\n")
	// One whose group isn't a number isn't an account the agent made.
	if err := os.WriteFile(m.Path(passwdFile), []byte(m.Read(passwdFile)+"odd:x:10003:users::/home/odd:/usr/sbin/nologin\n"), 0o644); err != nil { // #nosec G306 -- a test's file.
		t.Fatal(err)
	}
	m.Write(GuestsDir+"/odd", "10003\n")
	// A write a crash cut leaves a file that is no account's.
	m.Write(GuestsDir+"/.gus.tmp-1", "10001\nsub 700000 10\n")
	m.Write("/etc/subuid", "")
	odd := guestProcess(m, "odd", 10003)
	late, owner := guestProcess(m, "late", 10001), guestProcess(m, "bash", 10000)
	a.sweepGuests(t.Context())
	if _, err := os.Stat(m.Path(fmt.Sprintf("/proc/%d", late))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the sweep left the ended account's process: %v", err)
	}
	if got := m.Read("/etc/subuid"); got != "" {
		t.Errorf("the sweep reserved a leftover file's range: %q", got)
	}
	for _, pid := range []int{owner, odd} {
		if _, err := os.Stat(m.Path(fmt.Sprintf("/proc/%d", pid))); err != nil {
			t.Errorf("the sweep killed another account's process: %v", err)
		}
	}
	if !strings.Contains(e.agentLg.String(), "an ended guest account had processes") {
		t.Error("the sweep's kill wasn't logged")
	}
	bad := gus
	bad.UID = 0
	if _, err := tn.Guest(t.Context(), bad); !errors.Is(err, tunnel.ErrGuestFailed) || !strings.Contains(err.Error(), "isn't one the agent makes") {
		t.Errorf("a bad request = %v", err)
	}
	if !strings.Contains(e.agentLg.String(), "a guest account's request failed") {
		t.Error("the failure wasn't logged")
	}
}

// TestGuestTakeAgain: that the ranges useradd gives a new account are to
// be taken is written before useradd runs, so a try that fails leaves it
// to the next.
func TestGuestTakeAgain(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	for _, file := range subIDFiles {
		m.Write(file, "")
	}
	m.Fail("useradd", errors.New("no room"), "")
	if _, err := s.guest(t.Context(), gus); err == nil || m.Read(GuestsDir+"/gus") != "10001\ntake\n" {
		t.Errorf("without useradd = %v, marker %q", err, m.Read(GuestsDir+"/gus"))
	}
	m.Fail("useradd", nil, "")
	for _, file := range subIDFiles {
		m.Write(file, "gus:100000:65536\n")
	}
	s.sys = &subIDLocks{System: s.sys, fail: 1}
	if _, err := s.guest(t.Context(), gus); !errors.Is(err, errLocked) || m.Read(GuestsDir+"/gus") != "10001\ntake\n" {
		t.Errorf("with the files locked = %v, marker %q", err, m.Read(GuestsDir+"/gus"))
	}
	if !strings.Contains(m.Read(passwdFile), "gus:") {
		t.Fatal("the account wasn't made")
	}
	if _, err := s.guest(t.Context(), gus); err != nil || m.Read(GuestsDir+"/gus") != "10001\n" || m.Read("/etc/subuid") != "" || m.Read("/etc/subgid") != "" {
		t.Errorf("again = %v, marker %q, subuid %q", err, m.Read(GuestsDir+"/gus"), m.Read("/etc/subuid"))
	}
	// Ended before that, it has none to take later.
	m.Write(GuestsDir+"/gus", "10001\ntake\n")
	end := gus
	end.Remove = true
	if _, err := s.guest(t.Context(), end); err != nil || m.Read(GuestsDir+"/gus") != "10001\n" {
		t.Errorf("end = %v, marker %q", err, m.Read(GuestsDir+"/gus"))
	}
}

// TestGuestSweepTakes: a sweep between a new account's first try, or an
// end, that couldn't take the ranges useradd gave it and the next grant
// takes them, or leaves them to be taken.
func TestGuestSweepTakes(t *testing.T) {
	t.Parallel()
	const lines, pending = "gus:200000:1000\n", "10001\ntake\n"
	end := gus
	end.Remove = true
	for name, c := range map[string]struct {
		// before leaves the account with its lines and no principal.
		before func(t *testing.T, s steps)
		// locked has the sweep not get the files' lock.
		locked bool
	}{
		"make stopped before the principal": {func(t *testing.T, s steps) {
			s.sys = writeFails{System: s.sys, path: PrincipalsDir + "/gus"}
			if _, err := s.guest(t.Context(), gus); !errors.Is(err, syscall.EROFS) {
				t.Fatalf("make = %v", err)
			}
		}, false},
		"end without the lock": {func(t *testing.T, s steps) {
			s.sys = &subIDLocks{System: s.sys, fail: 9}
			for _, req := range []tunnel.GuestRequest{gus, end} {
				if _, err := s.guest(t.Context(), req); !errors.Is(err, errLocked) {
					t.Fatalf("remove %v = %v", req.Remove, err)
				}
			}
		}, false},
		"sweep without the lock": {func(t *testing.T, s steps) {
			s.sys = writeFails{System: s.sys, path: PrincipalsDir + "/gus"}
			if _, err := s.guest(t.Context(), gus); !errors.Is(err, syscall.EROFS) {
				t.Fatalf("make = %v", err)
			}
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, m := newSteps(t)
			fakeKill(m, nil)
			for _, file := range subIDFiles {
				m.Write(file, lines)
			}
			c.before(t, s)
			if mark, _ := parseMark([]byte(m.Read(GuestsDir + "/gus"))); !mark.take || m.Read("/etc/subuid") != lines {
				t.Fatalf("before the sweep marker = %q, subuid %q", m.Read(GuestsDir+"/gus"), m.Read("/etc/subuid"))
			}
			left := guestProcess(m, "podman", 200005)
			swept := s
			if c.locked {
				swept.sys = &subIDLocks{System: s.sys, fail: 9}
			}
			n, err := swept.sweepGuest(t.Context(), "gus")
			if n != 1 || errors.Is(err, errLocked) != c.locked || !c.locked && err != nil {
				t.Errorf("sweep = %d, %v (pid %d)", n, err, left)
			}
			if mark, _ := parseMark([]byte(m.Read(GuestsDir + "/gus"))); mark.take != c.locked || (m.Read("/etc/subuid") == lines) != c.locked {
				t.Errorf("after the sweep marker = %q, subuid %q", m.Read(GuestsDir+"/gus"), m.Read("/etc/subuid"))
			}
			if _, err := s.guest(t.Context(), gus); err != nil {
				t.Fatal(err)
			}
			for _, file := range subIDFiles {
				if got := m.Read(file); strings.Contains("\n"+got, "\ngus:") {
					t.Errorf("shared, the guest has %q in %s", got, file)
				}
			}
			if mark, _ := parseMark([]byte(m.Read(GuestsDir + "/gus"))); mark.take {
				t.Errorf("shared, marker = %q", m.Read(GuestsDir+"/gus"))
			}
		})
	}
	// finishEnd alone removes no lines, so it leaves them to be taken.
	s, m := newSteps(t)
	fakeKill(m, nil)
	m.Write(GuestsDir+"/gus", pending)
	if _, err := s.finishEnd(t.Context(), "gus", guestMark{uid: 10001, take: true}, 10001); err != nil || m.Read(GuestsDir+"/gus") != pending {
		t.Errorf("end = %v, marker %q", err, m.Read(GuestsDir+"/gus"))
	}
}

// TestGuestRemovedByHand: once the server's owner removed an account
// whose end failed, only what runs under its noted ranges is killed, not
// what runs under its old uid, and they are free once that is clean.
func TestGuestRemovedByHand(t *testing.T) {
	t.Parallel()
	end := gus
	end.Remove = true
	for name, run := range map[string]func(s steps) (int, error){
		"end":   func(s steps) (int, error) { return s.guest(t.Context(), end) },
		"sweep": func(s steps) (int, error) { return s.sweepGuest(t.Context(), "gus") },
	} {
		s, m := newSteps(t)
		fakeKill(m, nil)
		s.killWait = func(context.Context) error { return nil }
		const noted, reserved = "10001\nsub 200000 1000\n", "!tidepool,gus:200000:1000\n"
		m.Write(GuestsDir+"/gus", noted)
		m.Write("/etc/subuid", "")
		m.Write(passwdFile, m.Read(passwdFile)+"new:x:10001:10001::/home/new:/bin/sh\n")
		news, left := guestProcess(m, "bash", 10001), guestProcess(m, "podman", 200005)
		stays := guestProcessAs(m, 0, 200006, 0, 200006)
		if _, err := run(s); err == nil || m.Read(GuestsDir+"/gus") != noted || m.Read("/etc/subuid") != reserved {
			t.Errorf("%s with a process left = %v, marker %q, subuid %q", name, err, m.Read(GuestsDir+"/gus"), m.Read("/etc/subuid"))
		}
		if _, err := os.Stat(m.Path(fmt.Sprintf("/proc/%d", left))); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s left the process under a noted uid: %v", name, err)
		}
		m.Exit(stays)
		if _, err := run(s); err != nil || m.Read(GuestsDir+"/gus") != "10001\n" || m.Read("/etc/subuid") != "" {
			t.Errorf("%s = %v, marker %q, subuid %q", name, err, m.Read(GuestsDir+"/gus"), m.Read("/etc/subuid"))
		}
		if _, err := os.Stat(m.Path(fmt.Sprintf("/proc/%d", news))); err != nil {
			t.Errorf("%s killed the uid's new account's process: %v", name, err)
		}
		if ran := strings.Join(m.Ran(), "\n"); strings.Contains(ran, "--uid 10001") || strings.Contains(ran, "user@10001") {
			t.Errorf("%s ran %q", name, ran)
		}
	}
}

// TestGuestEndWithoutProc: processes that can't be listed aren't none.
func TestGuestEndWithoutProc(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	fakeKill(m, nil)
	m.RemoveAll(procDir)
	waits := 0
	s.killWait = func(context.Context) error { waits++; return nil }
	for _, mark := range []guestMark{{uid: 10001}, {uid: 10001, sub: []idRange{{200000, 10}}}} {
		waits = 0
		if _, err := s.finishEnd(t.Context(), "gus", mark, 10001); err == nil || !strings.Contains(err.Error(), "listing the processes") || waits != killPasses-1 {
			t.Errorf("end of %+v = %v after %d waits", mark, err, waits)
		}
	}
}

// TestSpareUIDUnderLock: the kill helper's spare uid is picked by the
// processes there are once the files' lock is free, not the ones there
// were when the kill began to wait for it.
func TestSpareUIDUnderLock(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	fakeKill(m, nil)
	s.guestFiles = lockHook(func() {
		if m.Read("/took") == "" {
			m.Write("/took", "x")
			guestProcess(m, "late", spareFirst)
		}
	})
	// Nor is it one that a guest's file alone names.
	m.Write(GuestsDir+"/hal", "10002\nsub 64901 2\n")
	if _, err := s.endProcesses(t.Context(), "gus", guestMark{uid: 10001}, 10001); err != nil {
		t.Error(err)
	}
	if count(m, guestKill) != 0 || count(m, strings.Replace(guestKill, "64900", "64903", 1)) == 0 {
		t.Errorf("ran %q", m.Ran())
	}
	// Nothing is killed when those files can't be listed.
	m.RemoveAll(GuestsDir)
	m.Write(GuestsDir, "not a folder")
	if _, err := s.spareUID(); err == nil {
		t.Error("picked a spare uid without the guests' files")
	}
}

// lockHook is a lock that calls itself once it is taken.
type lockHook func()

func (l lockHook) Lock() { l() }
func (lockHook) Unlock() {}

// lockedWrites is a system that checks, as a guest's files are written,
// that the server's lock on them is held, and useradd's on subIDFiles.
type lockedWrites struct {
	System
	t     *testing.T
	files *sync.Mutex
}

func (l lockedWrites) WriteFile(path string, data []byte, mode fs.FileMode) error {
	sub := slices.Contains(subIDFiles, path)
	if sub || strings.HasPrefix(path, GuestsDir) {
		if l.files.TryLock() {
			l.files.Unlock()
			l.t.Errorf("%s was written without the server's lock", path)
		}
	}
	if sub {
		for _, file := range subIDFiles {
			if _, err := l.Stat(file + ".lock"); err != nil {
				l.t.Errorf("%s was written without the lock on %s: %v", path, file, err)
			}
		}
	}
	return l.System.WriteFile(path, data, mode)
}

// TestGuestEndsApart: while an account's end is between two rounds,
// another account is made and ended, and nothing makes or sweeps the same
// one: sharing with it again takes effect once the end is over.
func TestGuestEndsApart(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s, m := newSteps(t)
		a := &Agent{log: slog.New(slog.DiscardHandler), boot: &booter{}}
		s.sys = lockedWrites{System: s.sys, t: t, files: &a.guests.files}
		resume := make(chan struct{})
		s.killWait = func(context.Context) error { <-resume; return nil }
		a.boot.steps = s
		// One helper runs at a time, with the files' lock, and none for
		// an account that is shared.
		fakeKill(m, func(uid int) {
			if a.guests.files.TryLock() {
				a.guests.files.Unlock()
				t.Errorf("uid %d was killed without the files' lock", uid)
			}
			if uid == gus.UID && m.Read(PrincipalsDir+"/gus") != "" {
				t.Error("the account was shared again in the middle of its end")
			}
		})
		if _, err := a.guest(t.Context(), gus); err != nil {
			t.Fatal(err)
		}
		m.Write("/etc/subuid", "gus:200000:10\n")
		daemon := guestProcessAs(m, 0, 200003, 0, 200003)
		// start runs f until everything waits, and returns whether it is
		// done, and what waits for it.
		start := func(f func()) (func() bool, func()) {
			done := make(chan struct{})
			go func() { defer close(done); f() }()
			synctest.Wait()
			return func() bool {
				select {
				case <-done:
					return true
				default:
					return false
				}
			}, func() { <-done }
		}
		end := gus
		end.Remove = true
		var endErr, againErr error
		ended, waitEnd := start(func() { _, endErr = a.guest(t.Context(), end) })
		if ended() {
			t.Fatalf("the end is over with a process left: %v", endErr)
		}
		ran := len(m.Ran())
		swept, waitSweep := start(func() { a.sweepGuests(t.Context()) })
		again, waitAgain := start(func() { _, againErr = a.guest(t.Context(), gus) })
		if swept() || again() || len(m.Ran()) != ran {
			t.Errorf("in the middle of the end: swept %v, shared again %v, ran %q", swept(), again(), m.Ran()[ran:])
		}
		// A request that is over by then takes nothing.
		over, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := a.guest(over, gus); !errors.Is(err, context.Canceled) {
			t.Errorf("a request that ended = %v", err)
		}
		hal := tunnel.GuestRequest{Login: "hal", UID: 10002, GID: 10002, Principal: "tidepool:vm1:hal"}
		if _, err := a.guest(t.Context(), hal); err != nil || m.Read(PrincipalsDir+"/hal") == "" {
			t.Errorf("making another account meanwhile = %v", err)
		}
		hal.Remove = true
		if _, err := a.guest(t.Context(), hal); err != nil || m.Read(PrincipalsDir+"/hal") != "" {
			t.Errorf("ending another account meanwhile = %v", err)
		}
		if got := m.Read("/etc/subuid"); got != "!tidepool,gus:200000:10\n" || m.Read(PrincipalsDir+"/gus") != "" {
			t.Errorf("in the middle of the end subuid = %q, principal %q", got, m.Read(PrincipalsDir+"/gus"))
		}
		m.Exit(daemon)
		close(resume)
		waitEnd()
		waitSweep()
		waitAgain()
		if endErr != nil || againErr != nil || m.Read(PrincipalsDir+"/gus") != "tidepool:vm1:gus\n" {
			t.Errorf("end = %v, sharing again = %v, principal %q", endErr, againErr, m.Read(PrincipalsDir+"/gus"))
		}
		if got := m.Read("/etc/subuid"); got != "" || m.Read(GuestsDir+"/gus") != "10001\n" {
			t.Errorf("after the end subuid = %q, marker %q", got, m.Read(GuestsDir+"/gus"))
		}
	})
}

// TestSweepEnds: a sweep whose tunnel closed ends no further account.
func TestSweepEnds(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	a := &Agent{log: slog.New(slog.DiscardHandler), boot: &booter{}}
	a.boot.steps = s
	passwd := m.Read(passwdFile)
	for i, login := range []string{"abe", "bea"} {
		passwd += fmt.Sprintf("%s:x:%d:%d::/home/%s:/usr/sbin/nologin\n", login, 10003+i, 10003+i, login)
		m.Write(GuestsDir+"/"+login, fmt.Sprintf("%d\n", 10003+i))
	}
	m.Write(passwdFile, passwd)
	ctx, cancel := context.WithCancel(t.Context())
	fakeKill(m, func(int) { cancel() })
	a.sweepGuests(ctx)
	ran := strings.Join(m.Ran(), "\n")
	if !strings.Contains(ran, "--uid 10003") || strings.Contains(ran, "--uid 10004") {
		t.Errorf("ran %q", ran)
	}
	n := len(m.Ran())
	for range 20 {
		a.sweepGuests(ctx)
		if _, err := a.guest(ctx, gus); !errors.Is(err, context.Canceled) {
			t.Errorf("a request that was over = %v", err)
		}
	}
	if len(m.Ran()) != n {
		t.Errorf("a sweep that was over ran %q", m.Ran()[n:])
	}
}

// TestKillIf kills a process of the system's own only when it is told
// to.
func TestKillIf(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	asked := 0
	for _, ok := range []bool{false, true} {
		if err := (HostSystem{}).KillIf(cmd.Process.Pid, func() bool { asked++; return ok }); err != nil {
			t.Fatal(err)
		}
		if !ok && cmd.Process.Signal(syscall.Signal(0)) != nil {
			t.Error("killed a process it wasn't told to")
		}
	}
	if err := cmd.Wait(); err == nil || asked != 2 {
		t.Errorf("the process ended with %v, asked %d times", err, asked)
	}
}
