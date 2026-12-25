package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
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
// is its uid, as the agent sees them, and then call after, when it isn't
// nil.
func fakeKill(m *agenttest.Machine, after func(uid int)) {
	m.Handle("tidepool", func(_ context.Context, _ io.Writer, args []string) error {
		uid, _ := strconv.Atoi(args[2])
		ps, _, _ := processesOf(HostSystem{Root: m.Root}, guestMark{uid: uid})
		for _, p := range ps {
			if p.uids[0] == uid || p.uids[2] == uid {
				m.Exit(p.pid)
			}
		}
		if after != nil {
			after(uid)
		}
		return nil
	})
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
	if n, err := s.guest(t.Context(), end); err != nil || n != 0 {
		t.Errorf("end with no /proc = %d, %v", n, err)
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
	fakeKill(m, nil)
	end := gus
	end.Remove = true
	if n, err := s.guest(t.Context(), end); err != nil || n != 3 {
		t.Fatalf("end = %d, %v (pids %d, %d, %d)", n, err, own, sub, numbered)
	}
	if got := m.Read(GuestsDir + "/gus"); got != "10001\nsub 200000 1000\nsub 300000 10\n" {
		t.Errorf("marker = %q", got)
	}
	if uid, gid := m.Read("/etc/subuid"), m.Read("/etc/subgid"); uid != "ada:100000:65536\nada:64902:1\n" || gid != "" {
		t.Errorf("subuid = %q, subgid = %q", uid, gid)
	}
	for _, uid := range []string{"10001", "200005", "300001"} {
		if n := count(m, "tidepool guest-kill --uid "+uid+" --gid 10001 --as 64903"); n == 0 {
			t.Errorf("uid %s wasn't killed: %q", uid, m.Ran())
		}
	}
	for _, pid := range []int{adas, beyond, holder} {
		if _, err := os.Stat(m.Path(fmt.Sprintf("/proc/%d", pid))); err != nil {
			t.Errorf("process %d: %v", pid, err)
		}
	}
	if strings.Contains(strings.Join(m.Ran(), "\n"), "--uid 100001") || strings.Contains(strings.Join(m.Ran(), "\n"), "--uid 201000") {
		t.Errorf("another account's subordinate uid was killed: %q", m.Ran())
	}
	// A process that takes one of them later is killed by the next end.
	late := guestProcess(m, "late", 200999)
	if n, err := s.guest(t.Context(), end); err != nil || n != 1 {
		t.Errorf("end again = %d, %v (pid %d)", n, err, late)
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
	// Shared again, its file keeps the ranges, and a range it is given
	// and loses again is noted once.
	const kept = "10001\nsub 200000 1000\nsub 300000 10\n"
	if _, err := s.guest(t.Context(), gus); err != nil || m.Read(GuestsDir+"/gus") != kept {
		t.Errorf("sharing again = %v, marker %q", err, m.Read(GuestsDir+"/gus"))
	}
	m.Write("/etc/subuid", "gus:200000:1000\n")
	old := guestProcess(m, "podman", 300002)
	if n, err := s.guest(t.Context(), end); err != nil || n != 1 || m.Read(GuestsDir+"/gus") != kept {
		t.Errorf("ending again = %d, %v (pid %d), marker %q", n, err, old, m.Read(GuestsDir+"/gus"))
	}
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
	if ok, err := guestUID(filepath.Join(dir, "none"), 10001); ok || err != nil {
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
		if ok, err := guestUID(dir, uid); ok != want || err != nil {
			t.Errorf("guestUID(%d) = %v, %v", uid, ok, err)
		}
	}
	if _, err := guestUID(filepath.Join(dir, "gus"), 10001); err == nil {
		t.Error("a file was read as the folder")
	}
}

// TestKillAccount: the process takes the account's uid as its effective
// uid and a spare one as its real and saved uid, with no other group,
// before it signals every process it may, and signals nothing when it
// couldn't, or for a uid that isn't a guest's.
func TestKillAccount(t *testing.T) {
	t.Parallel()
	var did []string
	ruid, euid := 0, 0
	fail := ""
	step := func(name string) error {
		did = append(did, name)
		if name == fail {
			return syscall.EPERM
		}
		return nil
	}
	guest := true
	var guestErr error
	k := accountKiller{
		guest:     func(int) (bool, error) { return guest, guestErr },
		setgroups: func(g []int) error { return step(fmt.Sprintf("setgroups %v", g)) },
		setresgid: func(r, e, s int) error { return step(fmt.Sprintf("setresgid %d %d %d", r, e, s)) },
		setresuid: func(r, e, s int) error {
			err := step(fmt.Sprintf("setresuid %d %d %d", r, e, s))
			if err == nil {
				ruid, euid = r, e
			}
			return err
		},
		getuid:  func() int { return ruid },
		geteuid: func() int { return euid },
		kill: func(pid int, sig syscall.Signal) error {
			if err := step(fmt.Sprintf("kill %d %d", pid, sig)); err != nil {
				return err
			}
			// No process is left to signal once they are killed.
			if sig == syscall.SIGKILL {
				return syscall.ESRCH
			}
			return nil
		},
	}
	if err := k.run(10001, 10002, 64900); err != nil {
		t.Fatal(err)
	}
	want := []string{"setgroups []", "setresgid 10002 10002 10002", "setresuid 64900 10001 64900",
		fmt.Sprintf("kill -1 %d", syscall.SIGSTOP), fmt.Sprintf("kill -1 %d", syscall.SIGKILL)}
	if !slices.Equal(did, want) {
		t.Errorf("did %q", did)
	}
	for _, f := range want {
		did, ruid, euid, fail = nil, 0, 0, f
		if err := k.run(10001, 10002, 64900); !errors.Is(err, syscall.EPERM) {
			t.Errorf("with %q failing = %v", f, err)
		}
		if f != want[4] && slices.Contains(did, want[4]) {
			t.Errorf("with %q failing it killed: %q", f, did)
		}
	}
	// A process that didn't take the uids kills nothing.
	did, fail = nil, ""
	k.setresuid = func(int, int, int) error { return nil }
	ruid, euid = 0, 0
	if err := k.run(10001, 10002, 64900); err == nil || len(did) != 2 {
		t.Errorf("without the uid = %v, did %q", err, did)
	}
	// Nor does one asked for a uid that isn't a guest's, or that can't
	// tell.
	did, guest = nil, false
	if err := k.run(10001, 10002, 64900); err == nil || len(did) != 0 || !strings.Contains(err.Error(), "isn't a guest account's") {
		t.Errorf("for a uid that isn't a guest's = %v, did %q", err, did)
	}
	guestErr = errors.New("unreadable")
	if err := k.run(10001, 10002, 64900); err == nil || len(did) != 0 {
		t.Errorf("with the guests unreadable = %v, did %q", err, did)
	}
	// Root's ids, none, and a spare uid that is the account's are
	// refused before anything is done, and so is a uid no file in the
	// system's folder names.
	for _, ids := range [][3]int{{0, 10001, 64900}, {10001, 0, 64900}, {-1, 5, 64900}, {10001, 10001, 0}, {10001, 10001, 10001}, {2147480001, 5, 64900}} {
		if err := KillAccount(ids[0], ids[1], ids[2]); err == nil {
			t.Errorf("KillAccount(%v) worked", ids)
		}
	}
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
	if n, err := tn.Guest(t.Context(), gus); err != nil || n != 0 {
		t.Fatalf("guest = %d, %v", n, err)
	}
	if got := m.Read(PrincipalsDir + "/gus"); got != "tidepool:vm1:gus\n" {
		t.Errorf("principals = %q", got)
	}
	pid := guestProcess(m, "bash", 10001)
	end := gus
	end.Remove = true
	if n, err := tn.Guest(t.Context(), end); err != nil || n != 1 {
		t.Errorf("end = %d, %v (pid %d)", n, err, pid)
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
	odd := guestProcess(m, "odd", 10003)
	late, owner := guestProcess(m, "late", 10001), guestProcess(m, "bash", 10000)
	a.sweepGuests(t.Context())
	if _, err := os.Stat(m.Path(fmt.Sprintf("/proc/%d", late))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the sweep left the ended account's process: %v", err)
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
