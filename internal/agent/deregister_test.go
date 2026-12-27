package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

const noMounts = "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n"

// ownedSystem is a machine whose homes and mailboxes belong to the uid 10001,
// or to whom chown gave them.
type ownedSystem struct {
	HostSystem
	mu     sync.Mutex
	owners map[string]uint32
}

// ownedFile is a file with another owner than it has.
type ownedFile struct {
	fs.FileInfo
	uid uint32
}

func (f ownedFile) Sys() any {
	st := *f.FileInfo.Sys().(*syscall.Stat_t)
	st.Uid = f.uid
	return &st
}

func (o *ownedSystem) Lstat(p string) (fs.FileInfo, error) {
	fi, err := o.HostSystem.Lstat(p)
	if err != nil {
		return nil, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	uid, ok := o.owners[p]
	if !ok {
		uid = 10001
	}
	return ownedFile{fi, uid}, nil
}

// whose is Lstat's owner of a folder that RemoveTree opened.
func (o *ownedSystem) whose(f *os.File) (int, error) {
	p, _ := strings.CutPrefix(filepath.Clean(f.Name()), o.Root)
	fi, err := o.Lstat(p)
	if err != nil {
		return 0, err
	}
	return ownerOf(fi), nil
}

func (o *ownedSystem) give(p string, uid uint32) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.owners[p] = uid
}

// leavable is a machine with what removing accounts needs.
func leavable(t *testing.T) (*agenttest.Machine, *ownedSystem) {
	t.Helper()
	m := agenttest.New(t)
	fakeKill(m, nil)
	for _, c := range []string{"userdel", "chown"} {
		m.Exec("/usr/sbin/" + c)
	}
	m.Write(mountInfo, noMounts)
	sys := &ownedSystem{HostSystem: HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}, owners: map[string]uint32{}}
	sys.heldAs = sys.whose
	m.Handle("chown", func(_ context.Context, _ io.Writer, args []string) error {
		if args[1] == "0:0" {
			sys.give(args[2], 0)
		}
		return nil
	})
	return m, sys
}

// closedAs is the account's file with the id of the folder at path for ID.
func closedAs(t *testing.T, m *agenttest.Machine, file, path string) string {
	t.Helper()
	fi, err := os.Stat(m.Path(path))
	if err != nil {
		t.Fatal(err)
	}
	id := idOf(fi)
	return strings.Replace(file, "ID", fmt.Sprintf("%d %d", id.dev, id.ino), 1)
}

func isThere(m *agenttest.Machine, path string) bool {
	_, err := os.Lstat(m.Path(path))
	return !errors.Is(err, fs.ErrNotExist)
}

func (e *env) freshToken(t *testing.T) string {
	t.Helper()
	v, _, err := e.svc.CreateToken(audit.WithActor(t.Context(), audit.System), enroll.NewToken{Kind: pki.KindHost, ProfileID: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// settled runs an agent of the host web1 in dir until sshd trusts the SSH CA.
func (e *env) settled(t *testing.T, dir string, sys System, m *agenttest.Machine) Identity {
	t.Helper()
	e.setHostPlan(testCAKey)
	stop := run(t, e.newHostAgent(t, dir, "web1", sys))
	defer stop()
	eventually(t, "the CA's setting", func() bool {
		return strings.Contains(e.agentLg.String(), "sshd trusts the SSH CA") && m.Read(SSHDDropIn) != ""
	})
	id, err := loadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestDeregisteredHost: the agent undoes what it set up, says so, stays, and
// enrolls the machine again with a new token.
func TestDeregisteredHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.setHostPlan(testCAKey)
	m, sys := leavable(t)
	dir := t.TempDir()
	host := pki.Identity{Kind: pki.KindHost, ID: "web1"}
	open := func() bool { _, ok := e.hub.Get(host); return ok }
	run(t, e.newHostAgent(t, dir, "web1", sys))
	eventually(t, "the tunnel", open)
	eventually(t, "the drop-in", func() bool { return m.Read(SSHDDropIn) != "" })
	if r, err := tunnel.GuestAgent(t.Context(), e.hub, host, ivyWith(true, false)); err != nil || !r.Made {
		t.Fatalf("made = %+v, %v", r, err)
	}
	m.Write("/home/ivy/notes", "x")
	pid := guestProcess(m, "sleep", 10001)
	conf := m.Read(SSHDConfig)
	// A session that the agent couldn't send.
	eventually(t, "the spool", func() bool {
		return os.WriteFile(filepath.Join(dir, spoolDirName, "old.json"), []byte("{"), 0o600) == nil
	})

	said := e.deregister(t, "web1", false)
	e.advanceUntil(t, "the report", time.Second, func() bool { return said() != nil })
	eventually(t, "the identity's end", func() bool { _, err := loadIdentity(dir); return errors.Is(err, errNoIdentity) })
	did := said()
	if !slices.Contains(did.Removed, "removed the account ivy (uid 10001)") || !slices.Contains(did.Removed, "kept /home/ivy, for root only") ||
		len(did.Left) != 1 || !strings.HasPrefix(did.Left[0], "the recordings of direct sessions: the control server didn't get 1 of them") {
		t.Errorf("said %+v", did)
	}
	if strings.Contains(m.Read("/etc/passwd"), "ivy") || strings.Contains(m.Read("/etc/group"), "ivy") || strings.Contains(m.Read(SudoersFile), "ivy") || running(m, pid) {
		t.Errorf("the account is still there: %q", m.Read("/etc/passwd"))
	}
	for _, p := range []string{SSHDDropIn, SSHCAFile, GuestsDir, PrincipalsDir} {
		if isThere(m, p) {
			t.Errorf("%s is still there", p)
		}
	}
	if m.Read(SSHDConfig) != conf || m.Read("/home/ivy/notes") != "x" || !slices.Contains(m.Ran(), "chown -h 0:0 /home/ivy") {
		t.Errorf("ran %q", m.Ran())
	}
	if fi, err := os.Stat(m.Path("/home/ivy")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the home = %v, %v", fi, err)
	}

	// The machine is another host's with a new token.
	eventually(t, "the wait", func() bool { return strings.Contains(e.agentLg.String(), "there is nothing left to do") })
	e.mu.Lock()
	e.gone = nil
	e.mu.Unlock()
	e.setToken(e.freshToken(t))
	// Not minute by minute until it did, which would outlast the token.
	if err := e.clock.BlockUntilDue(t.Context(), idleEvery); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(idleEvery)
	e.advanceUntil(t, "enrolling again", time.Second, open)
	if isThere(m, dir) {
		t.Error("the state directory is on the machine")
	}
	if _, err := os.Stat(filepath.Join(dir, departureName)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the note stayed: %v", err)
	}
}

// TestDeregisteredWhileAway: an agent whose certificate expired, or that
// another token restarted, learns it too, and nothing is undone or forgotten
// until the control server says so.
func TestDeregisteredWhileAway(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		expired bool
		token   bool
	}{"expired": {expired: true}, "refused": {}, "with a new token": {token: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, server.AgentLimits{})
			m, sys := leavable(t)
			dir := t.TempDir()
			e.settled(t, dir, sys, m)
			said := e.deregister(t, "web1", true)
			e.mu.Lock()
			answer := e.gone
			e.gone = func(string, *enroll.Cleanup) (bool, bool, error) { return false, false, errors.New("no") }
			e.mu.Unlock()
			if tc.expired {
				e.clock.Advance(2 * pki.AgentCertLifetime)
			}
			a := e.sameToken(t, dir, sys)
			if tc.token {
				e.setToken(e.freshToken(t))
				a.enroll.Name = "web2"
			}
			run(t, a)
			eventually(t, "a failed question", func() bool {
				return strings.Contains(e.agentLg.String(), "asking whether the host is deregistered")
			})
			if _, err := loadIdentity(dir); err != nil || m.Read(SSHDDropIn) == "" {
				t.Fatalf("undone without an answer: %v", err)
			}
			e.mu.Lock()
			e.gone = answer
			e.mu.Unlock()
			e.advanceUntil(t, "the report", time.Second, func() bool { return said() != nil })
			if m.Read(SSHDDropIn) != "" {
				t.Error("the settings stayed")
			}
			if tc.token {
				e.advanceUntil(t, "the new host", time.Second, func() bool { _, ok := e.hub.Get(pki.Identity{Kind: pki.KindHost, ID: "web2"}); return ok })
			}
		})
	}
}

// TestLiveHostUndoesNothing: a refused certificate alone, or an answer about
// another host, isn't a deregistration.
func TestLiveHostUndoesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m, sys := leavable(t)
	dir := t.TempDir()
	id := e.settled(t, dir, sys, m)
	if _, err := e.svc.RevokeAgent(audit.WithActor(t.Context(), audit.System), pki.Identity{Kind: pki.KindHost, ID: "web1"}, "x"); err != nil {
		t.Fatal(err)
	}
	a := e.sameToken(t, dir, sys)
	if err := a.departed(t.Context(), id); err != nil {
		t.Errorf("departed = %v", err)
	}
	run(t, a)
	eventually(t, "the refusal", func() bool { return strings.Contains(e.agentLg.String(), "refused the certificate; joining again") })
	if m.Read(SSHDDropIn) == "" || strings.Contains(e.agentLg.String(), "the host is deregistered") {
		t.Error("a live host was cleaned up")
	}
	for err, want := range map[error]bool{
		&APIError{Status: 401}: true, &APIError{Status: 404}: true, &APIError{Status: 409, Code: "clock_skew"}: false,
		&APIError{Status: 429}: false, &APIError{Status: 500}: false, errors.New("x"): false,
	} {
		if definite(err) != want {
			t.Errorf("definite(%v) = %v", err, !want)
		}
	}
}

// TestLeaveStartsOver: an agent stopped halfway cleans up at its next start,
// and a host that couldn't be opened is tried again.
func TestLeaveStartsOver(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m, sys := leavable(t)
	dir := t.TempDir()
	m.RemoveAll("/proc/self")
	m.SSHD(sshdPort)
	e.settled(t, dir, sys, m)
	said := e.deregister(t, "web1", false)
	a := e.sameToken(t, dir, sys)
	// What closed a host, with an sshd that refuses its settings.
	s := a.leavingSteps()
	m.Write(SSHDDropIn, hostDirective+onlyDirectives)
	if err := a.saveDeparture(departure{ID: "web1", Token: tokenSum(token(t, e))}); err != nil {
		t.Fatal(err)
	}
	m.Fail("sshd", errors.New("exit status 255"), "bad")
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	a.leave(ended)
	if d, ok := a.departure(); !ok || d.Did != nil {
		t.Fatalf("cut short = %+v, %v", d, ok)
	}
	// It opens the host also while the control server fails.
	e.mu.Lock()
	answer := e.gone
	e.gone = func(string, *enroll.Cleanup) (bool, bool, error) { return false, false, errors.New("no") }
	e.mu.Unlock()
	run(t, a)
	e.advanceUntil(t, "another try", time.Second, func() bool { return strings.Contains(e.agentLg.String(), "may still be closed; trying again") })
	m.Fail("sshd", nil, "")
	e.advanceUntil(t, "opening it", time.Second, func() bool { return strings.Contains(e.agentLg.String(), "own ways in are open again") })
	e.mu.Lock()
	e.gone = answer
	e.mu.Unlock()
	e.advanceUntil(t, "the report", time.Second, func() bool { return said() != nil })
	if did := said(); len(did.Left) == 0 || !strings.Contains(did.Left[0], "the host's own ways in") {
		t.Errorf("said %+v", did)
	}
	if closed, err := s.closed(); closed || err != nil || isThere(m, SSHDDropIn) {
		t.Errorf("closed = %v, %v", closed, err)
	}
}

// TestReopenSlowly: a host that its own settings keep closed is looked at
// each hour.
func TestReopenSlowly(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m, sys := leavable(t)
	m.RemoveAll("/proc/self")
	m.SSHD(sshdPort)
	dir := t.TempDir()
	e.settled(t, dir, sys, m)
	a := e.sameToken(t, dir, sys)
	m.Write(SSHDConfig, m.Read(SSHDConfig)+onlyDirectives)
	if err := a.leavingSteps().setWay(wayOpening); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	d := departure{ID: "web1", Shut: true}
	a.reopen(t.Context(), log, &d)
	if !d.Shut || !a.openNext.Equal(a.clock.Now().Add(openSlowly)) {
		t.Fatalf("closed by its own settings: %+v, next at %v", d, a.openNext)
	}
	m.Write(SSHDConfig, "Include /etc/ssh/sshd_config.d/*.conf\n")
	if a.reopen(t.Context(), log, &d); !d.Shut {
		t.Error("tried again at once")
	}
	e.clock.Advance(openSlowly)
	if a.reopen(t.Context(), log, &d); d.Shut {
		t.Error("not tried again after an hour")
	}
	// Another deregistration doesn't wait for this one's hour.
	a.openNext = a.clock.Now().Add(openSlowly)
	if err := a.saveDeparture(d); err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if a.leave(ended); !a.openNext.IsZero() {
		t.Errorf("the next try is at %v", a.openNext)
	}
}

func TestDropAccount(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		set  func(m *agenttest.Machine)
		left string
	}{
		"as made":         {func(*agenttest.Machine) {}, ""},
		"gone already":    {func(m *agenttest.Machine) { m.Write(passwdFile, "root:x:0:0:root:/root:/bin/bash\n") }, ""},
		"somebody else's": {func(m *agenttest.Machine) { m.Write(passwdFile, "ivy:x:1500:1500::/home/ivy:/bin/sh\n") }, "somebody else's"},
		"made again": {func(m *agenttest.Machine) {
			m.Write(GuestsDir+"/ivy", m.Read(GuestsDir+"/ivy")+"dropped\n")
		}, "made after the clean-up"},
		"with deluser":   {func(m *agenttest.Machine) { m.RemoveAll("/usr/sbin/userdel"); m.Exec("/usr/sbin/deluser") }, ""},
		"without either": {func(m *agenttest.Machine) { m.RemoveAll("/usr/sbin/userdel") }, "neither userdel nor deluser"},
		"userdel fails":  {func(m *agenttest.Machine) { m.Fail("userdel", errors.New("exit status 8"), "in use") }, "userdel failed"},
		"no file": {func(m *agenttest.Machine) {
			m.RemoveAll(GuestsDir + "/ivy")
			if err := os.Mkdir(m.Path(GuestsDir+"/ivy"), 0o700); err != nil {
				t.Error(err)
			}
		}, "is a directory"},
		"its sudo stays": {func(m *agenttest.Machine) {
			m.RemoveAll(SudoersFile)
			if err := os.Mkdir(m.Path(SudoersFile), 0o700); err != nil {
				t.Error(err)
			}
			m.RemoveAll(passwdFile)
		}, "taking its sudo away"},
	} {
		s, m := newHostSteps(t)
		m.Exec("/usr/sbin/userdel")
		m.Write("/etc/cron.deny", "eve\n")
		if _, err := s.hostGuest(t.Context(), ivyWith(true, false)); err != nil {
			t.Fatal(err)
		}
		tc.set(m)
		s.departed = "web1"
		_, err := s.dropAccount(t.Context(), "ivy")
		if tc.left != "" {
			if err == nil || !strings.Contains(err.Error(), tc.left) || strings.Contains(m.Read(SudoersFile), "ivy") {
				t.Errorf("%s = %v, %q", name, err, m.Read(SudoersFile))
			}
			// It would outlive this clean-up.
			if fi, err := os.Stat(m.Path(GuestsDir + "/ivy")); err == nil && fi.Mode().IsRegular() && strings.Contains(m.Read(GuestsDir+"/ivy"), "found") {
				t.Errorf("%s: noted %q", name, m.Read(GuestsDir+"/ivy"))
			}
			continue
		}
		// Only one that was there is known not to be a directory's.
		if mark, _, err := s.readMark(GuestsDir + "/ivy"); err != nil || (mark.found == "web1") != (name != "gone already") || mark.dropped != (mark.found != "") {
			t.Errorf("%s: noted %+v, %v", name, mark, err)
		}
		if err != nil || strings.Contains(m.Read(passwdFile), "ivy") || m.Read("/etc/cron.deny") != "eve\n" || strings.Contains(m.Read(SudoersFile), "ivy") {
			t.Errorf("%s = %v, %q, %q", name, err, m.Read(passwdFile), m.Read("/etc/cron.deny"))
		}
	}
}

func TestDropGroup(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		set       func(m *agenttest.Machine)
		did, left string
	}{
		"left by userdel": {did: "removed the group ivy"},
		"with delgroup":   {set: func(m *agenttest.Machine) { m.RemoveAll("/usr/sbin/groupdel"); m.Exec("/usr/sbin/delgroup") }, did: "removed the group ivy"},
		"gone":            {set: func(m *agenttest.Machine) { m.Write(groupFile, "root:x:0:\n") }},
		"another's":       {set: func(m *agenttest.Machine) { m.Write(groupFile, "ivy:x:1500:\n") }},
		"in use":          {set: func(m *agenttest.Machine) { m.Write(passwdFile, "bob:x:1500:10001::/home/bob:/bin/sh\n") }, left: "the group of the account bob"},
		"fails":           {set: func(m *agenttest.Machine) { m.Fail("groupdel", errors.New("exit status 8"), "") }, left: "groupdel failed"},
		"no tool":         {set: func(m *agenttest.Machine) { m.RemoveAll("/usr/sbin/groupdel") }, left: "delgroup"},
		"no groups":       {set: func(m *agenttest.Machine) { m.RemoveAll(groupFile) }, left: groupFile},
		"no accounts":     {set: func(m *agenttest.Machine) { m.RemoveAll(passwdFile) }, left: passwdFile[1:]},
	} {
		m, sys := leavable(t)
		m.Write(GuestsDir+"/ivy", "10001\nmade\n")
		m.Write(groupFile, "root:x:0:\nivy:x:10001:\n")
		if tc.set != nil {
			tc.set(m)
		}
		did, err := (steps{sys: sys}).dropGroup(t.Context(), "ivy")
		if did != tc.did || (err == nil) != (tc.left == "") || err != nil && !strings.Contains(err.Error(), tc.left) {
			t.Errorf("%s = %q, %v", name, did, err)
		}
		if tc.did != "" && strings.Contains(m.Read(groupFile), "ivy") {
			t.Errorf("%s: the group is there", name)
		}
	}
}

func TestDropMail(t *testing.T) {
	t.Parallel()
	const box = "/var/spool/mail/ivy"
	for name, tc := range map[string]struct {
		set       func(m *agenttest.Machine, sys *ownedSystem)
		mail      string
		remove    bool
		did, left string
	}{
		"empty":      {did: "removed " + box},
		"with mail":  {mail: "x", did: "gave " + box + " to root"},
		"with homes": {mail: "x", remove: true, did: "removed " + box},
		"somebody's": {mail: "x", set: func(_ *agenttest.Machine, sys *ownedSystem) { sys.give(box, 1500) }},
		"renamed": {mail: "x", set: func(m *agenttest.Machine, _ *ownedSystem) {
			m.Write(passwdFile, "ivana:x:10001:10001::/home/ivy:/bin/sh\n")
		}, left: "the account ivana has the uid 10001, so " + box + " was left"},
		"a directory user's": {remove: true, set: func(m *agenttest.Machine, _ *ownedSystem) {
			directory("passwd", "ivy", "ivy:*:10001:10001::/home/ivy:/bin/sh\n", nil)(m)
		}, left: "has the account ivy (looked up as ivy), so " + box + " was left"},
		"directory fails": {set: func(m *agenttest.Machine, _ *ownedSystem) {
			directory("passwd", "10001", "", agenttest.ExitStatus(3))(m)
		}, left: "directories failed: getent failed"},
		"not found": {remove: true, set: func(m *agenttest.Machine, _ *ownedSystem) {
			m.Write(GuestsDir+"/ivy", "10001\nmade\n")
		}, left: "gone from /etc/passwd before the clean-up, and " + box},
		"not found, without mail": {set: func(m *agenttest.Machine, _ *ownedSystem) {
			m.Write(GuestsDir+"/ivy", "10001\nmade\n")
			m.RemoveAll(box)
		}},
		"a folder":    {set: func(m *agenttest.Machine, _ *ownedSystem) { m.RemoveAll(box); m.Write(box+"/new/1", "x") }, left: box + " isn't a file"},
		"no file":     {mail: "x", set: func(m *agenttest.Machine, _ *ownedSystem) { m.RemoveAll(GuestsDir + "/ivy") }},
		"chown fails": {mail: "x", set: func(m *agenttest.Machine, _ *ownedSystem) { m.Fail("chown", errors.New("exit status 1"), "") }, left: "giving " + box + " to root"},
		"can't remove": {set: func(m *agenttest.Machine, _ *ownedSystem) {
			m.RemoveAll("/var/spool/mail")
			m.Write("/var/spool/mail", "")
		}, left: "not a directory"},
	} {
		m, sys := leavable(t)
		m.Write(GuestsDir+"/ivy", "10001\nmade\nfound web1\n")
		m.Write(box, tc.mail)
		if err := os.Symlink("spool/mail", m.Path("/var/mail")); err != nil {
			t.Fatal(err)
		}
		// As a link to the same mailbox, which has the owner it was given.
		if tc.set != nil {
			tc.set(m, sys)
		}
		sys.give("/var/mail/ivy", 0)
		did, err := (steps{sys: sys, departed: "web1"}).dropMail(t.Context(), "ivy", tc.remove)
		if did != tc.did || (err == nil) != (tc.left == "") || err != nil && !strings.Contains(err.Error(), tc.left) {
			t.Errorf("%s = %q, %v", name, did, err)
		}
		if tc.left != "" && isThere(m, box) && tc.mail != "" && m.Read(box) != tc.mail {
			t.Errorf("%s: the mail is gone", name)
		}
		if strings.HasPrefix(tc.did, "gave") {
			if fi, err := os.Stat(m.Path(box)); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("%s: the mailbox = %v, %v", name, fi, err)
			}
		}
	}
}

// TestCleanUpGoesOn: a clean-up that was cut short while it removed a home
// keeps what it said, and an account that was never made is none.
func TestCleanUpGoesOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m, sys := leavable(t)
	dir := t.TempDir()
	m.RemoveAll("/proc/self")
	m.SSHD(sshdPort)
	e.settled(t, dir, sys, m)
	m.Write(mountInfo, noMounts)
	m.Write(SSHDConfig, m.Read(SSHDConfig)+"Match User ada\nTrustedUserCAKeys /etc/ssh/own\n")
	m.Write("/etc/ssh/own", testCAKey+"\n")
	m.Write(passwdFile, m.Read(passwdFile)+"ivy:x:10001:10001::/home/ivy:/bin/sh\n")
	m.Write(GuestsDir+"/ivy", "10001\nmade\nchecked\n")
	m.Write("/home/ivy/a", "")
	// Making this one stopped before the account was there.
	m.Write(GuestsDir+"/alice", "10002\n")
	m.Write("/home/alice/a", "")
	if err := e.sameToken(t, dir, sys).saveDeparture(departure{ID: "web1", RemoveHomes: true}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	sys.mountOf = func(*os.File) (uint64, error) { cancel(); return 0, ctx.Err() }
	a := e.sameToken(t, dir, sys)
	a.leave(ctx)
	d, ok := a.departure()
	const removed, trust = "removed the account ivy (uid 10001)", "the trust in the SSH CA: sshd goes on trusting"
	if !ok || d.Did != nil || !slices.Contains(d.SoFar.Removed, removed) || len(d.SoFar.Left) != 1 || !strings.HasPrefix(d.SoFar.Left[0], trust) || isThere(m, SSHCAFile) {
		t.Fatalf("cut short = %+v, %v", d, ok)
	}
	sys.mountOf = nil
	a = e.sameToken(t, dir, sys)
	did, shut := a.cleanUp(t.Context(), "web1", true, d.SoFar, func(enroll.Cleanup) {})
	if shut || len(did.Left) != 1 || did.Left[0] != d.SoFar.Left[0] || !slices.Contains(did.Removed, removed) || !slices.Contains(did.Removed, "removed /home/ivy") || !isThere(m, "/home/alice/a") {
		t.Errorf("did = %+v, %v", did, shut)
	}
	// What is mended by then isn't left any more.
	did, _ = a.cleanUp(t.Context(), "web1", true, enroll.Cleanup{Left: []string{"sshd's settings: x", "the home of bob: y"}}, func(enroll.Cleanup) {})
	if !slices.Equal(did.Left, []string{"the home of bob: y"}) {
		t.Errorf("left = %q", did.Left)
	}
}

// TestRemoveHomeGuards: nothing is removed that the clean-up didn't close,
// or that is somebody's since.
func TestRemoveHomeGuards(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		file string
		set  func(m *agenttest.Machine, sys *ownedSystem)
		left string
	}{
		"no file":        {left: "isn't a home that the clean-up closed"},
		"not closed":     {file: "10001\nmade\nfound web1\n", left: "isn't a home that the clean-up closed"},
		"not found":      {file: "10001\nmade\nclosed ID\n", left: "isn't a home that the clean-up closed"},
		"another host's": {file: "10001\nmade\nfound web0\nclosed ID\n", left: "isn't a home that the clean-up closed"},
		"another folder": {file: "10001\nmade\nfound web1\nclosed ID\n", set: func(m *agenttest.Machine, _ *ownedSystem) {
			if err := os.Rename(m.Path("/home/ivy"), m.Path("/home/old")); err != nil {
				t.Error(err)
			}
			m.Write("/home/ivy/a", "x")
		}, left: "ivy is another folder than before"},
		"moved":           {file: "10001\nmade\nfound web1\nclosed ID\nhome /srv/ivy x\n", left: "isn't a home that the clean-up closed"},
		"somebody's":      {file: "10001\nmade\nfound web1\nclosed ID\n", set: func(_ *agenttest.Machine, sys *ownedSystem) { sys.give("/home/ivy", 5000) }, left: "belongs to the uid 5000"},
		"the uid's again": {file: "10001\nmade\nfound web1\nclosed ID\n", set: func(_ *agenttest.Machine, sys *ownedSystem) { sys.give("/home/ivy", 10001) }, left: "belongs to the uid 10001"},
		"another account's": {file: "10001\nmade\nfound web1\nclosed ID\n", set: func(m *agenttest.Machine, _ *ownedSystem) {
			m.Write(passwdFile, "bob:x:1500:1500::/home/ivy:/bin/sh\n")
		}, left: "the home of the account bob"},
		"a directory user's": {file: "10001\nmade\nfound web1\nclosed ID\n", set: func(m *agenttest.Machine, _ *ownedSystem) {
			directory("passwd", "10001", "eve:*:10001:10001::/home/ivy:/bin/sh\n", nil)(m)
		}, left: "has the account eve (looked up as 10001)"},
		"directory down": {file: "10001\nmade\nfound web1\nclosed ID\n", set: func(m *agenttest.Machine, _ *ownedSystem) {
			directory("passwd", "ivy", "", agenttest.ExitStatus(3))(m)
		}, left: "the account ivy in the host's directories failed"},
		"no accounts": {file: "10001\nmade\nfound web1\nclosed ID\n", set: func(m *agenttest.Machine, _ *ownedSystem) { m.RemoveAll(passwdFile) }, left: "passwd"},
		"no mounts":   {file: "10001\nmade\nfound web1\nclosed ID\n", set: func(m *agenttest.Machine, _ *ownedSystem) { m.RemoveAll(mountInfo) }, left: "what is mounted"},
	} {
		m, sys := leavable(t)
		sys.give("/home/ivy", 0)
		m.Write("/home/ivy/a", "x")
		if tc.file != "" {
			m.Write(GuestsDir+"/ivy", closedAs(t, m, tc.file, "/home/ivy"))
		}
		if tc.set != nil {
			tc.set(m, sys)
		}
		did, err := (steps{sys: sys, departed: "web1"}).removeHome(t.Context(), "ivy")
		if err == nil || !strings.Contains(err.Error(), tc.left) || did != "" || m.Read("/home/ivy/a") != "x" {
			t.Errorf("%s = %q, %v", name, did, err)
		}
	}
}

// TestCleanUpStrangersHome: a clean-up that nothing stops leaves the home
// of somebody else where making an account was cut short, and one that the
// host's admin moved, also when it starts over.
func TestCleanUpStrangersHome(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m, sys := leavable(t)
	m.Write(GuestsDir+"/alice", "10002\n")
	m.Write("/home/alice/a", "x")
	sys.give("/home/alice", 5000)
	m.Write(GuestsDir+"/ivy", "10001\nmade\nchecked\n")
	m.Write("/home/ivy/a", "x")
	m.Write("/srv/ivy/a", "x")
	m.Write(passwdFile, m.Read(passwdFile)+"ivy:x:10001:10001::/srv/ivy:/bin/sh\n")
	a := e.sameToken(t, t.TempDir(), sys)
	var after enroll.Cleanup // the account's removal
	files := ""
	did, _ := a.cleanUp(t.Context(), "web1", true, enroll.Cleanup{}, func(soFar enroll.Cleanup) {
		if files == "" && len(soFar.Left) > 0 {
			after, files = soFar, m.Read(GuestsDir+"/ivy")
		}
	})
	want := []string{"the home of ivy: the host's admin made it /srv/ivy, so it was left as it is"}
	check := func(did enroll.Cleanup) {
		t.Helper()
		if !slices.Equal(did.Left, want) || !slices.Contains(did.Removed, "removed the account ivy (uid 10001)") {
			t.Errorf("did = %+v", did)
		}
		for _, p := range []string{"/home/alice/a", "/home/ivy/a", "/srv/ivy/a"} {
			if m.Read(p) != "x" {
				t.Errorf("%s is gone", p)
			}
		}
	}
	check(did)
	m.Write(GuestsDir+"/ivy", files)
	did, _ = a.cleanUp(t.Context(), "web1", true, after, func(enroll.Cleanup) {})
	check(did)
}

// TestCleanUpDirectoryUser: a user whose account the host's admin moved to a
// directory keeps their home and mail, while getent finds them and while
// the directory is down, as getent then finds nobody. That holds with the
// login and uid of before, in one clean-up and in one that starts over.
func TestCleanUpDirectoryUser(t *testing.T) {
	t.Parallel()
	const line = "ivy:*:10001:10001::/home/ivy:/bin/sh\n"
	for name, up := range map[string]bool{"up": true, "down": false} {
		for _, removeHomes := range []bool{true, false} {
			e := newEnv(t, server.AgentLimits{})
			m, sys := leavable(t)
			const file = "10001\nmade\nchecked\n"
			m.Write(GuestsDir+"/ivy", file)
			m.Write("/home/ivy/a", "x")
			m.Write("/var/mail/ivy", "x")
			if up {
				directory("passwd", "10001", line, nil)(m)
			}
			a := e.sameToken(t, t.TempDir(), sys)
			var soFar enroll.Cleanup
			for _, try := range []string{"first", "second"} {
				m.Write(GuestsDir+"/ivy", file)
				soFar, _ = a.cleanUp(t.Context(), "web1", removeHomes, soFar, func(enroll.Cleanup) {})
				if len(soFar.Left) != 2 || !strings.HasPrefix(soFar.Left[0], "the home of ivy: the account was gone") || !strings.HasPrefix(soFar.Left[1], "the mail of ivy: the account was gone") {
					t.Errorf("%s, the %s = %+v", name, try, soFar)
				}
				if m.Read("/home/ivy/a") != "x" || m.Read("/var/mail/ivy") != "x" || slices.ContainsFunc(m.Ran(), func(c string) bool { return strings.HasPrefix(c, "chown") }) {
					t.Errorf("%s, the %s: something changed: %q", name, try, m.Ran())
				}
			}
		}
	}
}

// TestCleanUpMovedSince: an account that a clean-up couldn't remove, or was
// stopped before removing, and that the host's admin then moved to a
// directory, which is down, keeps its home and mail. That holds for the next
// clean-up of the host and for the one after it was enrolled again.
func TestCleanUpMovedSince(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ stopped, hard bool }{"userdel fails": {}, "stopped before userdel": {stopped: true}, "killed in userdel": {hard: true}} {
		for _, host := range []string{"web1", "web2"} {
			e := newEnv(t, server.AgentLimits{})
			m, sys := leavable(t)
			passwd := m.Read(passwdFile)
			m.Write(passwdFile, passwd+"ivy:x:10001:10001::/home/ivy:/bin/sh\n")
			m.Write(GuestsDir+"/ivy", "10001\nmade\nchecked\n")
			m.Write("/home/ivy/a", "x")
			m.Write("/var/mail/ivy", "x")
			a := e.sameToken(t, t.TempDir(), sys)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.stopped {
				// Ending its processes is what comes before.
				m.Handle("tidepool", func(context.Context, io.Writer, []string) error { cancel(); return ctx.Err() })
			} else {
				m.Fail("userdel", errors.New("exit status 8"), "in use")
			}
			a.cleanUp(ctx, "web1", true, enroll.Cleanup{}, func(enroll.Cleanup) {})
			if tc.stopped != (ctx.Err() != nil) || !strings.Contains(m.Read(passwdFile), "ivy") || strings.Contains(m.Read(GuestsDir+"/ivy"), "found") {
				t.Fatalf("%s: stopped %v, noted %q", name, ctx.Err(), m.Read(GuestsDir+"/ivy"))
			}
			if tc.hard {
				if host == "web1" {
					// Its own note counts, as nothing tells the two apart.
					continue
				}
				m.Write(GuestsDir+"/ivy", m.Read(GuestsDir+"/ivy")+"found web1\n")
			}
			m.Write(passwdFile, passwd)
			fakeKill(m, nil)
			m.Fail("userdel", nil, "")
			did, _ := a.cleanUp(t.Context(), host, true, enroll.Cleanup{}, func(enroll.Cleanup) {})
			if m.Read("/home/ivy/a") != "x" || m.Read("/var/mail/ivy") != "x" || len(did.Left) != 2 {
				t.Errorf("%s, then %s: did %+v", name, host, did)
			}
		}
	}
}

// TestCleanUpUnseen: a clean-up that starts over still says that sshd may
// have the settings that are gone from its files.
func TestCleanUpUnseen(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m, sys := leavable(t)
	dir := t.TempDir()
	m.RemoveAll("/proc/self")
	m.SSHD(sshdPort)
	e.settled(t, dir, sys, m)
	m.Write(mountInfo, noMounts)
	m.RemoveAll("/usr/bin/systemctl")
	m.SSHD(sshdPort)
	a := e.sameToken(t, dir, sys)
	for _, try := range []string{"first", "second"} {
		did, _ := a.cleanUp(t.Context(), "web1", false, enroll.Cleanup{}, func(enroll.Cleanup) {})
		if !slices.ContainsFunc(did.Left, func(it string) bool {
			return strings.HasPrefix(it, "sshd's settings: ") && strings.Contains(it, "reload sshd")
		}) {
			t.Errorf("the %s = %+v", try, did)
		}
	}
}

// TestTrustElsewhere: the CA's keys in a file of the host's own keep sshd
// trusting it.
func TestTrustElsewhere(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		set  func(m *agenttest.Machine)
		left string
	}{
		"only ours":  {},
		"another CA": {set: func(m *agenttest.Machine) { m.Write("/etc/ssh/own", agenttest.PublicHostKey+"\n") }},
		"both": {set: func(m *agenttest.Machine) {
			m.Write("/etc/ssh/own", "# ours\n"+agenttest.PublicHostKey+"\n"+testCAKey+" x\n")
		}, left: "also in /etc/ssh/own;"},
		"unreadable": {set: func(m *agenttest.Machine) {
			if err := os.Mkdir(m.Path("/etc/ssh/own"), 0o700); err != nil {
				t.Error(err)
			}
		}, left: "is a directory"},
		"bad settings": {set: func(m *agenttest.Machine) { m.Write("/etc/ssh/loop", "Include loop\n") }, left: "too deep"},
		"ours gone":    {set: func(m *agenttest.Machine) { m.RemoveAll(SSHCAFile); m.Write("/etc/ssh/own", testCAKey+"\n") }},
	} {
		s, m := trusting(t, "Include /etc/ssh/sshd_config.d/*.conf\n")
		m.Write(SSHDConfig, "Include /etc/ssh/sshd_config.d/*.conf\nInclude loop\nTrustedUserCAKeys none\nMatch User ada\nTrustedUserCAKeys /etc/ssh/own\nTrustedUserCAKeys /etc/ssh/none\n")
		if tc.set != nil {
			tc.set(m)
		}
		if err := s.trustElsewhere(); (err == nil) != (tc.left == "") || err != nil && !strings.Contains(err.Error(), tc.left) {
			t.Errorf("%s = %v", name, err)
		}
	}
}

func TestRealPath(t *testing.T) {
	t.Parallel()
	m, sys := leavable(t)
	s := steps{sys: sys}
	m.Write("/var/home/ivy/x", "")
	for from, to := range map[string]string{"/home": "var/home", "/h": "/home", "/var/up": "../var/home/.", "/loop": "loop"} {
		if err := os.Symlink(to, m.Path(from)); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string]string{"/": "/", "/home/ivy": "/var/home/ivy", "/h/ivy": "/var/home/ivy", "/var/up/ivy": "/var/home/ivy", "/loop": "", "/none": ""} {
		// The machine's absolute links lead out of the test's folder, but
		// Readlink reads one at a time.
		if got, err := s.realPath(path); got != want || (err == nil) != (want != "") {
			t.Errorf("realPath(%s) = %q, %v", path, got, err)
		}
	}
}

func TestLeaveHome(t *testing.T) {
	t.Parallel()
	const mount = "2 1 8:1 /x /home/ivy%s rw - ext4 /dev/sda1 rw\n"
	// linked has /home a link to /var/home, with something mounted at the
	// home or in it.
	linked := func(at string) func(m *agenttest.Machine, _ *ownedSystem) {
		return func(m *agenttest.Machine, _ *ownedSystem) {
			if err := errors.Join(os.MkdirAll(m.Path("/var"), 0o700), os.Rename(m.Path("/home"), m.Path("/var/home")), os.Symlink("var/home", m.Path("/home"))); err != nil {
				t.Error(err)
			}
			if at != "" {
				m.Write(mountInfo, noMounts+"2 1 8:1 /srv/keep "+at+" rw - ext4 /dev/sda1 rw\n")
			}
		}
	}
	accounts := func(line string) func(m *agenttest.Machine, _ *ownedSystem) {
		return func(m *agenttest.Machine, _ *ownedSystem) {
			m.Write(passwdFile, "root:x:0:0::/root:/bin/sh\n"+line+"\n")
		}
	}
	outside := "/srv/keep/file"
	for name, tc := range map[string]struct {
		home   string
		set    func(m *agenttest.Machine, sys *ownedSystem)
		remove bool
		did    string
		left   string
	}{
		"kept":              {did: "kept /home/ivy, for root only"},
		"removed":           {remove: true, did: "removed /home/ivy"},
		"elsewhere":         {home: "/srv/ivy", remove: true, left: "the host's admin made it /srv/ivy"},
		"gone":              {remove: true, set: func(m *agenttest.Machine, _ *ownedSystem) { m.RemoveAll("/home/ivy") }},
		"no list of mounts": {set: func(m *agenttest.Machine, _ *ownedSystem) { m.RemoveAll(mountInfo) }, left: "what is mounted"},
		"a mount": {set: func(m *agenttest.Machine, _ *ownedSystem) {
			m.Write(mountInfo, noMounts+strings.Replace(mount, "%s", "", 1))
		}, left: "is a mount"},
		"a mount in it": {remove: true, set: func(m *agenttest.Machine, _ *ownedSystem) {
			m.Write(mountInfo, noMounts+strings.Replace(mount, "%s", "/a\\040b", 1))
		}, left: "mounted at /home/ivy/a b"},
		"kept with a mount in it": {set: func(m *agenttest.Machine, _ *ownedSystem) {
			m.Write(mountInfo, noMounts+strings.Replace(mount, "%s", "/a", 1))
		},
			did: "kept /home/ivy, for root only"},
		"a link": {remove: true, set: func(m *agenttest.Machine, _ *ownedSystem) {
			m.RemoveAll("/home/ivy")
			if err := os.Symlink(m.Path("/srv/keep"), m.Path("/home/ivy")); err != nil {
				t.Error(err)
			}
		}, left: "is a link or a file"},
		"a linked /home":            {remove: true, set: linked(""), did: "removed /home/ivy"},
		"a linked /home, a mount":   {remove: true, set: linked("/var/home/ivy"), left: "/home/ivy is a mount"},
		"a linked /home, one in it": {remove: true, set: linked("/var/home/ivy/a/b"), left: "mounted at /var/home/ivy/a/b"},
		"a renamed account":         {remove: true, set: accounts("ivana:x:10001:10001::/home/ivy:/bin/sh"), left: "the account ivana has the uid 10001"},
		"somebody's home":           {remove: true, set: accounts("bob:x:1500:1500::/home/ivy/:/bin/sh"), left: "the home of the account bob"},
		"a home in it":              {set: accounts("bob:x:1500:1500::/home/ivy/a:/bin/sh"), left: "the home of the account bob"},
		"a directory's uid": {remove: true, set: func(m *agenttest.Machine, _ *ownedSystem) {
			directory("passwd", "10001", "eve:*:10001:10001::/home/eve:/bin/sh\n", nil)(m)
		}, left: "has the account eve (looked up as 10001)"},
		"a directory's login": {remove: true, set: func(m *agenttest.Machine, _ *ownedSystem) {
			directory("passwd", "ivy", "ivy:*:5000:5000::/home/ivy:/bin/sh\n", nil)(m)
		}, left: "has the account ivy (looked up as ivy)"},
		"directory down": {remove: true, set: func(m *agenttest.Machine, _ *ownedSystem) {
			directory("passwd", "10001", "", context.DeadlineExceeded)(m)
		}, left: "directories failed: getent failed: context deadline exceeded; /home/ivy was left"},
		"no getent": {remove: true, set: func(m *agenttest.Machine, _ *ownedSystem) {
			m.RemoveAll("/usr/sbin/getent")
			m.RemoveAll("/usr/bin/getent")
		}, did: "removed /home/ivy"},
		"no accounts": {set: func(m *agenttest.Machine, _ *ownedSystem) { m.RemoveAll(passwdFile) }, left: "passwd"},
		"root's":      {remove: true, set: func(_ *agenttest.Machine, sys *ownedSystem) { sys.give("/home/ivy", 0) }, left: "belongs to the uid 0"},
		"closed before": {remove: true, set: func(m *agenttest.Machine, sys *ownedSystem) {
			sys.give("/home/ivy", 0)
			m.Write(GuestsDir+"/ivy", closedAs(t, m, "10001\nmade\nfound web1\nclosed ID\n", "/home/ivy"))
		}, did: "removed /home/ivy"},
		"another closed before": {remove: true, set: func(m *agenttest.Machine, sys *ownedSystem) {
			sys.give("/home/ivy", 0)
			m.Write(GuestsDir+"/ivy", closedAs(t, m, "10001\nmade\nfound web1\nclosed ID\n", "/srv/keep"))
		}, left: "the host's device numbers changed since"},
		"not found": {remove: true, set: func(m *agenttest.Machine, _ *ownedSystem) {
			m.Write(GuestsDir+"/ivy", "10001\nmade\n")
		}, left: "gone from /etc/passwd before the clean-up, and /home/ivy"},
		"not found and no home": {set: func(m *agenttest.Machine, _ *ownedSystem) {
			m.Write(GuestsDir+"/ivy", "10001\nmade\n")
			m.RemoveAll("/home/ivy")
		}},
		"no mount ids": {remove: true, set: func(_ *agenttest.Machine, sys *ownedSystem) {
			sys.mountOf = func(*os.File) (uint64, error) { return 0, errors.New("no id") }
		}, left: "wasn't removed whole: no id"},
		"no chown":    {set: func(m *agenttest.Machine, _ *ownedSystem) { m.RemoveAll("/usr/sbin/chown") }, left: "giving /home/ivy to root"},
		"chown fails": {set: func(m *agenttest.Machine, _ *ownedSystem) { m.Fail("chown", errors.New("exit status 1"), "") }, left: "chown failed"},
	} {
		m, sys := leavable(t)
		s := steps{sys: sys, departed: "web1"}
		m.Write(GuestsDir+"/ivy", string(guestMark{uid: 10001, hostMark: hostMark{made: true, found: "web1", home: tc.home}}.bytes()))
		m.Write(outside, "x")
		m.Write("/home/ivy/a/b/c", "x")
		if err := os.Symlink(m.Path("/srv/keep"), m.Path("/home/ivy/a/out")); err != nil {
			t.Fatal(err)
		}
		if tc.set != nil {
			tc.set(m, sys)
		}
		did := ""
		closed, err := s.closeHome(t.Context(), "ivy")
		if closed {
			did = "kept /home/ivy, for root only"
		}
		if closed && tc.remove {
			did, err = s.removeHome(t.Context(), "ivy")
		}
		if did != tc.did || (err == nil) != (tc.left == "") || err != nil && !strings.Contains(err.Error(), tc.left) {
			t.Errorf("%s = %q, %v", name, did, err)
		}
		if tc.left != "" && isThere(m, "/home/ivy/a") && m.Read("/home/ivy/a/b/c") != "x" {
			t.Errorf("%s: something of the home is gone", name)
		}
		if m.Read(outside) != "x" {
			t.Errorf("%s: a file outside the home is gone", name)
		}
		if strings.HasPrefix(tc.did, "removed") == isThere(m, "/home/ivy") && name != "gone" && name != "not found and no home" {
			t.Errorf("%s: the home is there: %v", name, isThere(m, "/home/ivy"))
		}
	}
}

func TestRemoveTree(t *testing.T) {
	t.Parallel()
	m, sys := leavable(t)
	m.Write("/x/a/b", "")
	sys.give("/x", 0)
	fi, err := sys.Lstat("/x")
	if err != nil {
		t.Fatal(err)
	}
	id := idOf(fi)
	if err := sys.RemoveTree(t.Context(), "/x/a/b", 0, folderID{}); err == nil {
		t.Error("removed a file")
	}
	if err := sys.RemoveTree(t.Context(), "/none/a", 0, folderID{}); err == nil {
		t.Error("removed nothing")
	}
	if err := sys.RemoveTree(t.Context(), "/x/none", 0, folderID{}); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing one = %v", err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := sys.RemoveTree(t.Context(), "/x", 1500, id); err == nil || !strings.Contains(err.Error(), "x belongs to the uid 0") || !isThere(m, "/x/a/b") {
		t.Errorf("somebody else's = %v", err)
	}
	if err := sys.RemoveTree(ended, "/x", 0, id); !errors.Is(err, context.Canceled) || !isThere(m, "/x/a/b") {
		t.Errorf("ended = %v", err)
	}
	if err := sys.RemoveTree(t.Context(), "/x", 0, folderID{id.dev, id.ino + 1}); err == nil || !strings.Contains(err.Error(), "another folder") || !isThere(m, "/x/a/b") {
		t.Errorf("another folder = %v", err)
	}
	// Something mounted in it, or it itself, stays with what is in it, and
	// so does what the kernel says no mount of.
	for at, want := range map[string]string{"x": "mounted at x", "a": "mounted at a"} {
		m.Write("/x/other", "")
		sys.mountOf = func(f *os.File) (uint64, error) {
			if filepath.Base(filepath.Clean(f.Name())) == at {
				return 2, nil
			}
			return 1, nil
		}
		if err := sys.RemoveTree(t.Context(), "/x", 0, id); err == nil || !strings.Contains(err.Error(), want) || !isThere(m, "/x/a/b") || isThere(m, "/x/other") != (at == "x") {
			t.Errorf("a mount at %s = %v", at, err)
		}
	}
	calls := 0
	sys.mountOf = func(*os.File) (uint64, error) {
		if calls++; calls > 1 {
			return 0, errors.New("no id")
		}
		return 1, nil
	}
	if err := sys.RemoveTree(t.Context(), "/x", 0, id); err == nil || !strings.Contains(err.Error(), "no id") || !isThere(m, "/x/a/b") {
		t.Errorf("no id = %v", err)
	}
	in, err := os.OpenRoot(m.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	if err := (tree{mountOf: mountID}).remove(t.Context(), in, "x", 3); err == nil || !strings.Contains(err.Error(), "another file system") {
		t.Errorf("another file system = %v", err)
	}
	if err := (tree{mountOf: mountID}).remove(t.Context(), in, "x", 0); err == nil || !strings.Contains(err.Error(), "too deep") || !isThere(m, "/x/a/b") {
		t.Errorf("too deep = %v", err)
	}
	if err := (tree{mountOf: mountID}).remove(t.Context(), in, "none", 1); err == nil {
		t.Error("removed a missing one")
	}
	sys.mountOf = nil
	if err := sys.RemoveTree(t.Context(), "/x", 0, id); err != nil || isThere(m, "/x") {
		t.Errorf("the whole = %v", err)
	}
}

func TestDropSettings(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		conf string
		set  func(m *agenttest.Machine)
		left string
	}{
		"the drop-in": {conf: "Include /etc/ssh/sshd_config.d/*.conf\n"},
		"sshd_config": {conf: "Port 22\n"},
		"no last line": {conf: "Port 22\n", set: func(m *agenttest.Machine) {
			m.Write(SSHDConfig, strings.Replace(m.Read(SSHDConfig), sshdBlockEnd, "#", 1))
		}, left: "can't tell which are its own"},
		"no sshd":         {conf: "Port 22\n", set: func(m *agenttest.Machine) { m.RemoveAll("/usr/sbin/sshd") }, left: "sshd"},
		"sshd refuses":    {conf: "Port 22\n", set: func(m *agenttest.Machine) { m.Fail("sshd", errors.New("exit status 255"), "bad") }, left: "sshd refuses"},
		"not seen to run": {conf: "Port 22\n", set: func(m *agenttest.Machine) { m.RemoveAll("/usr/bin/systemctl"); m.SSHD(sshdPort) }, left: "didn't see sshd read them"},
		"a link": {conf: "Port 22\n", set: func(m *agenttest.Machine) {
			if err := errors.Join(os.Rename(m.Path(SSHDConfig), m.Path("/etc/ssh/real")), os.Symlink("real", m.Path(SSHDConfig))); err != nil {
				t.Error(err)
			}
		}, left: "symbolic link"},
	} {
		s, m := trusting(t, tc.conf)
		if tc.set != nil {
			tc.set(m)
		}
		did, err := s.dropSettings(t.Context())
		if isThere(m, SSHCAFile) {
			t.Errorf("%s: the CA file is there", name)
		}
		if tc.left != "" {
			if err == nil || !strings.Contains(err.Error(), tc.left) {
				t.Errorf("%s = %q, %v", name, did, err)
			}
			continue
		}
		if err != nil || !strings.HasPrefix(did, "took Tidepool's settings out of ") || !strings.HasSuffix(did, "; removed "+SSHCAFile) ||
			m.Read(SSHDConfig) != tc.conf || isThere(m, SSHDDropIn) {
			t.Errorf("%s = %q, %v, %q", name, did, err, m.Read(SSHDConfig))
		}
		if did, err := s.dropSettings(t.Context()); did != "" || err != nil {
			t.Errorf("%s again = %q, %v", name, did, err)
		}
	}
}

func TestCleanupReport(t *testing.T) {
	t.Parallel()
	long := slices.Repeat([]string{strings.Repeat("x", 400)}, 2000)
	if got := cleanupReport(enroll.Cleanup{Removed: long, Left: long}); len(got) > maxCleanupReport || !strings.HasPrefix(got, `{"removed":[],"left":["x`) {
		t.Errorf("%d bytes: %.40s", len(got), got)
	}
	if got := cleanupReport(enroll.Cleanup{Removed: []string{"a"}, Left: []string{}}); got != `{"removed":["a"],"left":[]}` {
		t.Errorf("report = %s", got)
	}
}

// TestLeaveFixedToken: a token on standard input is read once at a start,
// and used when it is another.
func TestLeaveFixedToken(t *testing.T) {
	t.Parallel()
	a := &Agent{enroll: &EnrollOptions{FixedToken: true}}
	reads := 0
	a.token = func() (string, error) { reads++; return "tpj_new", nil }
	if a.newToken(departure{Token: tokenSum("tpj_new")}) {
		t.Error("the used token is new")
	}
	if !a.newToken(departure{Token: "x"}) {
		t.Error("the new token isn't")
	}
	if v, err := a.token(); v != "tpj_new" || err != nil || reads != 2 {
		t.Errorf("read again = %q, %v, %d reads", v, err, reads)
	}
	if a.leftNow = true; a.newToken(departure{}) {
		t.Error("asked for a token after cleaning up")
	}
	if (&Agent{}).newToken(departure{}) {
		t.Error("an agent that doesn't enroll took one")
	}
}

// token is the join token e's agents read.
func token(t *testing.T, e *env) string {
	t.Helper()
	v, err := e.joinToken()
	if err != nil {
		t.Fatal(err)
	}
	return v
}
