package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// ivy's own account on a registered host.
var ivy = tunnel.GuestRequest{Login: "ivy", UID: 10001, GID: 10001, Principal: "ivy"}

func ivyWith(sudo, remove bool) tunnel.GuestRequest {
	r := ivy
	r.Sudo, r.Remove = sudo, remove
	return r
}

func newHostSteps(t *testing.T) (steps, *agenttest.Machine) {
	t.Helper()
	s, m := newSteps(t)
	s.host = true
	fakeKill(m, nil)
	return s, m
}

// directory has getent find line for key, or fail.
func directory(db, key, line string, err error) func(m *agenttest.Machine) {
	return func(m *agenttest.Machine) {
		m.Handle("getent", func(_ context.Context, out io.Writer, args []string) error {
			if args[0] != db || args[1] != key {
				return agenttest.ErrDefault
			}
			_, _ = io.WriteString(out, line)
			return err
		})
	}
}

func shadowOf(m *agenttest.Machine, login string) string {
	for line := range strings.Lines(m.Read(shadowFile)) {
		if strings.HasPrefix(line, login+":") {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

func setShadow(m *agenttest.Machine, login, line string) {
	m.Write(shadowFile, strings.Replace(m.Read(shadowFile), shadowOf(m, login), line, 1))
}

func running(m *agenttest.Machine, pid int) bool {
	_, err := os.Stat(m.Path(fmt.Sprintf("/proc/%d", pid)))
	return err == nil
}

func TestHostAccount(t *testing.T) {
	t.Parallel()
	s, m := newHostSteps(t)
	shells := m.Read(shellsFile)
	if _, err := s.hostGuest(t.Context(), ivyWith(true, false)); err != nil {
		t.Fatal(err)
	}
	// The account runs a shell of the host's, and nothing else of the
	// host changes for it.
	if got := m.Read(passwdFile); !strings.Contains(got, "ivy:x:10001:10001::/home/ivy:/bin/bash\n") {
		t.Errorf("passwd = %q", got)
	}
	if got := m.Read(shellsFile); got != shells {
		t.Errorf("/etc/shells = %q", got)
	}
	line := "ivy" + sudoersLineSufix + "\n"
	if got := m.Read(SudoersFile); got != line {
		t.Errorf("sudoers = %q", got)
	}
	if fi, _ := os.Stat(m.Path(SudoersFile)); fi.Mode().Perm() != 0o440 {
		t.Errorf("sudoers mode = %v", fi.Mode())
	}
	if n := count(m, "visudo -cf "+SudoersFile+".check"); n != 1 || count(m, "visudo -c") != 2 {
		t.Errorf("ran %q", m.Ran())
	}
	if _, err := os.Stat(m.Path(SudoersFile + ".check")); !errors.Is(err, os.ErrNotExist) {
		t.Error("the check's copy is left")
	}
	// Again: nothing to do.
	n := len(m.Ran())
	if _, err := s.hostGuest(t.Context(), ivyWith(true, false)); err != nil || len(m.Ran()) != n {
		t.Errorf("again: %v, ran %q", err, m.Ran()[n:])
	}
	// Another's line stays when hers goes, and the file goes with the
	// last.
	bob := tunnel.GuestRequest{Login: "bob", UID: 10002, GID: 10002, Principal: "bob", Sudo: true}
	if _, err := s.hostGuest(t.Context(), bob); err != nil {
		t.Fatal(err)
	}
	if _, err := s.hostGuest(t.Context(), ivy); err != nil {
		t.Fatal(err)
	}
	if got := m.Read(SudoersFile); got != "bob"+sudoersLineSufix+"\n" {
		t.Errorf("sudoers without ivy = %q", got)
	}
	bob.Remove = true
	if _, err := s.hostGuest(t.Context(), bob); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(m.Path(SudoersFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("an empty sudoers file is left")
	}
}

// An account is made only where nothing has its name, and only accounts
// the agent made are ended.
func TestHostAccountNotOurs(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		set func(m *agenttest.Machine)
		req tunnel.GuestRequest
		why string
	}{
		"an account of the name, even with the ids": {func(m *agenttest.Machine) {
			m.Write(passwdFile, m.Read(passwdFile)+"ivy:x:10001:10001::/home/ivy:/bin/sh\n")
		}, ivy, `has an account "ivy" that Tidepool didn't make`},
		"a group of the name": {func(m *agenttest.Machine) { m.Write(groupFile, m.Read(groupFile)+"ivy:x:10001:\n") }, ivy, `has a group "ivy"`},
		"a home of the name":  {func(m *agenttest.Machine) { m.Write("/home/ivy/notes", "x") }, ivy, "has a home /home/ivy"},
		"another's uid": {func(m *agenttest.Machine) {
			m.Write(passwdFile, m.Read(passwdFile)+"app:x:10001:33::/srv/app:/bin/sh\n")
		}, ivy, "belongs to the account app"},
		"another's file": {func(m *agenttest.Machine) { m.Write(GuestsDir+"/ivy", "10009\n") }, ivy, "isn't of the account"},
		"system ids":     {func(*agenttest.Machine) {}, tunnel.GuestRequest{Login: "ivy", UID: 999, GID: 10001}, "the system's"},
		"no login":       {func(*agenttest.Machine) {}, tunnel.GuestRequest{Login: "@self", UID: 10001, GID: 10001}, "isn't one the agent makes"},
		"an unreadable passwd": {func(m *agenttest.Machine) {
			m.RemoveAll(passwdFile)
			m.Write(passwdFile+"/x", "")
		}, ivy, passwdFile},
		"an unreadable marker":     {func(m *agenttest.Machine) { m.Write(GuestsDir+"/ivy/x", "") }, ivy, GuestsDir},
		"a directory's account":    {directory("passwd", "ivy", "ivy:*:70001:70001::/home/ivy:/bin/sh\n", nil), ivy, "a directory the host uses has the account ivy"},
		"a directory's uid":        {directory("passwd", "10001", "eva:*:10001:10001::/home/eva:/bin/sh\n", nil), ivy, "has the account eva"},
		"a directory's group":      {directory("group", "ivy", "ivy:*:70001:\n", nil), ivy, "has the group ivy"},
		"a directory's gid":        {directory("group", "10001", "", nil), ivy, "has the group 10001"},
		"a directory that is away": {directory("passwd", "ivy", "", agenttest.ExitStatus(1)), ivy, "looking for the account ivy"},
		"an unreadable home":       {func(m *agenttest.Machine) { m.RemoveAll("/home"); m.Write("/home", "x") }, ivy, "home"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, m := newHostSteps(t)
			tc.set(m)
			passwd := m.Read(passwdFile)
			group := m.Read(groupFile)
			tc.req.Sudo = true
			if r, err := s.hostGuest(t.Context(), tc.req); err == nil || !strings.Contains(err.Error(), tc.why) || r.Made {
				t.Errorf("made: %+v, %v", r, err)
			}
			if _, err := os.Stat(m.Path(GuestsDir + "/ivy")); err == nil && !strings.Contains(name, "file") && !strings.Contains(name, "marker") {
				t.Error("it left a file for the account")
			}
			tc.req.Sudo, tc.req.Remove = false, true
			_, _ = s.hostGuest(t.Context(), tc.req)
			for _, ran := range m.Ran() {
				if !strings.HasPrefix(ran, "getent ") {
					t.Errorf("ran %q", ran)
				}
			}
			if got := m.Read(passwdFile); got != passwd || m.Read(groupFile) != group {
				t.Errorf("passwd = %q, group = %q", got, m.Read(groupFile))
			}
			if m.Read(SudoersFile) != "" {
				t.Error("it has sudo")
			}
		})
	}

	// A server's agent gives no guest sudo.
	s, m := newSteps(t)
	if _, err := s.guest(t.Context(), ivyWith(true, false)); err == nil || len(m.Ran()) != 0 {
		t.Errorf("sudo on a server = %v", err)
	}
}

// Whatever fails about sudoers, what sudo read before is what it reads
// after.
func TestHostSudoersFailures(t *testing.T) {
	t.Parallel()
	bob := "bob" + sudoersLineSufix + "\n"
	refuse := func(arg string) func(m *agenttest.Machine) {
		return func(m *agenttest.Machine) {
			m.Handle("visudo", func(_ context.Context, out io.Writer, args []string) error {
				if args[0] != arg {
					return nil
				}
				_, _ = io.WriteString(out, "syntax error")
				return errors.New("exit status 1")
			})
		}
	}
	// Only what the agent put in place is wrong.
	refuseChanged := func(m *agenttest.Machine) {
		m.Handle("visudo", func(_ context.Context, _ io.Writer, args []string) error {
			if args[0] == "-c" && strings.Contains(m.Read(SudoersFile), "ivy") {
				return errors.New("exit status 1")
			}
			return nil
		})
	}
	for name, tc := range map[string]struct {
		old  string
		set  func(m *agenttest.Machine)
		why  string
		want string
	}{
		"the candidate is refused":          {bob, refuse("-cf"), "visudo failed", bob},
		"the whole is refused":              {bob, refuseChanged, "which was undone", bob},
		"the whole is refused, none before": {"", refuseChanged, "which was undone", ""},
		"no visudo":                         {bob, func(m *agenttest.Machine) { m.RemoveAll("/usr/sbin/visudo") }, "no visudo", bob},
		"someone else's file":               {"%ops ALL=(ALL) ALL\n", func(*agenttest.Machine) {}, "didn't write", "%ops ALL=(ALL) ALL\n"},
		"the check can't be written":        {bob, func(m *agenttest.Machine) { m.Write(SudoersFile+".check/x", "") }, ".check", bob},
	} {
		s, m := newHostSteps(t)
		if tc.old != "" {
			m.Write(SudoersFile, tc.old)
		}
		tc.set(m)
		if _, err := s.hostGuest(t.Context(), ivyWith(true, false)); err == nil || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%s: %v", name, err)
		}
		if got := m.Read(SudoersFile); got != tc.want {
			t.Errorf("%s: sudoers = %q", name, got)
		}
		// Without sudo the account is still made, and ended.
		if _, err := s.hostGuest(t.Context(), ivy); err != nil {
			t.Errorf("%s: without sudo: %v", name, err)
		}
		if _, err := s.hostGuest(t.Context(), ivyWith(false, true)); err != nil {
			t.Errorf("%s: ended: %v", name, err)
		}
		if got := m.Read(SudoersFile); got != tc.want {
			t.Errorf("%s: sudoers after = %q", name, got)
		}
	}

	// A host without sudo gives none, and the account is made.
	s, m := newHostSteps(t)
	m.RemoveAll("/usr/bin/sudo")
	if r, err := s.hostGuest(t.Context(), ivyWith(true, false)); err != nil || r.Sudo || !r.Made {
		t.Errorf("without sudo installed = %+v, %v", r, err)
	}
	// Her line alone leaves a file someone else wrote in, and nothing is
	// added to it. A line that goes on isn't hers.
	s, m = newHostSteps(t)
	theirs := "# ops\nops ALL = \\\n"
	m.Write(SudoersFile, "ivy"+sudoersLineSufix+"\n"+theirs+"ivy"+sudoersLineSufix+"\n")
	if _, err := s.hostGuest(t.Context(), ivy); err != nil {
		t.Fatal(err)
	}
	if got := m.Read(SudoersFile); got != theirs+"ivy"+sudoersLineSufix+"\n" {
		t.Errorf("sudoers without hers = %q", got)
	}
	if r, err := s.hostGuest(t.Context(), ivyWith(true, false)); err == nil || r.Sudo {
		t.Errorf("added to someone else's file: %+v", r)
	}
	// What was wrong with the host's sudoers before keeps no one out.
	s, m = newHostSteps(t)
	refuse("-c")(m)
	if r, err := s.hostGuest(t.Context(), ivyWith(true, false)); err != nil || !r.Sudo || m.Read(SudoersFile) != "ivy"+sudoersLineSufix+"\n" {
		t.Errorf("with a broken file of the host's = %+v, %v, sudoers %q", r, err, m.Read(SudoersFile))
	}
	// Someone who has sudo keeps it, whatever else is in the file, and what
	// fails says that they do.
	s, m = newHostSteps(t)
	if _, err := s.hostGuest(t.Context(), ivyWith(true, false)); err != nil {
		t.Fatal(err)
	}
	line := m.Read(SudoersFile)
	m.RemoveAll(SudoersFile)
	m.Write(SudoersFile, "# ops\n"+line)
	if r, err := s.hostGuest(t.Context(), ivyWith(true, false)); err != nil || !r.Sudo {
		t.Errorf("beside someone else's line: %+v, %v", r, err)
	}
	m.RemoveAll("/home/ivy")
	m.RemoveAll("/home")
	m.Write("/home", "")
	if r, err := s.hostGuest(t.Context(), ivyWith(true, false)); err == nil || !r.Made || !r.Sudo {
		t.Errorf("a failure with sudo: %+v, %v", r, err)
	}
	if r, err := s.hostGuest(t.Context(), ivy); err == nil || !r.Made || r.Sudo {
		t.Errorf("a failure after sudo was taken: %+v, %v", r, err)
	}
	// The file can't be read, or the folder can't be made.
	s, m = newHostSteps(t)
	m.Write(SudoersFile+"/x", "")
	if _, err := s.hostSudoers(t.Context(), "ivy", true); err == nil || !s.hasSudoLine("ivy") {
		t.Error("an unreadable file")
	}
	s, m = newHostSteps(t)
	m.RemoveAll("/etc/sudoers.d")
	m.Write("/etc/sudoers.d", "x")
	if _, err := s.hostSudoers(t.Context(), "ivy", true); err == nil {
		t.Error("no folder")
	}
}

// An ended account is locked with nothing left running, stays the user's,
// and gets a shell of the host's back.
func TestHostAccountEnds(t *testing.T) {
	t.Parallel()
	for _, usermod := range []bool{true, false} {
		s, m := newHostSteps(t)
		if !usermod {
			m.RemoveAll("/usr/sbin/usermod")
		}
		if _, err := s.hostGuest(t.Context(), ivyWith(true, false)); err != nil {
			t.Fatal(err)
		}
		pid := guestProcess(m, "sleep", 10001)
		if r, err := s.hostGuest(t.Context(), ivyWith(true, true)); err != nil || r.Killed != 1 || !r.Made || running(m, pid) {
			t.Errorf("ended = %+v, %v", r, err)
		}
		if m.Read(SudoersFile) != "" || m.Read(PrincipalsDir+"/ivy") != "" || strings.Contains(m.Read(passwdFile), "/home/ivy:/bin/bash") {
			t.Errorf("after the end: sudoers %q, passwd %q", m.Read(SudoersFile), m.Read(passwdFile))
		}
		if _, err := s.hostGuest(t.Context(), ivy); err != nil {
			t.Fatal(err)
		}
		if got := m.Read(passwdFile); !strings.Contains(got, "ivy:x:10001:10001::/home/ivy:/bin/bash\n") {
			t.Errorf("passwd once she is back = %q", got)
		}
	}
}

// What couldn't be made leaves nothing, and the next try looks for the
// name again.
func TestHostAccountUndone(t *testing.T) {
	t.Parallel()
	s, m := newHostSteps(t)
	group := m.Read(groupFile)
	m.Fail("useradd", errors.New("exit status 9"), "useradd: user 'ivy' already exists\n")
	if r, err := s.hostGuest(t.Context(), ivy); err == nil || r.Made || !isUntouched(err) {
		t.Errorf("made = %+v, %v", r, err)
	}
	if m.Read(groupFile) != group || m.Read(GuestsDir+"/ivy") != "" {
		t.Errorf("left: group %q, file %q", m.Read(groupFile), m.Read(GuestsDir+"/ivy"))
	}
	// Undoing it fails too, so the file stays: the next try goes on from
	// there, and an end undoes it.
	m.Fail("groupdel", errors.New("exit status 10"), "")
	if _, err := s.hostGuest(t.Context(), ivy); err == nil || isUntouched(err) {
		t.Errorf("made = %v", err)
	}
	if _, err := s.hostGuest(t.Context(), ivyWith(false, true)); err == nil {
		t.Error("the group is left, and the end said nothing")
	}
	m.Fail("groupdel", nil, "")
	directory("passwd", "ivy", "ivy:*:70001:70001::/home/ivy:/bin/sh\n", nil)(m)
	if _, err := s.hostGuest(t.Context(), ivy); err == nil || !strings.Contains(err.Error(), "a directory") {
		t.Errorf("with the name in a directory by now: %v", err)
	}
	if r, err := s.hostGuest(t.Context(), ivyWith(false, true)); err != nil || r.Made || m.Read(groupFile) != group || m.Read(GuestsDir+"/ivy") != "" {
		t.Errorf("ended = %+v, %v, group %q", r, err, m.Read(groupFile))
	}
	// Without a tool to remove the group.
	m.RemoveAll("/usr/sbin/groupdel")
	m.Handle("getent", func(context.Context, io.Writer, []string) error { return agenttest.ErrDefault })
	if _, err := s.hostGuest(t.Context(), ivy); err == nil || !strings.Contains(err.Error(), "groupdel") {
		t.Errorf("no groupdel: %v", err)
	}
	// Making it was cut short after useradd: it is finished, or ended.
	for _, remove := range []bool{false, true} {
		s, m := newHostSteps(t)
		m.Write("/home/ivy/.profile", "")
		m.Write(GuestsDir+"/ivy", "10001\ntake\n")
		m.Write(groupFile, m.Read(groupFile)+"ivy:x:10001:\n")
		m.Write(passwdFile, m.Read(passwdFile)+"ivy:x:10001:10001::/home/ivy:/bin/bash\n")
		m.Write(shadowFile, m.Read(shadowFile)+"ivy:!:19000:0:99999:7:::\n")
		if r, err := s.hostGuest(t.Context(), ivyWith(false, remove)); err != nil || !r.Made {
			t.Errorf("remove %v: %+v, %v", remove, r, err)
		}
		if remove {
			if _, err := s.hostGuest(t.Context(), ivy); err != nil {
				t.Errorf("made after it was ended unfinished: %v", err)
			}
		}
		if got := shadowOf(m, "ivy"); got != "ivy:*:19000:0:99999:7:::" {
			t.Errorf("remove %v: shadow %q", remove, got)
		}
	}
	// The host's admin removed the account and kept its home: it is made
	// again.
	s, m = newHostSteps(t)
	if _, err := s.hostGuest(t.Context(), ivy); err != nil {
		t.Fatal(err)
	}
	m.Write(passwdFile, "root:x:0:0:root:/root:/bin/bash\n")
	m.Write(shadowFile, "root:*:19000:0:99999:7:::\n")
	if r, err := s.hostGuest(t.Context(), ivy); err != nil || !r.Made || !strings.Contains(m.Read(passwdFile), "ivy:") {
		t.Errorf("made again = %+v, %v", r, err)
	}
}

func isUntouched(err error) bool { _, ok := errors.AsType[untouchedError](err); return ok }

// A new account that something on the host gives rights is ended and
// refused; what every account there has is the admin's choice.
func TestHostAccountExtraRights(t *testing.T) {
	t.Parallel()
	may := func(rules map[string]string) func(m *agenttest.Machine) {
		return func(m *agenttest.Machine) {
			m.Handle("sudo", func(_ context.Context, out io.Writer, args []string) error {
				who := args[len(args)-1]
				if r, ok := rules[who]; ok {
					_, _ = io.WriteString(out, "Matching Defaults entries for "+who+" on h:\n    env_reset\n\nUser "+who+
						" may run the following commands on h:\n"+r)
					return nil
				}
				return agenttest.ErrDefault
			})
		}
	}
	// staff has useradd put new accounts in the group staff, and writes
	// the host's sudoers.
	staff := func(sudoers string, files ...string) func(m *agenttest.Machine) {
		return func(m *agenttest.Machine) {
			m.Write(groupFile, m.Read(groupFile)+"staff:x:50:ivy\n")
			m.Write(useraddDefaults, "GROUPS=staff\n")
			may(map[string]string{"ivy": "    (ALL) ALL\n"})(m)
			if sudoers != "" {
				m.Write(mainSudoers, sudoers)
			}
			for i := 0; i < len(files); i += 2 {
				m.Write(files[i], files[i+1])
			}
		}
	}
	// defaults has ivy's differ from everyone's.
	defaults := func(m *agenttest.Machine) {
		m.Handle("sudo", func(_ context.Context, out io.Writer, args []string) error {
			who, more := args[len(args)-1], ""
			if who == "ivy" {
				more = ",\n    !authenticate"
			}
			_, _ = io.WriteString(out, "Matching Defaults entries for "+who+" on h:\n    env_reset, targetpw"+more+"\n\nUser "+who+
				" may run the following commands on h:\n    (ALL) ALL\n")
			return nil
		})
	}
	doas := func(path, rules string) func(m *agenttest.Machine) {
		return func(m *agenttest.Machine) {
			m.Exec("/usr/bin/doas")
			m.Write(path, rules)
		}
	}
	// rs is sudo-rs, which reads /etc/sudoers-rs where there is one and
	// lists no defaults, with everyone allowed everything in staff's case.
	rs := func(everyone bool, set func(m *agenttest.Machine)) func(m *agenttest.Machine) {
		return func(m *agenttest.Machine) {
			set(m)
			m.Handle("sudo", func(_ context.Context, out io.Writer, args []string) error {
				who, text := args[len(args)-1], "sudo-rs 0.2.13\n"
				switch {
				case who == "nobody" && !everyone:
					text = "User nobody is not allowed to run sudo on h.\n"
				case who != "-V":
					text = "User " + who + " may run the following commands on h:\n    (ALL) ALL\n"
				}
				_, _ = io.WriteString(out, text)
				return nil
			})
		}
	}
	// beside is another sudo on the host, which fails with text.
	beside := func(name, text string) func(m *agenttest.Machine) {
		return func(m *agenttest.Machine) {
			m.Exec("/usr/bin/" + name)
			m.Fail(name, errors.New("exit status 1"), text)
		}
	}
	const group = "%staff ALL=(ALL) ALL\n"
	const all = "    (root) NOPASSWD: /usr/bin/uptime\n"
	for name, tc := range map[string]struct {
		set func(m *agenttest.Machine)
		why string
	}{
		"a rule left for the name": {may(map[string]string{"ivy": "    (ALL) NOPASSWD: ALL\n"}), "has the sudo rule (ALL) NOPASSWD: ALL"},
		"besides everyone's":       {may(map[string]string{"ivy": all + "    (ALL) ALL\n", "nobody": all}), "has the sudo rule (ALL) ALL"},
		"everyone's":               {may(map[string]string{"ivy": all, "nobody": all}), ""},
		"a group that lists it":    {func(m *agenttest.Machine) { m.Write(groupFile, m.Read(groupFile)+"docker:x:990:ivy\n") }, "is in the group docker"},
		"useradd's own groups": {func(m *agenttest.Machine) {
			m.Write(groupFile, m.Read(groupFile)+"users:x:100:ivy\n")
			m.Write(useraddDefaults, "HOME=/home\nGROUPS=\"staff,users\"\n")
		}, ""},
		"a rule for useradd's own groups": {staff("# ivy\nDefaults env_keep += \"LANG\"\n@includedir /etc/sudoers.d\n#include more\n@includedir /none\n",
			"/etc/sudoers.d/staff", group, "/etc/sudoers.d/old.bak", "ivy ALL=(ALL) ALL\n", "/etc/more", "#50 ALL=ALL\n"), ""},
		"and one for the name":              {staff(group+"#includedir sudoers.d\n", "/etc/sudoers.d/90-ansible", "ops,\\\n ivy ALL=(ALL) ALL\n"), "has the sudo rule (ALL) ALL"},
		"and one for the uid":               {staff(group + "#10001 ALL=(ALL) ALL\n"), "has the sudo rule"},
		"and one for the uid with zeros":    {staff(group + "#0010001 ALL=(ALL) ALL\n"), "has the sudo rule"},
		"and one for its gid":               {staff(group + "%#010001 ALL=(ALL) ALL\n"), "has the sudo rule"},
		"and one for other ids":             {staff(group + "%#50, #1000, ##x, #100010 ALL=(ALL) ALL\n"), ""},
		"and a netgroup":                    {staff(group + "+ops ALL=(ALL) ALL\n"), "has the sudo rule"},
		"and an escaped name":               {staff(group + "\\x69vy ALL=(ALL) ALL\n"), "has the sudo rule"},
		"and defaults for the name":         {staff(group + "Defaults:ivy !authenticate\n"), "has the sudo rule"},
		"and an include for each host":      {staff(group + "@include /etc/sudoers.%h\n"), "has the sudo rule"},
		"and an include of itself":          {staff(group + "@include sudoers\n"), "has the sudo rule"},
		"and rules in a directory":          {staff(group, nsswitchFile, "passwd: files\nsudoers: files sss # ldap\n"), "has the sudo rule"},
		"and sudoers that aren't":           {staff("", mainSudoers+"/x", ""), "reading whom the sudo rule"},
		"an include that isn't":             {staff(group + "@include /none\n"), "reading whom the sudo rule"},
		"an includedir that isn't one":      {staff(group + "@includedir /etc/group\n"), "reading whom the sudo rule"},
		"an nsswitch.conf that isn't":       {staff(group, nsswitchFile+"/x", ""), "reading whom the sudo rule"},
		"sudo-rs with a rule for the group": {rs(false, staff(group, nsswitchFile, "sudoers: files sss\n")), ""},
		"and with its own file":             {rs(false, staff(group, "/etc/sudoers-rs", group+"ivy ALL=(ALL) NOPASSWD: ALL\n")), "has the sudo rule"},
		"and one that names nobody":         {rs(false, staff(group+"ivy ALL=(ALL) ALL\n", "/etc/sudoers-rs", group)), ""},
		"and defaults of the account's":     {rs(true, staff("ALL ALL=(ALL) ALL\nDefaults:ivy !targetpw\n")), "has sudo settings that name it"},
		"and everyone's rule":               {rs(true, func(m *agenttest.Machine) { m.Write(mainSudoers, "ALL ALL=(ALL) ALL\n") }), ""},
		"sudo that has no version": {func(m *agenttest.Machine) {
			m.Handle("sudo", func(_ context.Context, out io.Writer, args []string) error {
				_, _ = io.WriteString(out, "User x may run the following commands on h:\n    (ALL) ALL\n")
				if args[0] == "-V" {
					return errors.New("exit status 1")
				}
				return nil
			})
		}, "asking sudo which it is"},
		"another sudo's rule": {func(m *agenttest.Machine) {
			m.Exec("/usr/bin/sudo.ws")
			m.Handle("sudo.ws", func(_ context.Context, out io.Writer, args []string) error {
				who, may := args[len(args)-1], " is not allowed to run sudo on h.\n"
				if who == "ivy" {
					may = " may run the following commands on h:\n    (ALL) NOPASSWD: ALL\n"
				}
				_, _ = io.WriteString(out, "User "+who+may)
				return nil
			})
		}, "has the sudo rule (ALL) NOPASSWD: ALL"},
		"an older sudo-rs beside sudo": {beside("sudo-rs", "sudo-rs: Sorry, user root is not allowed to execute 'list' as ivy on h.\n"), ""},
		"one that means another":       {beside("sudo-rs", "sudo-rs: Sorry, user root is not allowed to execute 'list' as eve on h.\n"), "asking sudo-rs what ivy may do"},
		"classic sudo that says so":    {beside("sudo.ws", "Sorry, user root is not allowed to execute 'list' as ivy on h.\n"), "asking sudo.ws what ivy may do"},
		"defaults besides everyone's":  {defaults, "has other sudo defaults than everyone: env_reset, targetpw, !authenticate"},
		"a doas rule":                  {doas("/etc/doas.conf", "# ivy\npermit nopass keepenv setenv { as=x } \"ivy\" as root # x\n"), "has a doas rule"},
		"a doas rule on Alpine":        {doas(doasDir+"/ivy.conf", "permit nopass \\\n :10001 cmd reboot\n"), "has a doas rule"},
		"others' doas rules":           {doas("/etc/doas.conf", "permit :wheel\npermit ops as ivy\ndeny ivy\npermit ops cmd ls args ivy\n"), ""},
		"doas rules that aren't":       {doas("/etc/doas.conf/x", ""), "doas.conf"},
		"a folder of them that isn't":  {doas(doasDir, ""), "doas.d"},
		"sudo that wants a terminal": {func(m *agenttest.Machine) {
			m.Fail("sudo", errors.New("exit status 1"), "sudo: sorry, you must have a tty to run sudo")
		}, "asking sudo what ivy may do"},
		"sudo not for root": {func(m *agenttest.Machine) {
			m.Fail("sudo", errors.New("exit status 1"), "sudo: sudoers specifies that root is not allowed to sudo")
		}, `"Defaults !root_sudo"`},
		"sudo that can't say": {func(m *agenttest.Machine) {
			m.Handle("sudo", func(_ context.Context, out io.Writer, _ []string) error {
				_, _ = io.WriteString(out, "sorry")
				return nil
			})
		}, "asking sudo what ivy may do"},
		"sudo that fails for others": {func(m *agenttest.Machine) {
			m.Handle("sudo", func(_ context.Context, out io.Writer, args []string) error {
				if args[len(args)-1] == "nobody" {
					return errors.New("exit status 1")
				}
				_, _ = io.WriteString(out, "User ivy may run the following commands on h:\n"+all)
				return nil
			})
		}, "asking sudo what nobody may do"},
		"no id":               {func(m *agenttest.Machine) { m.RemoveAll("/usr/bin/id") }, "groups of the account"},
		"id that fails":       {func(m *agenttest.Machine) { m.Fail("id", errors.New("exit status 1"), "") }, "groups of the account"},
		"no defaults to read": {func(m *agenttest.Machine) { m.Write(useraddDefaults+"/x", "") }, useraddDefaults},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, m := newHostSteps(t)
			tc.set(m)
			r, err := s.hostGuest(t.Context(), ivyWith(true, false))
			if tc.why == "" {
				if err != nil || !r.Sudo {
					t.Errorf("made = %+v, %v", r, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.why) || !r.Made || r.Sudo || !isUntouched(err) {
				t.Fatalf("made = %+v, %v", r, err)
			}
			if f := strings.Split(shadowOf(m, "ivy"), ":"); f[7] != endedExpiry || m.Read(SudoersFile) != "" {
				t.Errorf("it isn't ended: %q", f)
			}
			// It is checked again until it passes.
			if _, err := s.hostGuest(t.Context(), ivy); err == nil {
				t.Error("let in at the second try")
			}
		})
	}
	// sudo is asked with a terminal where it wants one.
	s, m := newHostSteps(t)
	m.Fail("sudo", errors.New("exit status 1"), "sudo: sorry, you must have a tty to run sudo")
	sys := s.sys.(HostSystem)
	sys.CommandTTY = func(_ context.Context, out io.Writer, _ string, args ...string) error {
		_, err := io.WriteString(out, "User "+args[len(args)-1]+" is not allowed to run sudo on h.\n")
		return err
	}
	s.sys = sys
	if _, err := s.hostGuest(t.Context(), ivy); err != nil {
		t.Errorf("with requiretty: %v", err)
	}
	// Ending it fails too.
	s, m = newHostSteps(t)
	m.Write(groupFile, m.Read(groupFile)+"docker:x:990:ivy\n")
	m.Fail("tidepool", errors.New("exit status 1"), "")
	s.killWait = func(context.Context) error { return errors.New("no time left") }
	guestProcess(m, "sleep", 10001)
	if _, err := s.hostGuest(t.Context(), ivy); err == nil || isUntouched(err) || !strings.Contains(err.Error(), "ending the account failed") {
		t.Errorf("with its end failing: %v", err)
	}
}

// What the host's admin did to an account stays, and only what ending it
// changed is undone.
func TestHostAccountAdminLocks(t *testing.T) {
	t.Parallel()
	shell := func(from, to string) func(m *agenttest.Machine) {
		return func(m *agenttest.Machine) {
			m.Write(passwdFile, strings.Replace(m.Read(passwdFile), "/home/ivy:"+from, "/home/ivy:"+to, 1))
		}
	}
	shadow := func(from, to string) func(m *agenttest.Machine) {
		return func(m *agenttest.Machine) { setShadow(m, "ivy", strings.Replace(shadowOf(m, "ivy"), from, to, 1)) }
	}
	for name, tc := range map[string]struct {
		lock, unlock func(m *agenttest.Machine)
	}{
		"the password": {shadow("ivy:*", "ivy:!*"), shadow("ivy:!*", "ivy:*")},
		"the expiry":   {shadow("::", "::1"), shadow("::1:", ":::")},
		"the shell":    {shell("/bin/bash", "/sbin/nologin"), shell(endedShells[2], "/bin/bash")},
	} {
		lock := tc.lock
		s, m := newHostSteps(t)
		if _, err := s.hostGuest(t.Context(), ivyWith(true, false)); err != nil {
			t.Fatal(err)
		}
		lock(m)
		shadow, passwd := m.Read(shadowFile), m.Read(passwdFile)
		refused := func(when string) {
			t.Helper()
			if r, err := s.hostGuest(t.Context(), ivy); err == nil || !strings.Contains(err.Error(), "the host's admin locked") || !r.Made || !isUntouched(err) {
				t.Errorf("%s, %s: %+v, %v", name, when, r, err)
			}
		}
		refused("locked")
		if m.Read(shadowFile) != shadow || m.Read(passwdFile) != passwd {
			t.Errorf("%s: the lock was changed", name)
		}
		if m.Read(SudoersFile) != "" {
			t.Errorf("%s: sudo it lost wasn't taken", name)
		}
		if _, err := s.hostGuest(t.Context(), ivyWith(false, true)); err != nil {
			t.Fatal(err)
		}
		refused("locked and then ended")
		// Its admin undoes that, also before another end.
		tc.unlock(m)
		for range 2 {
			if _, err := s.hostGuest(t.Context(), ivy); err != nil {
				t.Errorf("%s, unlocked: %v, %q", name, err, shadowOf(m, "ivy"))
			}
			if got := shadowOf(m, "ivy"); strings.Contains(got, "!") || !strings.HasSuffix(got, ":::") || !strings.Contains(m.Read(passwdFile), "/home/ivy:/bin/bash") {
				t.Errorf("%s, unlocked: %q, %q", name, got, m.Read(passwdFile))
			}
			if _, err := s.hostGuest(t.Context(), ivyWith(false, true)); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Her shell and an expiry date to come are hers again after an end.
	s, m := newHostSteps(t)
	if _, err := s.hostGuest(t.Context(), ivy); err != nil {
		t.Fatal(err)
	}
	setShadow(m, "ivy", "ivy:*:19000:0:99999:7::99998:")
	m.Write(passwdFile, strings.Replace(m.Read(passwdFile), "/home/ivy:/bin/bash", "/home/ivy:/bin/zsh", 1))
	was, passwd := m.Read(shadowFile), m.Read(passwdFile)
	for range 2 {
		if _, err := s.hostGuest(t.Context(), ivyWith(false, true)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.hostGuest(t.Context(), ivy); err != nil {
		t.Fatal(err)
	}
	if m.Read(shadowFile) != was || m.Read(passwdFile) != passwd {
		t.Errorf("after an end: %q, %q", shadowOf(m, "ivy"), m.Read(passwdFile))
	}
	// An admin who opened it while it was ended is left to it.
	if _, err := s.hostGuest(t.Context(), ivyWith(false, true)); err != nil {
		t.Fatal(err)
	}
	setShadow(m, "ivy", "ivy:$6$x:19000:0:90:7:::")
	shell(endedShells[2], "/bin/bash")(m)
	if _, err := s.hostGuest(t.Context(), ivy); err != nil || shadowOf(m, "ivy") != "ivy:$6$x:19000:0:90:7:::" {
		t.Errorf("shadow = %q, %v", shadowOf(m, "ivy"), err)
	}
	// One who opened it and then locked it keeps that lock.
	if _, err := s.hostGuest(t.Context(), ivyWith(false, true)); err != nil {
		t.Fatal(err)
	}
	setShadow(m, "ivy", "ivy:!$6$x:19000:0:90:7:::")
	shell(endedShells[2], "/bin/bash")(m)
	if _, err := s.hostGuest(t.Context(), ivy); err == nil || shadowOf(m, "ivy") != "ivy:!$6$x:19000:0:90:7:::" {
		t.Errorf("opened and locked: %q, %v", shadowOf(m, "ivy"), err)
	}
}

// No account without a password ages out of its certificates.
func TestAccountsDontAge(t *testing.T) {
	t.Parallel()
	for _, host := range []bool{true, false} {
		s, m := newHostSteps(t)
		s.host = host
		guest := func() {
			t.Helper()
			var err error
			if host {
				_, err = s.hostGuest(t.Context(), ivy)
			} else {
				_, err = s.guest(t.Context(), ivy)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		guest()
		for _, line := range []string{"ivy:*:19000:1:90:7:30::", "ivy:*:0:0:99999:7:::"} {
			setShadow(m, "ivy", line)
			guest()
			if f := strings.Split(shadowOf(m, "ivy"), ":"); f[2] == "0" || f[3] != "0" || f[4] != "99999" || f[6] != "" {
				t.Errorf("host %v: %q", host, f)
			}
		}
		// Hers does, once she has one.
		const hers = "ivy:$6$x:19000:1:90:7:30::"
		setShadow(m, "ivy", hers)
		if guest(); shadowOf(m, "ivy") != hers {
			t.Errorf("host %v: her password's = %q", host, shadowOf(m, "ivy"))
		}
	}
}

func TestHostAccountHome(t *testing.T) {
	t.Parallel()
	s, m := newHostSteps(t)
	m.Exec("/usr/bin/chown")
	if _, err := s.hostGuest(t.Context(), ivy); err != nil {
		t.Fatal(err)
	}
	m.RemoveAll("/home/ivy")
	if _, err := s.hostGuest(t.Context(), ivy); err != nil || count(m, "chown 10001:10001 /home/ivy") != 1 {
		t.Errorf("without a home: %v, ran %q", err, m.Ran())
	}
	if fi, err := os.Stat(m.Path("/home/ivy")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the home: %v", err)
	}
	m.RemoveAll("/home/ivy")
	m.Fail("chown", errors.New("exit status 1"), "")
	if r, err := s.hostGuest(t.Context(), ivy); err == nil || !r.Made {
		t.Errorf("a home that can't be hers = %+v, %v", r, err)
	}
	if _, err := os.Stat(m.Path("/home/ivy")); err == nil {
		t.Error("a home of root's is left")
	}
	m.RemoveAll("/usr/bin/chown")
	if _, err := s.hostGuest(t.Context(), ivy); err == nil || !strings.Contains(err.Error(), "home /home/ivy isn't there") {
		t.Errorf("no chown: %v", err)
	}
	m.Exec("/usr/bin/chown")
	m.RemoveAll("/home")
	m.Write("/home", "")
	if _, err := s.hostGuest(t.Context(), ivy); err == nil {
		t.Error("no folder for homes")
	}
	m.Write(passwdFile, strings.Replace(m.Read(passwdFile), "/home/ivy", "/srv/ivy", 1))
	m.RemoveAll("/home")
	if _, err := s.hostGuest(t.Context(), ivy); err == nil || !strings.Contains(err.Error(), "admin chose it") {
		t.Errorf("a home elsewhere: %v", err)
	}
}

// TestHostAccountAgain: what a clean-up noted of an account is gone once it
// is made again or opened again, so the next clean-up doesn't go by it.
func TestHostAccountAgain(t *testing.T) {
	t.Parallel()
	for _, there := range []bool{true, false} {
		s, m := newHostSteps(t)
		if _, err := s.hostGuest(t.Context(), ivyWith(true, false)); err != nil {
			t.Fatal(err)
		}
		m.Write(GuestsDir+"/ivy", m.Read(GuestsDir+"/ivy")+"found web1\ndropped\nclosed 1 2\nhome /srv/ivy\n")
		if mark, _, err := s.readMark(GuestsDir + "/ivy"); err != nil || mark.found != "web1" || !mark.dropped || mark.closed != (folderID{1, 2}) || mark.home != "/srv/ivy" {
			t.Fatalf("noted %+v, %v", mark, err)
		}
		if !there {
			m.Write(passwdFile, "root:x:0:0:root:/root:/bin/bash\n")
			m.Write(groupFile, "root:x:0:\n")
		} else {
			// With it the account would be somebody else's.
			m.Write(GuestsDir+"/ivy", strings.Replace(m.Read(GuestsDir+"/ivy"), "dropped\n", "", 1))
		}
		if _, err := s.hostGuest(t.Context(), ivyWith(true, false)); err != nil {
			t.Fatal(err)
		}
		if mark, _, err := s.readMark(GuestsDir + "/ivy"); err != nil || !mark.made || mark.found != "" || mark.dropped || mark.closed != (folderID{}) || mark.home != "" {
			t.Errorf("there %v: noted %+v, %v", there, mark, err)
		}
	}
}

// TestHostAccountMadeSince: an account that the host's admin made after a
// clean-up had removed the agent's, with its login and uid, isn't the
// agent's: it isn't opened, ended or named, and its processes stay.
func TestHostAccountMadeSince(t *testing.T) {
	t.Parallel()
	s, m := newHostSteps(t)
	if _, err := s.hostGuest(t.Context(), ivy); err != nil {
		t.Fatal(err)
	}
	const file = GuestsDir + "/ivy"
	m.Write(file, m.Read(file)+"found web1\ndropped\n")
	m.RemoveAll(PrincipalsDir + "/ivy")
	pid := guestProcess(m, "sleep", 10001)
	before := m.Read(passwdFile) + m.Read(shadowFile) + m.Read(file)
	for _, req := range []tunnel.GuestRequest{ivyWith(true, false), ivyWith(false, true)} {
		if r, err := s.hostGuest(t.Context(), req); err == nil || !strings.Contains(err.Error(), "somebody else's") || r.Made || r.Sudo {
			t.Errorf("remove %v = %+v, %v", req.Remove, r, err)
		}
	}
	if n, err := s.sweepGuest(t.Context(), "ivy"); n != 0 || err != nil {
		t.Errorf("swept %d, %v", n, err)
	}
	if got, err := s.madeAccounts(); err != nil || len(got) != 0 {
		t.Errorf("made = %v, %v", got, err)
	}
	if m.Read(passwdFile)+m.Read(shadowFile)+m.Read(file) != before || !running(m, pid) || strings.Contains(m.Read(SudoersFile), "ivy") {
		t.Errorf("the account changed: %q", m.Read(shadowFile))
	}
	// It is one of the host's own, which the gateway may use.
	if got, err := s.gatewayLogins(t.Context(), nil); err != nil || !slices.Contains(got, "ivy") {
		t.Errorf("the gateway's logins = %v, %v", got, err)
	}
	m.RemoveAll(passwdFile)
	if _, err := s.madeAccounts(); err == nil {
		t.Error("no accounts to look in")
	}
}

// The accounts the agent made are named as it enrolls, and no others.
func TestMadeAccounts(t *testing.T) {
	t.Parallel()
	s, m := newHostSteps(t)
	if got, err := s.madeAccounts(); err != nil || len(got) != 0 {
		t.Errorf("none = %v, %v", got, err)
	}
	if _, err := s.hostGuest(t.Context(), ivy); err != nil {
		t.Fatal(err)
	}
	if _, err := s.hostGuest(t.Context(), ivyWith(false, true)); err != nil {
		t.Fatal(err)
	}
	m.Write(GuestsDir+"/gus", "10002\n")
	m.Write(GuestsDir+"/.ivy.tmp-1", "10001\nmade\n")
	if got, err := s.madeAccounts(); err != nil || len(got) != 1 || got[0].Login != "ivy" || got[0].Uid != 10001 {
		t.Errorf("made = %v, %v", got, err)
	}
	m.Write(GuestsDir+"/zoe/x", "")
	if _, err := s.madeAccounts(); err == nil {
		t.Error("an unreadable file")
	}
	m.RemoveAll(GuestsDir)
	m.Write(GuestsDir, "")
	if _, err := s.madeAccounts(); err == nil {
		t.Error("an unreadable folder")
	}
}

// A registered host's agent makes accounts when the control server asks,
// and sweeps those it ended when it connects.
func TestHostAgentAccounts(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.setHostPlan(testCAKey)
	m := agenttest.New(t)
	fakeKill(m, nil)
	sys := HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}
	dir := t.TempDir()
	host := pki.Identity{Kind: pki.KindHost, ID: "web1"}
	open := func() bool { _, ok := e.hub.Get(host); return ok }
	stop := run(t, e.newHostAgent(t, dir, "web1", sys))
	eventually(t, "the tunnel", open)
	if r, err := tunnel.GuestAgent(t.Context(), e.hub, host, ivyWith(true, false)); err != nil || !r.Made || !r.Sudo || r.Refused {
		t.Fatalf("made = %+v, %v", r, err)
	}
	// Why one is refused arrives whole, with what a command said.
	m.Fail("useradd", errors.New("exit status 9"), "useradd: no\nspace left\n")
	bob := tunnel.GuestRequest{Login: "bob", UID: 10002, GID: 10002, Principal: "bob"}
	if r, err := tunnel.GuestAgent(t.Context(), e.hub, host, bob); err == nil || !strings.Contains(err.Error(), "useradd: no space left") || r.Made || !r.Refused {
		t.Errorf("refused = %+v, %v", r, err)
	}
	if m.Read(SudoersFile) == "" {
		t.Error("the account has no sudo")
	}
	if _, err := tunnel.GuestAgent(t.Context(), e.hub, host, ivyWith(false, true)); err != nil {
		t.Fatal(err)
	}
	stop()
	eventually(t, "the tunnel's end", func() bool { return !open() })
	pid := guestProcess(m, "timer", 10001)
	run(t, e.sameToken(t, dir, sys))
	eventually(t, "the sweep", func() bool { return !running(m, pid) })
}
