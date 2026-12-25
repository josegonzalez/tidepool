//go:build e2e

package e2e

import (
	"bytes"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

const (
	guestName     = "guest"
	guestPassword = "the e2e guest's password"
)

// stepSharing shares the server with a second user (§7.17.1): the agent
// makes them an account of their own, without sudo, which they log in
// to through the gateway as <owner>+<name>; unsharing closes their
// session, kills what they left running and keeps them out.
func stepSharing(t *testing.T, s *suite) {
	name := s.container(t)
	if s.login == "" {
		t.Fatal("no login: the connect step didn't run")
	}
	// A developer joins by invite and adds a key.
	var invite struct {
		Token string `json:"token"`
	}
	s.api.do(t, http.MethodPost, "/api/invites", map[string]string{"role": "developer"}, http.StatusCreated, &invite)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	guest := &client{base: s.api.base, http: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
	guest.do(t, http.MethodPost, "/api/invites/accept",
		map[string]string{"token": invite.Token, "username": guestName, "password": guestPassword}, http.StatusCreated, nil)
	dir := filepath.Join(s.dir, "guest")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key, pub := sshKey(t, dir)
	guest.do(t, http.MethodPost, "/api/me/keys", map[string]string{"public_key": pub}, http.StatusCreated, nil)
	ssh := sshClient{port: s.ssh.port, key: key, knownHosts: s.ssh.knownHosts}
	target := "admin+" + s.vm.Name

	// Not shared, it is no server to them.
	if stdout, stderr, err := ssh.run(target, "id -un"); err == nil || !strings.Contains(stderr, "no server") {
		t.Fatalf("before sharing: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	guest.do(t, http.MethodGet, "/api/vms/"+s.vm.Id, nil, http.StatusNotFound, nil)

	set := map[string]any{"name": "e2e-pairing", "permissions": map[string]any{"server": []string{"connect"}}}
	s.api.do(t, http.MethodPost, "/api/admin/permission-sets", set, http.StatusCreated, nil)
	var grant gen.VMGrant
	s.api.do(t, http.MethodPut, "/api/vms/"+s.vm.Id+"/grants/user/"+guestName, map[string]string{"permission_set": "e2e-pairing"},
		http.StatusOK, &grant)
	if grant.Subject != guestName || len(grant.Actions) != 1 || grant.Actions[0] != gen.ServerActionConnect {
		t.Errorf("the grant = %+v", grant)
	}
	var seen gen.VM
	guest.do(t, http.MethodGet, "/api/vms/"+s.vm.Id, nil, http.StatusOK, &seen)
	if seen.Access == nil || len(*seen.Access) != 1 || seen.Owner != "admin" {
		t.Errorf("the guest's view = %+v", seen)
	}

	// They log in to their own account, which has a home on the
	// server's disk and no sudo, and isn't the owner's.
	stdout, stderr, err := ssh.run(target, `id -un && echo "$HOME" && (sudo -n true 2>/dev/null && echo sudo || echo nosudo) && touch ~/mine && ls -d ~`+s.login+` >/dev/null`)
	if err != nil {
		t.Fatalf("the guest's ssh: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if got := strings.Split(strings.TrimSpace(stdout), "\n"); len(got) != 3 || got[0] != guestName || got[1] != "/home/"+guestName ||
		got[2] != "nosudo" || guestName == s.login {
		t.Fatalf("the guest's session printed %q", stdout)
	}
	// By the bare name and by id too.
	for _, as := range []string{s.vm.Name, s.vm.Id} {
		if out, stderr, err := ssh.run(as, "id -un"); err != nil || strings.TrimSpace(out) != guestName {
			t.Errorf("ssh %s as the guest: %v %q\n%s", as, err, out, stderr)
		}
	}
	// The session is the guest's, recorded on the owner's server.
	var page gen.SessionPage
	s.api.do(t, http.MethodGet, "/api/sessions?server="+s.vm.Id, nil, http.StatusOK, &page)
	mine := 0
	for _, sess := range page.Items {
		if sess.User == guestName && sess.Login != nil && *sess.Login == guestName {
			mine++
		}
	}
	if mine != 3 {
		t.Errorf("%d sessions of the guest's in %+v, want 3", mine, page.Items)
	}
	if got := dockerExec(t, name, "sh", "-c", "grep -l . /etc/sudoers.d/* | xargs grep -l "+guestName+" || true"); got != "" {
		t.Errorf("sudoers names the guest: %s", got)
	}
	// Every home Tidepool made is its account's alone: the guest
	// doesn't read the owner's, nor the owner's account the guest's
	// without sudo.
	for _, login := range []string{guestName, s.login} {
		if got := dockerExec(t, name, "sh", "-c", "stat -c %a ~"+login); got != "700" {
			t.Errorf("the home of %s has mode %s, want 700", login, got)
		}
	}
	if stdout, _, _ := ssh.run(target, "ls ~"+s.login+" >/dev/null 2>&1 && echo open || echo closed"); strings.TrimSpace(stdout) != "closed" {
		t.Errorf("the guest listing the owner's home: %q", stdout)
	}

	// With a session open and a process left behind, the owner stops
	// sharing: the session ends and the process is killed.
	open := exec.Command("ssh", "-F", "none", "-p", ssh.port, "-i", ssh.key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "UserKnownHostsFile="+ssh.knownHosts, "-o", "StrictHostKeyChecking=accept-new", "-o", "LogLevel=ERROR",
		target+"@127.0.0.1", "nohup sleep 600 >/dev/null 2>&1 & echo started; sleep 600")
	var out bytes.Buffer
	open.Stdout = &out
	if err := open.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = open.Wait(); close(ended) }()
	t.Cleanup(func() { _ = open.Process.Kill() })
	count := func() string {
		got, _ := exec.Command("docker", "exec", name, "pgrep", "-c", "-u", guestName).Output()
		return strings.TrimSpace(string(got))
	}
	eventually(t, time.Minute, "the guest's processes starting", func() (bool, string) {
		n := count()
		return n != "" && n != "0" && n != "1", "pgrep -c says " + n
	})
	// A subordinate range root gives the guest is reserved only while
	// their account is being ended.
	dockerExec(t, name, "sh", "-c", "touch /etc/subgid; echo "+guestName+":700000:1000 >> /etc/subuid")
	s.api.do(t, http.MethodDelete, "/api/vms/"+s.vm.Id+"/grants/user/"+guestName, nil, http.StatusNoContent, nil)
	select {
	case <-ended:
	case <-time.After(30 * time.Second):
		t.Fatal("the guest's session stayed open 30s after the grant was removed")
	}
	eventually(t, 30*time.Second, "the guest's processes being killed", func() (bool, string) {
		n := count()
		return n == "0" || n == "", "pgrep -c says " + n
	})
	if stdout, stderr, err := ssh.run(target, "id -un"); err == nil || !strings.Contains(stderr, "no server") {
		t.Errorf("after unsharing: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	// The account is locked, with a shell that logs no one in.
	if got := dockerExec(t, name, "sh", "-c", "getent passwd "+guestName+" | cut -d: -f7"); !strings.Contains(got, "nologin") && !strings.Contains(got, "false") {
		t.Errorf("the ended account's shell is %q", got)
	}
	if got := dockerExec(t, name, "sh", "-c", "getent shadow "+guestName+" | cut -d: -f2,8"); !strings.HasPrefix(got, "!") || !strings.HasSuffix(got, ":1") {
		t.Errorf("the ended account's shadow entry is %q", got)
	}
	// It has no subordinate ids.
	if got := dockerExec(t, name, "sh", "-c", "cat /etc/subuid /etc/subgid 2>/dev/null | grep -c '^"+guestName+":' || true"); got != "0" {
		t.Errorf("the guest account has %s subordinate id ranges", got)
	}
	eventually(t, time.Minute, "the guest's subordinate range being free again", func() (bool, string) {
		got := dockerExec(t, name, "sh", "-c", "grep -H 700000 /etc/subuid /etc/subgid /etc/tidepool/guests/"+guestName+" || true")
		return got == "", got
	})
	// The account's files stay for a later grant, and the owner, as
	// root, reads them.
	if got := dockerExec(t, name, "ls", "/home/"+guestName+"/mine"); got != "/home/"+guestName+"/mine" {
		t.Errorf("the guest's file: %s", got)
	}
	if stdout, stderr, err := s.ssh.run(s.vm.Name, "sudo -n ls /home/"+guestName+"/mine"); err != nil {
		t.Errorf("the owner reading the guest's home: %v\n%s\n%s", err, stdout, stderr)
	}
	// The owner's own access is as it was.
	if stdout, _, err := s.ssh.run(s.vm.Name, "id -un"); err != nil || strings.TrimSpace(stdout) != s.login {
		t.Errorf("the owner's ssh after unsharing: %v %q", err, stdout)
	}
}
