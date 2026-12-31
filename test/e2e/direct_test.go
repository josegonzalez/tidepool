//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// directMarker is what the direct session prints, from a sum on its
// command line.
const (
	directCommand = "echo tidepool-direct-$((6*7))"
	directMarker  = "tidepool-direct-42"
)

// direct runs an OpenSSH client program (ssh or sftp) straight to the
// server's own sshd, as a client on the server's network would, past
// the gateway: the connection reaches sshd over the container's
// loopback through docker exec, so sshd sees a client that isn't the
// agent's tunnel.
func (s *suite) direct(t *testing.T, key, program string, args ...string) *exec.Cmd {
	t.Helper()
	// What sshd sends is copied in the foreground, so the proxy ends when
	// sshd closes the connection; the copy the other way runs from the
	// proxy's own input, kept as fd 4, since bash gives a background job
	// /dev/null.
	proxy := fmt.Sprintf(`docker exec -i %s bash -c 'exec 3<>/dev/tcp/127.0.0.1/22 4<&0; cat <&4 >&3 & cat <&3; kill $!'`, s.container(t))
	base := []string{"-F", "none", "-i", key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR",
		"-o", "ProxyCommand=" + proxy}
	return exec.Command(program, append(base, args...)...)
}

// directSessions lists the server's direct sessions, newest first.
func (s *suite) directSessions(t *testing.T) []gen.Session {
	t.Helper()
	var page gen.SessionPage
	s.api.do(t, http.MethodGet, "/api/sessions?server="+url.QueryEscape(s.vm.Id), nil, http.StatusOK, &page)
	var out []gen.Session
	for _, sess := range page.Items {
		if sess.Path == gen.SessionPathDirect {
			out = append(out, sess)
		}
	}
	return out
}

// stepDirect logs in to the server directly with the owner's key (§7.12):
// the agent wrote the key with a forced command to its recorder, made
// Tidepool's shell the account's login shell and turned on
// ExposeAuthInfo; a session with a terminal and an sftp transfer are
// recorded and sent to the control server; and deleting a key ends the
// owner's open direct sessions, and none of theirs through the gateway.
func stepDirect(t *testing.T, s *suite) {
	name := s.container(t)
	if s.login == "" {
		t.Fatal("no login: the connect step didn't run")
	}
	// What the agent set up.
	eventually(t, time.Minute, "the agent writing the owner's key", func() (bool, string) {
		out, _ := exec.Command("docker", "exec", name, "cat", "/etc/ssh/tidepool_authorized_keys/"+s.login).Output()
		return strings.Contains(string(out), `command="/usr/local/bin/tidepool session-record" ssh-ed25519 `), string(out)
	})
	if got := dockerExec(t, name, "getent", "passwd", s.login); !strings.HasSuffix(got, ":/usr/local/bin/tidepool-shell") {
		t.Errorf("the account's login shell: %s", got)
	}
	dockerExec(t, name, "grep", "-qx", "/usr/local/bin/tidepool-shell", "/etc/shells")
	if got := dockerExec(t, name, "readlink", "/usr/local/bin/tidepool-shell"); got != "/usr/local/bin/tidepool" {
		t.Errorf("the login shell links to %q", got)
	}
	for _, want := range []string{"exposeauthinfo yes", "authorizedkeyscommand none", "permituserenvironment no"} {
		if got := dockerExec(t, name, "sh", "-c", "sshd -T | grep -ix '"+want+"' || true"); got == "" {
			t.Errorf("sshd -T doesn't say %q", want)
		}
	}

	// A session with a terminal, recorded and sent.
	key := s.ssh.key
	cmd := s.direct(t, key, "ssh", "-tt", s.login+"@direct", directCommand)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil || !strings.Contains(stdout.String(), directMarker) {
		t.Fatalf("direct ssh: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	var sess gen.Session
	eventually(t, time.Minute, "the direct session's recording", func() (bool, string) {
		list := s.directSessions(t)
		if len(list) != 1 {
			return false, fmt.Sprintf("%d direct sessions", len(list))
		}
		sess = list[0]
		ok := sess.EndedAt != nil && sess.Recording != nil && sess.Recording.State == gen.RecordingStateLocal
		return ok, fmt.Sprintf("the session is %+v", sess)
	})
	if sess.Kind != gen.Exec || !sess.Pty || sess.Command == nil || *sess.Command != directCommand ||
		sess.ExitStatus == nil || *sess.ExitStatus != 0 || sess.Recording.Incomplete {
		t.Errorf("the direct session = %+v %+v", sess, sess.Recording)
	}
	status, b := s.api.raw(t, http.MethodGet, "/api/recordings/"+sess.Recording.Id+".cast", nil)
	if status != http.StatusOK {
		t.Fatalf("GET the recording = %d\n%s", status, b)
	}
	if out := playCast(t, string(b)); !strings.Contains(out, directMarker) {
		t.Errorf("the recording's output %q doesn't hold %s", out, directMarker)
	}

	// sftp, through sshd's own subsystem.
	local := filepath.Join(s.dir, "upload.txt")
	if err := os.WriteFile(local, []byte("tidepool-sftp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	batch := filepath.Join(s.dir, "batch")
	if err := os.WriteFile(batch, []byte("put "+local+" upload.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd = s.direct(t, key, "sftp", "-b", batch, s.login+"@direct")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sftp: %v\n%s", err, out)
	}
	if got := dockerExec(t, name, "cat", "/home/"+s.login+"/upload.txt"); got != "tidepool-sftp" {
		t.Errorf("the uploaded file holds %q", got)
	}
	eventually(t, time.Minute, "the sftp session", func() (bool, string) {
		for _, sess := range s.directSessions(t) {
			if sess.Kind == gen.Sftp && sess.EndedAt != nil {
				return true, ""
			}
		}
		return false, "no ended sftp session"
	})

	// Revoking a key ends the owner's open direct sessions.
	key2, pub2 := sshKey(t, t.TempDir())
	var added gen.SSHKey
	s.api.do(t, http.MethodPost, "/api/me/keys", map[string]string{"public_key": pub2}, http.StatusCreated, &added)
	eventually(t, time.Minute, "the agent writing the second key", func() (bool, string) {
		out, _ := exec.Command("docker", "exec", name, "cat", "/etc/ssh/tidepool_authorized_keys/"+s.login).Output()
		return strings.Count(string(out), "ssh-ed25519 ") == 2, string(out)
	})
	hold := s.direct(t, key2, "ssh", "-tt", s.login+"@direct", "echo ready; sleep 300")
	out, err := hold.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var holdErr bytes.Buffer
	hold.Stderr = &holdErr
	if err := hold.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hold.Process.Kill() })
	r := bufio.NewReader(out)
	type read struct {
		line string
		err  error
	}
	first := make(chan read, 1)
	go func() {
		line, err := r.ReadString('\n')
		// With a terminal, the recorder's own lines come with the output.
		for err == nil && strings.HasPrefix(line, "tidepool: ") {
			line, err = r.ReadString('\n')
		}
		first <- read{line, err}
	}()
	select {
	case got := <-first:
		if got.err != nil || strings.TrimSpace(got.line) != "ready" {
			t.Fatalf("the held session printed %q, %v\n%s", got.line, got.err, holdErr.String())
		}
	case <-time.After(time.Minute):
		t.Fatalf("the held session printed nothing within a minute\n%s", holdErr.String())
	}
	gw := gatewayClient(t, s, s.vm.Id)
	defer func() { _ = gw.Close() }()
	s.sessions++
	stays, err := gw.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var staysOut syncBuffer
	stays.Stdout = &staysOut
	staysIn, err := stays.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := stays.Start("cat"); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(staysIn, "before\n")
	waitOutput(t, &staysOut, "before")
	s.api.do(t, http.MethodDelete, "/api/me/keys/"+added.Id, nil, http.StatusNoContent, nil)
	ended := make(chan error, 1)
	go func() { _, _ = io.Copy(io.Discard, r); ended <- hold.Wait() }()
	select {
	case err := <-ended:
		// ssh exits with sshd's word that the connection closed.
		t.Logf("the held session ended: %v", err)
	case <-time.After(time.Minute):
		t.Fatal("the direct session outlived its key by a minute")
	}
	var revoked gen.Session
	eventually(t, time.Minute, "the revoked session's end", func() (bool, string) {
		for _, sess := range s.directSessions(t) {
			if sess.EndReason != nil && *sess.EndReason == gen.AccessRevoked {
				revoked = sess
				return true, ""
			}
		}
		return false, "no session ended as access_revoked"
	})
	// The agent got everything until the recorder closed its connection.
	if revoked.Recording == nil || revoked.Recording.Incomplete {
		t.Fatalf("the revoked session's recording = %+v", revoked.Recording)
	}
	status, b = s.api.raw(t, http.MethodGet, "/api/recordings/"+revoked.Recording.Id+".cast", nil)
	if got := strings.TrimSpace(string(b)); status != http.StatusOK || !strings.Contains(got, `"o", "ready\r\n"]`) ||
		!strings.HasSuffix(got, `"m", "session ended: the owner's access to the server was taken away"]`) {
		t.Errorf("the revoked session's recording = %d\n%s", status, b)
	}
	_, _ = io.WriteString(staysIn, "after\n")
	waitOutput(t, &staysOut, "after")
	_ = staysIn.Close()
	if err := stays.Wait(); err != nil {
		t.Errorf("the session through the gateway ended with %v", err)
	}
}
