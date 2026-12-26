package devcontainer

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestRemoteIDs(t *testing.T) {
	t.Parallel()
	p := Plan{Path: "/docker", Container: "c0", User: "vscode", ConfigDir: "/cfg"}
	for out, want := range map[string][2]int{"1000 1001\n": {1000, 1001}, "0 0\n": {0, 0}, "": {}, "1000": {}, "a 1": {}, "1 b": {}, "-1 0": {},
		"4294967295 0": {}, "1 2 3": {}, strings.Repeat("9", 1<<10) + " 1": {}} {
		var ran []string
		uid, gid, err := p.RemoteIDs(t.Context(), func(_ context.Context, docker string, args ...string) ([]byte, error) {
			ran = append([]string{docker}, args...)
			return []byte(out), nil
		})
		ok := want != [2]int{} || out == "0 0\n"
		if (err == nil) != ok || uid != want[0] || gid != want[1] {
			t.Errorf("%.20q = %d, %d, %v", out, uid, gid, err)
		}
		if got := strings.Join(ran[:11], " "); got != "/docker --config /cfg --host "+DockerSocket+" exec -u vscode -- c0 /bin/sh" {
			t.Errorf("ran %q", got)
		}
	}
	if _, _, err := p.RemoteIDs(t.Context(), func(context.Context, string, ...string) ([]byte, error) {
		return []byte("1 1"), errors.New("exit status 1")
	}); err == nil {
		t.Error("a failed docker worked")
	}
	if _, _, err := (Plan{Path: filepath.Join(t.TempDir(), "none")}).RemoteIDs(t.Context(), nil); err == nil {
		t.Error("a missing docker worked")
	}
	if runtime.GOOS == "linux" {
		out, err := exec.Command("/bin/sh", "-c", idsScript).Output() // #nosec G204 -- the script itself.
		if err != nil || len(strings.Fields(string(out))) != 2 {
			t.Errorf("the script printed %q, %v", out, err)
		}
	}
}

func TestUseAgent(t *testing.T) {
	t.Parallel()
	for file, want := range map[string]bool{"": false, "A=1\n": false, "XSSH_AUTH_SOCK=/a\n": false, "SSH_AUTH_SOCK=/a\n": true,
		"A=1\nSSH_AUTH_SOCK=/a\nB=2\n": true} {
		if got := (Plan{EnvFile: []byte(file)}).SetsAgent(); got != want {
			t.Errorf("%q sets an agent: %v", file, got)
		}
	}
	p := Plan{EnvFile: []byte("A=1\n"), Path: "/docker", Container: "c0", User: "vscode"}
	socket := AgentSocketPath("/tmp", AgentSocketPrefix+"0a")
	p.UseAgent(socket)
	if string(p.EnvFile) != "A=1\nSSH_AUTH_SOCK=/tmp/tidepool-agent-0a/agent.sock\n" || !p.SetsAgent() {
		t.Errorf("env file = %q", p.EnvFile)
	}
	// It is removed though the session's context ended.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var ran []string
	p.RemoveSocket(ctx, socket, func(ctx context.Context, _ string, args ...string) ([]byte, error) {
		ran = args
		return nil, ctx.Err()
	})
	if !slices.Equal(ran[len(ran)-3:], []string{removeSocketScript, "sh", socket}) {
		t.Errorf("ran %q", ran)
	}
	p.Path = filepath.Join(t.TempDir(), "none")
	p.RemoveSocket(ctx, socket, nil)
}

func TestCgroups(t *testing.T) {
	t.Parallel()
	id, other := strings.Repeat("c0", 32), strings.Repeat("d1", 32)
	v2 := "0::/system.slice/docker-" + id + ".scope"
	v1 := "3:pids:/docker/" + id
	for name, tc := range map[string]struct {
		container, peer string
		want            bool
	}{
		"the same":             {v2 + "\n", v2 + "\n", true},
		"below":                {v2 + "\n", v2 + "/init.scope\n", true},
		"beside its first":     {v2 + "/init.scope\n", v2 + "/user.slice\n", true},
		"another":              {v2 + "\n", strings.ReplaceAll(v2, id, other) + "\n", false},
		"longer":               {v2 + "\n", v2 + "x\n", false},
		"the server's":         {v2 + "\n", "0::/user.slice/user-1000.slice\n", false},
		"named after it":       {v2 + "\n", "0::/user.slice/docker-" + id + ".scope\n", false},
		"out and in again":     {v2 + "\n", v2 + "/../../x\n", false},
		"version 1":            {"1:name=systemd:/docker/" + id + "\n" + v1 + "\n2:rdma:/\n", "2:rdma:/\n1:name=systemd:/docker/" + id + "\n" + v1 + "/x\n", true},
		"one hierarchy only":   {"1:name=systemd:/docker/" + id + "\n" + v1 + "\n", v1 + "\n1:name=systemd:/\n", false},
		"nothing":              {v2 + "\n", "", false},
		"another's controller": {v1 + "\n", "3:cpu:/docker/" + id + "\n", false},
	} {
		groups, err := ContainerCgroups([]byte(tc.container), id)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := InCgroups([]byte(tc.peer), groups); got != tc.want {
			t.Errorf("%s = %v with %q", name, got, groups)
		}
	}
	for _, file := range []string{"", "0::/\n", "nothing\n", strings.ReplaceAll(v2, id, other)} {
		if g, err := ContainerCgroups([]byte(file), id); err == nil {
			t.Errorf("%q = %q", file, g)
		}
	}
	if _, err := ContainerCgroups([]byte(v2), ""); err == nil {
		t.Error("no id worked")
	}
	if InCgroups([]byte(v2), nil) {
		t.Error("in no groups")
	}
}

func TestHostID(t *testing.T) {
	t.Parallel()
	const all, mapped = "         0          0 4294967295\n", "0 100000 1000\n1000 5000 1\n"
	for _, tc := range []struct {
		m        string
		id, want int
	}{{all, 0, 0}, {all, 1000, 1000}, {mapped, 0, 100000}, {mapped, 999, 100999}, {mapped, 1000, 5000}, {mapped, 1001, -1}, {"", 0, -1}, {"x", 0, -1}} {
		got, err := HostID([]byte(tc.m), tc.id)
		if (err == nil) != (tc.want >= 0) || (err == nil && got != tc.want) {
			t.Errorf("%q %d = %d, %v", tc.m, tc.id, got, err)
		}
	}
}
