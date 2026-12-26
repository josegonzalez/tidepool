package devcontainer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
)

// A forwarded SSH agent in the container (§7.20.3). The agent makes a
// socket in the container, as the remote user, and the session's login
// shell or recorder relays what connects to it to the session's own
// SSH_AUTH_SOCK on the server (directsession). What both need of the
// container is here.

// agentVar names the socket of a session's SSH agent.
const agentVar = "SSH_AUTH_SOCK"

// AgentSocketFile is the socket's name in a folder of its own, whose name
// starts with AgentSocketPrefix.
const (
	AgentSocketFile   = "agent.sock"
	AgentSocketPrefix = "tidepool-agent-"
)

// maxID is the largest uid or gid: the one after it, -1, is none.
const maxID = 1<<32 - 2

// idsScript prints the uid and gid it runs as, with nothing but the shell.
const idsScript = `while read -r k r e x; do case "$k" in Uid:) u=$e;; Gid:) echo "$u $e"; exit 0;; esac; done < /proc/self/status; exit 1`

// removeSocketScript removes the socket $1 and its folder, which holds
// nothing else.
const removeSocketScript = `PATH=/usr/sbin:/usr/bin:/sbin:/bin; rm -f -- "$1" && rmdir -- "${1%/*}"`

// errIDs means the container didn't say who its remote user is.
var errIDs = errors.New("the devcontainer didn't say which uid its remote user has")

// RemoteIDs asks the plan's container for the uid and gid of its remote
// user, as the container numbers them. The container may answer what it
// likes: they are only fit to make something its remote user may use.
func (p Plan) RemoteIDs(ctx context.Context, run func(ctx context.Context, docker string, args ...string) ([]byte, error)) (uid, gid int, err error) {
	if run == nil {
		run = RunDocker
	}
	out, err := run(ctx, p.Path, p.scriptArgs(idsScript)...)
	if err != nil {
		return 0, 0, errIDs
	}
	f := strings.Fields(string(out[:min(len(out), 64)]))
	if len(f) != 2 {
		return 0, 0, errIDs
	}
	uid, err1 := strconv.Atoi(f[0])
	gid, err2 := strconv.Atoi(f[1])
	if err1 != nil || err2 != nil || !ValidIDs(uid, gid) {
		return 0, 0, errIDs
	}
	return uid, gid, nil
}

// ValidIDs reports whether uid and gid are ones a process can have.
func ValidIDs(uid, gid int) bool {
	return uid >= 0 && gid >= 0 && uid <= maxID && gid <= maxID
}

// scriptArgs are docker's arguments, after its name, that run the script
// in the plan's container as its remote user.
func (p Plan) scriptArgs(script string, args ...string) []string {
	return append(append(DockerArgs(p.ConfigDir), "exec", "-u", p.User, "--", p.Container, "/bin/sh", "-c", script, "sh"), args...)
}

// SetsAgent reports whether the devcontainer's remoteEnv names an SSH
// agent, which then is the session's.
func (p Plan) SetsAgent() bool {
	return bytes.HasPrefix(p.EnvFile, []byte(agentVar+"=")) || bytes.Contains(p.EnvFile, []byte("\n"+agentVar+"="))
}

// UseAgent has the session use the agent socket at the path in the
// container, whatever its containerEnv says.
func (p *Plan) UseAgent(socket string) {
	p.EnvFile = append(slices.Clip(p.EnvFile), agentVar+"="+socket+"\n"...)
}

// RemoveSocket removes the agent socket at the path in the container, and
// its folder, as the remote user, in at most dockerTimeout, even once ctx
// is done.
func (p Plan) RemoveSocket(ctx context.Context, socket string, run func(ctx context.Context, docker string, args ...string) ([]byte, error)) {
	if run == nil {
		run = RunDocker
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dockerTimeout)
	defer cancel()
	_, _ = run(ctx, p.Path, p.scriptArgs(removeSocketScript, socket)...)
}

// errCgroup means a container's processes can't be told from others.
var errCgroup = errors.New("the devcontainer's processes can't be told from the server's others")

// ContainerCgroups are the control groups of the container with the id,
// from /proc/<pid>/cgroup of one of its processes: each line that has the
// id in its path, cut after the part that has it, since the process may
// be in a group further down.
func ContainerCgroups(file []byte, id string) ([]string, error) {
	var out []string
	for line := range strings.Lines(string(file)) {
		head, p, ok := cutCgroup(line)
		if !ok || len(id) < 12 {
			continue
		}
		parts := strings.Split(p, "/")
		if i := slices.IndexFunc(parts, func(s string) bool { return strings.Contains(s, id) }); i >= 0 {
			out = append(out, head+strings.Join(parts[:i+1], "/"))
		}
	}
	if len(out) == 0 {
		return nil, errCgroup
	}
	return out, nil
}

// cutCgroup cuts a line of /proc/<pid>/cgroup, hierarchy:controllers:path,
// before its path.
func cutCgroup(line string) (head, p string, ok bool) {
	line = strings.TrimSuffix(line, "\n")
	i := strings.Index(line, ":/")
	if i < 0 {
		return "", "", false
	}
	return line[:i+1], line[i+1:], true
}

// InCgroups reports whether the process whose /proc/<pid>/cgroup the file
// is runs in the container with the groups (ContainerCgroups).
func InCgroups(file []byte, groups []string) bool {
	if len(groups) == 0 {
		return false
	}
	lines := slices.Collect(strings.Lines(string(file)))
	return !slices.ContainsFunc(groups, func(g string) bool {
		return !slices.ContainsFunc(lines, func(line string) bool {
			head, p, ok := cutCgroup(line)
			// A group outside this process's own cgroup namespace is
			// shown with ".." in its path.
			return ok && !strings.Contains(p, "/..") && (head+p == g || strings.HasPrefix(head+p, g+"/"))
		})
	})
}

// HostID is the id on the server of a container's id, by its
// /proc/<pid>/uid_map or gid_map.
func HostID(idMap []byte, id int) (int, error) {
	for line := range strings.Lines(string(idMap)) {
		var inside, outside, n int
		if _, err := fmt.Sscan(line, &inside, &outside, &n); err != nil {
			return 0, fmt.Errorf("reading the devcontainer's ids: %w", err)
		}
		if id >= inside && id-inside < n {
			return outside + id - inside, nil
		}
	}
	return 0, fmt.Errorf("the devcontainer has no id %d: %w", id, fs.ErrNotExist)
}

// AgentSocketPath is the socket's path in the folder with the name in dir.
func AgentSocketPath(dir, name string) string { return path.Join(dir, name, AgentSocketFile) }
