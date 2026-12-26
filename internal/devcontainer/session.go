package devcontainer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Kind is what a session asks of the container.
type Kind int

// Kinds of session.
const (
	// KindShell is a login shell.
	KindShell Kind = iota
	// KindCommand runs a command with the remote user's shell.
	KindCommand
	// KindSFTP runs the container's own sftp-server.
	KindSFTP
)

// tokenVar names a session's token in the environment of what it runs in
// the container, and leaderVar the process its script ran as, which
// leads its processes when it has a terminal: Cleanup finds what the
// session left running by them.
const (
	tokenVar  = "TIDEPOOL_SESSION"
	leaderVar = "TIDEPOOL_SESSION_LEADER"
)

// lead is the line a session's input without a terminal starts with, and
// readLead reads it away in the container, and nothing after it: a
// shell's read takes a byte at a time from a pipe. `docker exec -i` now
// and then loses the end of an input that is empty, and the session then
// waits for it for good (#357, whose note says when this can go).
const (
	lead     = "\n"
	readLead = `read -r _; `
)

// The scripts sessions run in the container with its /bin/sh. Nothing of
// the record's is in them: the workspace and a command reach them as
// arguments ($1 and $2), and sftp-server's places as the arguments
// after the workspace. Each goes to the workspace, or the remote user's
// home when the workspace is gone.
const (
	sessionStart = `export ` + leaderVar + `=$$; cd "$1" 2>/dev/null || cd "$HOME" 2>/dev/null || cd /; `
	// remoteShell finds the remote user's login shell in the
	// container's own passwd, or sh.
	remoteShell = `u=$(id -un 2>/dev/null); s=$(getent passwd "$u" 2>/dev/null | cut -d: -f7); ` +
		`[ -n "$s" ] || s=$(awk -F: -v u="$u" '$1==u{print $7; exit}' /etc/passwd 2>/dev/null); ` +
		`case "$s" in ""|*/nologin|*/false) s=/bin/sh;; esac; [ -x "$s" ] || s=/bin/sh; `
	loginScript   = sessionStart + remoteShell + `exec "$s" -l`
	commandScript = sessionStart + remoteShell + `exec "$s" -c "$2"`
	// terminalScript is commandScript with a terminal. Its shell stays,
	// leading the terminal's session, so ending it hangs up what runs
	// there as another user too, as with sudo, which Cleanup can't
	// signal. A terminal's interrupt and quit are the command's.
	terminalScript = sessionStart + remoteShell + `trap : INT QUIT; "$s" -c "$2"`
	sftpScript     = sessionStart + `shift; for p in "$@"; do if [ -x "$p" ]; then exec "$p"; fi; done; ` +
		`echo "tidepool: ` + NoSFTP + `" >&2; exit 1`
	// cleanupScript ends what the session whose token is $1 left
	// running, as the session's own remote user, so it can do no more
	// than they can: the processes with the token in their environment,
	// checked right before each signal, get SIGHUP, and SIGKILL those
	// still there two seconds later. One that left for a session of its
	// own, as tmux's server does, is left alone, as sshd leaves it on
	// a server: its session is neither the script's nor 0, which is
	// what a process of an exec without a terminal has, its session
	// being outside the container.
	cleanupScript = `PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH; token=$1
ours() {
	{ tr '\0' '\n' < "/proc/$1/environ"; } 2>/dev/null | {
		t=; l=
		while IFS= read -r v; do
			case "$v" in "` + tokenVar + `=$token") t=1;; ` + leaderVar + `=*) l=${v#*=};; esac
		done
		[ -n "$t" ] || exit 1
		IFS= read -r s < "/proc/$1/stat" || exit 1
		s=${s##*) }
		set -f; set -- $s
		[ "$4" = 0 ] || [ "$4" = "${l:-$4}" ]
	} 2>/dev/null
}
signal() {
	left=0
	for d in /proc/[0-9]*; do
		[ -r "$d/environ" ] && ours "${d#/proc/}" && kill -"$1" "${d#/proc/}" 2>/dev/null && left=1
	done
}
signal HUP
i=0
while [ $left = 1 ] && [ $i -lt 20 ]; do
	sleep 0.1 2>/dev/null || { sleep 1; i=$((i+9)); }
	i=$((i+1)); signal 0
done
i=0
while [ $left = 1 ] && [ $i -lt 5 ]; do signal KILL; i=$((i+1)); done
exit 0`
)

// NoSFTP is what an sftp session to a devcontainer without sftp-server
// is told.
const NoSFTP = "the devcontainer has no sftp-server; install openssh-sftp-server in it, or connect to <server>~host"

// SFTPServers are where distributions put sftp-server, looked for in
// the container.
var SFTPServers = []string{"/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server",
	"/usr/lib/ssh/sftp-server", "/usr/libexec/sftp-server", "/usr/lib/misc/sftp-server"}

// DockerPaths are where the docker CLI may be, by absolute path, so the
// session's PATH can't choose it. The agent's step looks in the same
// places.
var DockerPaths = []string{"/usr/bin/docker", "/usr/local/bin/docker", "/bin/docker", "/snap/bin/docker"}

// DockerSocket is the Docker daemon every docker command of Tidepool's
// talks to, whatever context or DOCKER_HOST the account's configuration
// names.
const DockerSocket = "unix:///var/run/docker.sock"

// DockerConfigDir is the docker CLI's configuration folder for the
// sessions' docker commands: an empty one root keeps, so no context,
// credential helper or plugin of the account's runs. The agent makes
// it; a missing one, in a folder only root may change, is no
// configuration either.
const DockerConfigDir = "/etc/tidepool/docker-config"

// DetachKeys are docker exec's detach keys: a sequence nobody types, so
// every key reaches the session.
const DetachKeys = "ctrl-],ctrl-^,ctrl-_,ctrl-],ctrl-^,ctrl-_"

// EnvFileFD is the descriptor docker exec reads the session's variables
// from (--env-file /dev/fd/3): they never reach the docker CLI's own
// environment or a process's arguments.
const EnvFileFD = 3

// maxEnvValue is the longest value that passes into the container.
const maxEnvValue = 32 << 10

// passed are the session's variables that follow it into the container,
// besides the account's secret variables and the remote ones.
var passed = []string{"TERM", "COLORTERM", "LANG", "LANGUAGE", "TZ"}

// dockerTimeout bounds asking Docker about the container, and ending
// what a session left running in it.
const dockerTimeout = 10 * time.Second

// Notices a session shows its user.
const (
	NoticeNotRunning = "the devcontainer isn't running, so this session is on the server itself; " +
		"start it with `devcontainer up` in the repository, and new sessions enter it"
	NoticeNoDocker = "Docker can't be reached, so this session is on the server itself, outside the devcontainer"
	NoticeFailed   = "the devcontainer can't be used (%s), so this session is on the server itself; " +
		"fix it and run `devcontainer up` in the repository, and new sessions enter it"
	NoticeUnreadable = "the devcontainer's record can't be read, so this session is on the server itself"
	// NoticeSkipped names the variables that couldn't follow a session
	// into the container.
	NoticeSkipped = "these variables hold a line break, aren't UTF-8 or are too long to pass into the devcontainer: %s"
	// NoticeAgentEnv says that the devcontainer names another SSH agent
	// than the forwarded one, and NoticeAgentFailed why that one didn't get
	// there.
	NoticeAgentEnv    = "the devcontainer's remoteEnv sets SSH_AUTH_SOCK, so your forwarded agent isn't used in it"
	NoticeAgentFailed = "your forwarded agent doesn't reach the devcontainer in this session: %s; connect to <server>~host to use it there"
)

// Options configures Enter.
type Options struct {
	// Dir holds the records, Dir when empty.
	Dir string
	// UID is the session's account.
	UID int
	// Trusted reports whether a file or folder is one only root may
	// change; RootOnly when nil.
	Trusted func(os.FileInfo) bool
	// Docker are where the docker CLI may be; DockerPaths when nil.
	Docker []string
	// Inspect runs docker and returns what it printed on stdout;
	// RunDocker when nil.
	Inspect func(ctx context.Context, docker string, args ...string) ([]byte, error)
	// ConfigDir is the docker CLI's configuration folder,
	// DockerConfigDir when empty.
	ConfigDir string
}

// Request is a session to plan.
type Request struct {
	Kind Kind
	// Command is a KindCommand's command line.
	Command string
	// TTY is set when the session has a terminal.
	TTY bool
	// Env is the environment the session's process would get on the
	// server, its secret variables included, as NAME=value.
	Env []string
	// Pass names more of Env's variables that follow it into the
	// container: the account's secret variables.
	Pass []string
}

// Plan is how a session runs.
type Plan struct {
	// Enter is set when the session runs in the container: Path, with
	// Argv (its name first) and Env, and EnvFile on descriptor
	// EnvFileFD.
	Enter   bool
	Path    string
	Argv    []string
	Env     []string
	EnvFile []byte
	// Lead goes to docker's input before the session's own, which isn't
	// recorded: empty with a terminal.
	Lead []byte
	// Container, User and Token name the session in the container, its
	// remote user and what its processes carry (tokenVar), and ConfigDir
	// the docker CLI's configuration, for Cleanup.
	Container string
	User      string
	Token     string
	ConfigDir string
	// Notice, when set, is why a session the container was for stays on
	// the server itself, or what of it didn't follow it in, for its
	// user.
	Notice string
}

// Enter plans the session r of the options' account: in its
// devcontainer when the account has a record of one that is running,
// and otherwise on the server, with a notice when the account has a
// devcontainer that isn't running or a record that can't be read. An
// account without a record has no notice.
func Enter(ctx context.Context, o Options, r Request) Plan {
	if o.Dir == "" {
		o.Dir = Dir
	}
	rec, err := Read(o.Dir, o.UID, o.Trusted)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Plan{}
	case err != nil:
		return Plan{Notice: NoticeUnreadable}
	case rec.Error != "":
		return Plan{Notice: strings.Replace(NoticeFailed, "%s", firstLine(rec.Error), 1)}
	}
	docker := FindDocker(o.Docker)
	if docker == "" {
		return Plan{Notice: NoticeNoDocker}
	}
	inspect := o.Inspect
	if inspect == nil {
		inspect = RunDocker
	}
	state, err := ContainerState(ctx, inspect, docker, o.ConfigDir, rec.Container)
	switch {
	case errors.Is(err, ErrNoContainer):
		return Plan{Notice: NoticeNotRunning}
	case err != nil:
		return Plan{Notice: NoticeNoDocker}
	case !state.Usable(rec.Container):
		return Plan{Notice: NoticeNotRunning}
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	token := hex.EncodeToString(b)
	file, skipped := envFile(rec, r, token)
	p := Plan{Enter: true, Path: docker, Argv: execArgs(rec, r, o.ConfigDir), Env: DockerEnv(o.ConfigDir),
		EnvFile: file, Container: rec.Container, User: rec.RemoteUser, Token: token, ConfigDir: o.ConfigDir}
	if !r.TTY {
		p.Lead = []byte(lead)
	}
	if len(skipped) > 0 {
		p.Notice = strings.Replace(NoticeSkipped, "%s", strings.Join(skipped, ", "), 1)
	}
	return p
}

// ErrNoContainer means Docker has no container by the id.
var ErrNoContainer = errors.New("devcontainer: no such container")

// State is what docker inspect says of a container.
type State struct {
	ID                          string
	Running, Paused, Restarting bool
	Pid                         int
}

// Usable reports whether a session can enter the container whose id the
// record names: it is that container, and runs, neither paused nor
// restarting.
func (s State) Usable(id string) bool {
	return id != "" && strings.HasPrefix(s.ID, id) && s.Running && !s.Paused && !s.Restarting
}

// stateFormat is docker inspect's format for State.
const stateFormat = "{{.Id}} {{.State.Running}} {{.State.Paused}} {{.State.Restarting}} {{.State.Pid}}"

// errAnswer means docker inspect printed something else than asked.
var errAnswer = errors.New("devcontainer: docker inspect's answer can't be read")

// ContainerState asks Docker, with inspect, about the container by id:
// ErrNoContainer when there is none.
func ContainerState(ctx context.Context, inspect func(context.Context, string, ...string) ([]byte, error),
	docker, configDir, id string) (State, error) {
	args := append(DockerArgs(configDir), "inspect", "--type", "container", "--format", stateFormat, id)
	out, err := inspect(ctx, docker, args...)
	if err != nil {
		return State{}, err
	}
	f := strings.Fields(string(out))
	if len(f) != 5 || len(f[4]) > 9 {
		return State{}, errAnswer
	}
	s := State{ID: f[0], Running: f[1] == "true", Paused: f[2] == "true", Restarting: f[3] == "true"}
	for _, c := range f[4] {
		if c < '0' || c > '9' {
			return State{}, errAnswer
		}
		s.Pid = s.Pid*10 + int(c-'0')
	}
	return s, nil
}

// firstLine is the first line of s.
func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(line)
}

// FindDocker is the first of paths that is a regular file (DockerPaths
// when nil), "" when none is.
func FindDocker(paths []string) string {
	if paths == nil {
		paths = DockerPaths
	}
	for _, p := range paths {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// DockerArgs are the docker CLI's first arguments: Tidepool's daemon and
// configuration (DockerConfigDir when configDir is empty), whatever the
// environment or the account's own configuration says.
func DockerArgs(configDir string) []string {
	if configDir == "" {
		configDir = DockerConfigDir
	}
	return []string{"--config", configDir, "--host", DockerSocket}
}

// DockerEnv is the docker CLI's whole environment: nothing of the
// session's or the account's, so no variable can point it at another
// daemon, configuration or library.
func DockerEnv(configDir string) []string {
	if configDir == "" {
		configDir = DockerConfigDir
	}
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + configDir, "DOCKER_CONFIG=" + configDir}
}

// maxDockerOutput is the most RunDocker reads. What docker is asked here
// takes a line, but a script it runs in a container prints what the
// container likes.
const maxDockerOutput = 8 << 10

// errDockerOutput means docker printed more than maxDockerOutput.
var errDockerOutput = errors.New("devcontainer: docker printed too much")

// boundedOutput keeps what is written to it, and fails past
// maxDockerOutput, which closes the pipe docker writes to.
type boundedOutput struct{ b []byte }

func (o *boundedOutput) Write(p []byte) (int, error) {
	if len(o.b)+len(p) > maxDockerOutput {
		return 0, errDockerOutput
	}
	o.b = append(o.b, p...)
	return len(p), nil
}

// RunDocker runs docker with the args and DockerEnv, within
// dockerTimeout, and returns what it printed on stdout: a warning on
// stderr changes nothing. A missing container is ErrNoContainer.
func RunDocker(ctx context.Context, docker string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, dockerTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, docker, args...) //nolint:gosec // G204: docker by absolute path
	cmd.Env = DockerEnv(configOf(args))
	cmd.WaitDelay = time.Second
	var out, said boundedOutput
	cmd.Stdout, cmd.Stderr = &out, &said
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && strings.Contains(string(said.b), "No such container") {
		return out.b, ErrNoContainer
	}
	return out.b, err
}

// configOf is the --config of docker's args, "" when they have none.
func configOf(args []string) string {
	if i := slices.Index(args, "--config"); i >= 0 && i+1 < len(args) {
		return args[i+1]
	}
	return ""
}

// execArgs is docker exec's argv for the session, its name first.
func execArgs(rec Record, r Request, configDir string) []string {
	argv := append([]string{"docker"}, DockerArgs(configDir)...)
	argv = append(argv, "exec", "-i")
	if r.TTY {
		argv = append(argv, "-t")
	}
	argv = append(argv, "--detach-keys", DetachKeys, "-u", rec.RemoteUser, "--env-file", "/dev/fd/3",
		"--", rec.Container, "/bin/sh", "-c")
	start := readLead
	if r.TTY {
		start = ""
	}
	switch r.Kind {
	case KindCommand:
		if r.TTY {
			return append(argv, terminalScript, "sh", rec.Workspace, r.Command)
		}
		return append(argv, start+commandScript, "sh", rec.Workspace, r.Command)
	case KindSFTP:
		return append(append(argv, start+sftpScript, "sh", rec.Workspace), SFTPServers...)
	}
	return append(argv, start+loginScript, "sh", rec.Workspace)
}

// envFile is docker's env file of the variables that follow the session
// into the container: the session's own that pass, those of r.Pass, the
// remote ones, which win, and the session's token, which nothing
// replaces; and the names of those it can't hold.
func envFile(rec Record, r Request, token string) ([]byte, []string) {
	vars := map[string]string{}
	for _, kv := range r.Env {
		name, value, _ := strings.Cut(kv, "=")
		if slices.Contains(passed, name) || strings.HasPrefix(name, "LC_") || slices.Contains(r.Pass, name) {
			vars[name] = value
		}
	}
	for _, kv := range rec.Env {
		name, value, _ := strings.Cut(kv, "=")
		vars[name] = value
	}
	vars[tokenVar] = token
	names := make([]string, 0, len(vars))
	for name := range vars {
		names = append(names, name)
	}
	slices.Sort(names)
	var b strings.Builder
	var skipped []string
	for _, name := range names {
		v := vars[name]
		if !envName.MatchString(name) || !Passable(v) {
			skipped = append(skipped, name)
			continue
		}
		b.WriteString(name + "=" + v + "\n")
	}
	return []byte(b.String()), skipped
}

// Passable reports whether a variable's value can be in docker's env
// file: one line of UTF-8, not too long, with no NUL. docker refuses the
// whole file for one value that isn't.
func Passable(value string) bool {
	return len(value) <= maxEnvValue && utf8.ValidString(value) && !strings.ContainsAny(value, "\x00\r\n")
}

// CleanupArgs are docker's arguments, after its name, that end what the
// plan's session left running in the container, as its remote user.
func (p Plan) CleanupArgs() []string {
	return p.scriptArgs(cleanupScript, p.Token)
}

// Cleanup ends what the plan's session left running in the container
// (cleanupScript): not what runs as another user there without a
// terminal, as with sudo, nor in a container that is paused by then. It
// takes at most dockerTimeout, even once ctx is done: run runs the
// docker CLI (RunDocker when nil).
func (p Plan) Cleanup(ctx context.Context, run func(ctx context.Context, docker string, args ...string) ([]byte, error)) {
	if !p.Enter {
		return
	}
	if run == nil {
		run = RunDocker
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dockerTimeout)
	defer cancel()
	_, _ = run(ctx, p.Path, p.CleanupArgs()...)
}
