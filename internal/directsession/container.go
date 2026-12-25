package directsession

import (
	"context"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/josegonzalez/tidepool/internal/devcontainer"
)

// Sessions in the owner's devcontainer (§7.20.3). An account whose
// devcontainer the agent recorded has its sessions run in it, through
// the gateway and direct: the login shell and the recorder run `docker
// exec` into the container, as the devcontainer's remote user, as a
// child they watch, and when the client goes away (a hang-up, the
// session's pipes closing, or the recorder stopping the session) end
// what the session left running in the container (devcontainer.Plan's
// Cleanup). A gateway connection to the server itself (`<server>~host`)
// stays out: its hop's certificate carries devcontainer.HostExtension,
// which the login shell checks against the SSH CA, the account's
// principals and the client's address. A devcontainer that isn't
// running leaves the session on the server with a notice. Only sessions
// sshd started enter: su, cron and the like run the account's own shell
// as before.

// msgHostExpired refuses a new session on a connection to the server
// itself whose certificate has expired.
const msgHostExpired = "this connection to the server itself is older than its certificate allows; reconnect to open another session"

// devcontainerOptions are the options' devcontainer.Options for the
// process's account.
func (o WrapOptions) devcontainerOptions() devcontainer.Options {
	return devcontainer.Options{Dir: o.DevcontainerDir, UID: os.Getuid(), Trusted: o.trusted, Docker: o.DockerPaths,
		Inspect: o.Inspect, ConfigDir: o.DockerConfigDir}
}

// secretNames are the names of the account's secret variables, which
// follow a session into the container.
func (o WrapOptions) secretNames() []string {
	dir, trusted := o.SecretEnvDir, o.trusted
	if dir == "" {
		dir = SecretEnvDir
	}
	if trusted == nil {
		trusted = rootOnly
	}
	vars := readSecretEnv(SecretEnvFile(dir, os.Getuid()), trusted)
	names := make([]string, 0, len(vars))
	for _, kv := range vars {
		name, _, _ := strings.Cut(kv, "=")
		names = append(names, name)
	}
	return names
}

// hostState is what the login says of the server itself: a gateway hop
// whose certificate carries devcontainer.HostExtension.
func (w *wrapper) hostState() devcontainer.HostState {
	ca := w.o.UserCAFile
	if ca == "" {
		ca = devcontainer.UserCAFile
	}
	login := w.o.Login
	if login == "" {
		if u, err := user.LookupId(strconv.Itoa(os.Getuid())); err == nil {
			login = u.Username
		}
	}
	now := time.Now
	if w.clk != nil {
		now = w.clk.Now
	}
	return devcontainer.HostMark(devcontainer.HostCheck{AuthFile: w.getenv("SSH_USER_AUTH"), CAFile: ca,
		PrincipalsFile: devcontainer.PrincipalsFile(w.o.PrincipalsDir, login), Connection: w.getenv("SSH_CONNECTION"),
		Now: now()})
}

// getenv reads the environment through the options.
func (w *wrapper) getenv(name string) string {
	if w.o.Getenv != nil {
		return w.o.Getenv(name)
	}
	return os.Getenv(name)
}

// loginRequest is the devcontainer request of a login shell's
// arguments: a login, or -c and a command, which is sshd's sftp
// subsystem when it names it and the session has no terminal. Other
// arguments aren't a session's.
func (w *wrapper) loginRequest(args []string, env []string) (devcontainer.Request, bool) {
	stdin := w.o.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	r := devcontainer.Request{TTY: term.IsTerminal(int(stdin.Fd())), Env: env, Pass: w.o.secretNames()}
	switch {
	case len(args) == 1:
		r.Kind = devcontainer.KindShell
	case len(args) == 3 && args[1] == "-c":
		r.Kind, r.Command = devcontainer.KindCommand, args[2]
		if !r.TTY {
			if w.o.SFTPServers == nil {
				w.o.SFTPServers = defaultSFTPServers
			}
			if w.o.SSHDConfig == "" {
				w.o.SSHDConfig = "/etc/ssh/sshd_config"
			}
			if _, ok, _ := w.sftp(args[2]); ok {
				r.Kind, r.Command = devcontainer.KindSFTP, ""
			}
		}
	default:
		return devcontainer.Request{}, false
	}
	return r, true
}

// enterLogin plans a login shell's session in the account's
// devcontainer: nil when it stays on the server, after any notice, and
// a refusal for a session that may go neither there nor to the server.
func (w *wrapper) enterLogin(ctx context.Context, args, env []string) (*devcontainer.Plan, string) {
	if w.getenv("SSH_CONNECTION") == "" {
		return nil, ""
	}
	r, ok := w.loginRequest(args, env)
	if !ok {
		return nil, ""
	}
	switch w.hostState() {
	case devcontainer.HostYes:
		return nil, ""
	case devcontainer.HostExpired:
		return nil, msgHostExpired
	}
	return w.enter(ctx, r), ""
}

// enter plans r in the account's devcontainer, writing the notice of
// one that stays on the server or of what didn't follow it in: nil when
// it stays.
func (w *wrapper) enter(ctx context.Context, r devcontainer.Request) *devcontainer.Plan {
	p := devcontainer.Enter(ctx, w.o.devcontainerOptions(), r)
	if p.Notice != "" {
		w.notice(p.Notice)
	}
	if !p.Enter {
		return nil
	}
	if r.Kind == devcontainer.KindShell && w.getenv("SSH_AUTH_SOCK") != "" {
		w.notice(devcontainer.NoticeAgent)
	}
	return &p
}

// enterDirect plans a direct session in the account's devcontainer, or
// nil when it stays on the server. Direct sessions always enter: a
// direct key logs in to one forced command, so `~host` is the
// gateway's.
func (w *wrapper) enterDirect(ctx context.Context, h Hello) *devcontainer.Plan {
	r := devcontainer.Request{TTY: h.PTY, Env: w.o.secretEnv(w.o.Environ), Pass: w.o.secretNames()}
	switch h.Request {
	case RequestShell:
		r.Kind = devcontainer.KindShell
	case RequestSubsystem:
		r.Kind = devcontainer.KindSFTP
	default:
		r.Kind, r.Command = devcontainer.KindCommand, h.Command
	}
	return w.enter(ctx, r)
}

// cleanup ends what the plan's session left running in the container.
func (w *wrapper) cleanup(ctx context.Context, p *devcontainer.Plan) {
	if p != nil {
		p.Cleanup(ctx, w.o.Inspect)
	}
}

// envPipe starts writing the plan's env file on a pipe, and returns the
// pipe's read end for the docker CLI's descriptor
// devcontainer.EnvFileFD, which the caller closes once docker started.
func envPipe(p *devcontainer.Plan) (*os.File, error) {
	r, wr, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	go func() {
		_, _ = wr.Write(p.EnvFile)
		_ = wr.Close()
	}()
	return r, nil
}
